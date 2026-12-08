#!/usr/bin/env node
/**
 * Targeted Kernel AST Mutation-Kill Canary (`$0` LLM, defensive QA of the confirmation kernel's own tests).
 *
 * Proves that the security guards inside confirmation-kernel oracles (`src/server/kernel/oracles/**`) are actively
 * pinned by rejecting tests (`tests/parity/corpus/*.json` via the parity suites + `tests/kernel-*.test.ts`): every
 * sampled guard mutant must make the targeted suite fail ("killed"). A surviving mutant is a dead or untested guard.
 *
 *   node scripts/kernel-mutation-canary.ts --list [--file <path>]...            (inventory only; never writes files)
 *   node scripts/kernel-mutation-canary.ts [--file <path>]... [--test <path>]... [--max-mutants 24] [--seed 1]
 *     [--min-kill-rate 0.75] [--timeout-ms 120000] [--concurrency 4] [--root <repo>] [--out <json>]
 *
 * Mutants come from the TypeScript compiler AST and are applied as exact span edits (line numbers stay stable):
 * `logical_op_flip` (`&&`/`||`), `equality_flip` (`===`/`!==`, `==`/`!=`), `relational_flip` (`<`/`<=`, `>`/`>=`)
 * inside `if` / `return` guard conditions, `negation_drop` (`!x` -> `x`) and `reject_guard_drop`
 * (`if (c) return ...` -> `if (false) return ...`) on early-exit guards. Sampling is seeded and round-robins across
 * operators so every class is represented.
 *
 * Hermetic runner: the checkout is mirrored into a fresh hardlink sandbox under `resolveKovoTmpDir()` (never `/tmp`,
 * never the working tree). A mutated file is UNLINKED and rewritten in the sandbox (never written through the
 * hardlink), the suite runs once unmutated as a baseline (fail closed if red), then once per mutant:
 * `killed | survived | compile_error | timeout`. The sandbox is removed in `finally`. Output is secret-free JSON
 * (`kovo.kernel-mutation-canary.v1`). Exit codes: 0 killRate >= min, 1 below min / no mutants, 2 usage / baseline.
 */
import { spawn } from 'node:child_process'
import * as fs from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'

export const CANARY_SCHEMA = 'kovo.kernel-mutation-canary.v1'
export const MUTATION_OPS = [
  'logical_op_flip',
  'equality_flip',
  'relational_flip',
  'negation_drop',
  'reject_guard_drop',
] as const
export type MutationOp = (typeof MUTATION_OPS)[number]
export type MutantStatus = 'killed' | 'survived' | 'compile_error' | 'timeout'

const ORACLES =
  'dual-principal-binding rotated-artifact-replay tenancy-visibility protocol-state identity-binding'
export const DEFAULT_ORACLE_FILES = ORACLES.split(' ').map(n => `src/server/kernel/oracles/${n}.ts`)
export const DEFAULT_PARITY_SUITE = ['tests/kernel-parity-pin.test.ts', 'tests/path-parity.test.ts']
export const DEFAULT_MAX_MUTANTS = 24
export const DEFAULT_MIN_KILL_RATE = 0.75
const DEFAULT_TIMEOUT_MS = 120_000
const SNIPPET_MAX = 120
/** Never mirrored into the sandbox: VCS metadata, local caches, and build output. */
const MIRROR_SKIP: ReadonlySet<string> = new Set(['.git', '.kovo', 'dist', 'build', 'coverage'])

export interface Mutant {
  readonly id: string
  readonly file: string
  readonly line: number
  readonly column: number
  readonly op: MutationOp
  readonly snippet: string
  readonly start: number
  readonly end: number
  readonly replacement: string
}

const FLIPS: ReadonlyMap<ts.SyntaxKind, readonly [MutationOp, string]> = new Map([
  [ts.SyntaxKind.AmpersandAmpersandToken, ['logical_op_flip', '||']],
  [ts.SyntaxKind.BarBarToken, ['logical_op_flip', '&&']],
  [ts.SyntaxKind.EqualsEqualsEqualsToken, ['equality_flip', '!==']],
  [ts.SyntaxKind.ExclamationEqualsEqualsToken, ['equality_flip', '===']],
  [ts.SyntaxKind.EqualsEqualsToken, ['equality_flip', '!=']],
  [ts.SyntaxKind.ExclamationEqualsToken, ['equality_flip', '==']],
  [ts.SyntaxKind.LessThanToken, ['relational_flip', '<=']],
  [ts.SyntaxKind.LessThanEqualsToken, ['relational_flip', '<']],
  [ts.SyntaxKind.GreaterThanToken, ['relational_flip', '>=']],
  [ts.SyntaxKind.GreaterThanEqualsToken, ['relational_flip', '>']],
])

/** Expression wrappers a guard condition may climb through on its way to the owning `if` / `return`. */
const GUARD_WRAPPERS: ReadonlySet<ts.SyntaxKind> = new Set([
  ...[
    ts.SyntaxKind.BinaryExpression,
    ts.SyntaxKind.ParenthesizedExpression,
    ts.SyntaxKind.PrefixUnaryExpression,
  ],
  ...[
    ts.SyntaxKind.ConditionalExpression,
    ts.SyntaxKind.CallExpression,
    ts.SyntaxKind.PropertyAccessExpression,
  ],
  ...[
    ts.SyntaxKind.ElementAccessExpression,
    ts.SyntaxKind.NonNullExpression,
    ts.SyntaxKind.AsExpression,
  ],
])

/** The `if` / `return` statement (or concise arrow body) whose guard condition contains `node`, else null. */
function guardOwner(node: ts.Node): ts.IfStatement | ts.ReturnStatement | ts.ArrowFunction | null {
  let cur: ts.Node = node
  for (let p = cur.parent; p; cur = p, p = p.parent) {
    if (ts.isIfStatement(p)) return p.expression === cur ? p : null
    if (ts.isReturnStatement(p)) return p
    if (ts.isArrowFunction(p)) return p.body === cur ? p : null
    if (!GUARD_WRAPPERS.has(p.kind)) return null
  }
  return null
}

/** Early-exit guard: `if (cond) return|throw ...` (or a block ending in one) with no `else`. */
function isEarlyExitGuard(s: ts.IfStatement): boolean {
  if (s.elseStatement) return false
  const t = s.thenStatement
  const last = ts.isBlock(t) ? t.statements[t.statements.length - 1] : t
  return !!last && (ts.isReturnStatement(last) || ts.isThrowStatement(last))
}

/** Deterministically enumerate every guard mutant in `source` (sorted by position, ids unique). */
export function generateMutants(file: string, source: string): Mutant[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const lines = source.split('\n')
  const out: Mutant[] = []
  const add = (op: MutationOp, start: number, end: number, replacement: string): void => {
    const lc = sf.getLineAndCharacterOfPosition(start)
    const text = (lines[lc.line] ?? '').trim()
    const snippet = text.length > SNIPPET_MAX ? `${text.slice(0, SNIPPET_MAX - 1)}…` : text
    const [line, column] = [lc.line + 1, lc.character + 1]
    const id = `${file}:${line}:${column}:${op}`
    if (source.slice(start, end) !== replacement) {
      out.push({ id, file, line, column, op, snippet, start, end, replacement })
    }
  }
  const visit = (n: ts.Node): void => {
    if (ts.isBinaryExpression(n)) {
      const flip = FLIPS.get(n.operatorToken.kind)
      if (flip && guardOwner(n))
        add(flip[0], n.operatorToken.getStart(sf), n.operatorToken.end, flip[1])
    } else if (ts.isPrefixUnaryExpression(n) && n.operator === ts.SyntaxKind.ExclamationToken) {
      const owner = guardOwner(n)
      if (owner && ts.isIfStatement(owner) && isEarlyExitGuard(owner)) {
        const start = n.getStart(sf)
        const glue = /[\w$]/.test(source[start - 1] ?? '') ? ' ' : ''
        add('negation_drop', start, n.operand.getStart(sf), glue)
      }
    } else if (ts.isIfStatement(n) && isEarlyExitGuard(n)) {
      add('reject_guard_drop', n.expression.getStart(sf), n.expression.end, 'false')
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out.sort((a, b) => a.start - b.start || a.op.localeCompare(b.op))
}

export function applyMutant(source: string, m: Mutant): string {
  return `${source.slice(0, m.start)}${m.replacement}${source.slice(m.end)}`
}

/** True when `text` parses as TypeScript with zero syntactic diagnostics. */
export function isSyntacticallyValid(text: string, fileName = 'mutant.ts'): boolean {
  const res = ts.transpileModule(text, {
    fileName,
    reportDiagnostics: true,
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  })
  return (res.diagnostics ?? []).length === 0
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** Seeded shuffle, then round-robin across operators so every class is represented; result in position order. */
export function sampleMutants(all: readonly Mutant[], max: number, seed: number): Mutant[] {
  const rand = mulberry32(seed)
  const shuffled = [...all]
  for (let i = shuffled.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rand() * (i + 1))
    ;[shuffled[i], shuffled[j]] = [shuffled[j]!, shuffled[i]!]
  }
  const queues = MUTATION_OPS.map(op => shuffled.filter(m => m.op === op))
  const picked: Mutant[] = []
  while (picked.length < max && queues.some(q => q.length > 0)) {
    for (const q of queues) if (picked.length < max && q.length > 0) picked.push(q.shift()!)
  }
  return picked.sort((a, b) => a.file.localeCompare(b.file) || a.start - b.start)
}

/** Resolved relative import / re-export targets of a TS module (`ts.preProcessFile`, no type-check). */
function importsOf(path: string): string[] {
  if (!fs.existsSync(path)) return []
  const info = ts.preProcessFile(fs.readFileSync(path, 'utf8'), true, true)
  return info.importedFiles
    .filter(f => f.fileName.startsWith('.'))
    .map(f => resolve(dirname(path), f.fileName))
}

/**
 * Parity suites + every `tests/kernel-*.test.ts` that reaches `file` directly or through one intermediate module
 * (e.g. the `src/server/kernel/index.ts` barrel), resolved from import specifiers.
 */
export function defaultSuiteFor(root: string, file: string): string[] {
  const target = resolve(root, file)
  const testsDir = join(root, 'tests')
  const hop = new Map<string, boolean>()
  const reaches = (mod: string): boolean => {
    if (mod === target) return true
    if (!hop.has(mod))
      hop.set(mod, mod.startsWith(join(root, 'src')) && importsOf(mod).includes(target))
    return hop.get(mod)!
  }
  const related = fs.existsSync(testsDir)
    ? fs
        .readdirSync(testsDir)
        .filter(n => n.startsWith('kernel-') && n.endsWith('.test.ts'))
        .filter(n => importsOf(join(testsDir, n)).some(reaches))
        .map(n => `tests/${n}`)
    : []
  return [...new Set([...DEFAULT_PARITY_SUITE, ...related.sort()])].filter(f =>
    fs.existsSync(join(root, f)),
  )
}

/** Mirror `src` into `dst` with hardlinks (copy on EXDEV); symlinks re-point at their resolved target. */
function mirrorTree(src: string, dst: string): void {
  fs.mkdirSync(dst, { recursive: true })
  for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
    if (MIRROR_SKIP.has(ent.name)) continue
    const from = join(src, ent.name)
    const to = join(dst, ent.name)
    if (ent.isSymbolicLink()) {
      const target = fs.readlinkSync(from)
      // Dangling links (no target) have nothing to mirror.
      if (fs.existsSync(from))
        fs.symlinkSync(isAbsolute(target) ? target : fs.realpathSync(from), to)
    } else if (ent.isDirectory()) mirrorTree(from, to)
    else if (ent.isFile()) {
      try {
        fs.linkSync(from, to)
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EXDEV') throw err
        fs.copyFileSync(from, to)
      }
    }
  }
}

/** Replace a sandbox file with fresh content; unlinking first guarantees the shared inode is never written. */
function replaceFile(path: string, content: string): void {
  fs.unlinkSync(path)
  fs.writeFileSync(path, content, { flag: 'wx' })
}

/** Kovo scratch env for the suite; drops the parent runner's `NODE_TEST_CONTEXT` so the child is a real runner. */
function suiteEnv(): Record<string, string | undefined> {
  const env = ensureKovoTmpEnv(process.env)
  delete env.NODE_TEST_CONTEXT
  return env
}

function runSuite(cwd: string, tests: readonly string[], concurrency: number, timeoutMs: number) {
  return new Promise<{ ok: boolean; timedOut: boolean; durationMs: number }>((done, fail) => {
    const started = Date.now()
    const args = ['--test', `--test-concurrency=${concurrency}`, ...tests]
    const spawnOpts = { cwd, env: suiteEnv(), stdio: 'ignore', detached: true } as const
    const child = spawn(process.execPath, args, spawnOpts)
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      try {
        if (child.pid) process.kill(-child.pid, 'SIGKILL')
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
      }
    }, timeoutMs)
    child.on('error', err => {
      clearTimeout(timer)
      fail(err)
    })
    child.on('close', code => {
      clearTimeout(timer)
      done({ ok: code === 0 && !timedOut, timedOut, durationMs: Date.now() - started })
    })
  })
}

export interface CanaryOptions {
  readonly root: string
  readonly files: readonly string[]
  readonly tests?: readonly string[]
  readonly maxMutants: number
  readonly seed: number
  readonly minKillRate: number
  readonly timeoutMs: number
  readonly concurrency: number
}

export interface MutantResult {
  readonly id: string
  readonly file: string
  readonly line: number
  readonly op: MutationOp
  readonly status: MutantStatus
  readonly durationMs: number
}

export type CanaryReport = Awaited<ReturnType<typeof runCanary>>

export class CanaryBaselineError extends Error {}

export function inventory(root: string, files: readonly string[]): Mutant[] {
  return files.flatMap(f => generateMutants(f, fs.readFileSync(resolve(root, f), 'utf8')))
}

export async function runCanary(opts: CanaryOptions) {
  const root = fs.realpathSync(opts.root)
  const all = inventory(root, opts.files)
  const sampled = sampleMutants(all, opts.maxMutants, opts.seed)
  const suites: Record<string, string[]> = {}
  for (const f of opts.files) suites[f] = opts.tests ? [...opts.tests] : defaultSuiteFor(root, f)
  const sandbox = fs.mkdtempSync(join(resolveKovoTmpDir(process.env), 'kernel-mutation-canary-'))
  const results: MutantResult[] = []
  const record = (m: Mutant, status: MutantStatus, durationMs: number): void => {
    results.push({ id: m.id, file: m.file, line: m.line, op: m.op, status, durationMs })
  }
  try {
    const rel = relative(root, fs.realpathSync(sandbox))
    if (!rel.startsWith(`..${sep}`) && rel !== '..')
      throw new Error('sandbox resolves inside the repo root')
    mirrorTree(root, sandbox)
    const baselineOk = new Map<string, boolean>()
    for (const m of sampled) {
      const suite = suites[m.file]!
      if (suite.length === 0) throw new CanaryBaselineError(`no test suite resolved for ${m.file}`)
      const key = suite.join('\u0000')
      if (!baselineOk.has(key)) {
        const base = await runSuite(sandbox, suite, opts.concurrency, opts.timeoutMs)
        baselineOk.set(key, base.ok)
        if (!base.ok) throw new CanaryBaselineError(`unmutated baseline suite failed for ${m.file}`)
      }
      const path = join(sandbox, m.file)
      const original = fs.readFileSync(path, 'utf8')
      const mutated = applyMutant(original, m)
      if (!isSyntacticallyValid(mutated, m.file)) {
        record(m, 'compile_error', 0)
        continue
      }
      replaceFile(path, mutated)
      try {
        const r = await runSuite(sandbox, suite, opts.concurrency, opts.timeoutMs)
        record(m, r.timedOut ? 'timeout' : r.ok ? 'survived' : 'killed', r.durationMs)
      } finally {
        replaceFile(path, original)
      }
    }
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true })
  }
  const count = (s: MutantStatus): number => results.filter(r => r.status === s).length
  const killed = count('killed')
  const survived = count('survived')
  const timeouts = count('timeout')
  const scored = killed + survived + timeouts
  const killRate = scored === 0 ? 0 : Number(((killed + timeouts) / scored).toFixed(4))
  const byId = new Map(sampled.map(m => [m.id, m]))
  return {
    schema: CANARY_SCHEMA as typeof CANARY_SCHEMA,
    files: [...opts.files],
    suites,
    seed: opts.seed,
    candidates: all.length,
    total: results.length,
    killed,
    survived,
    compileErrors: count('compile_error'),
    timeouts,
    killRate,
    minKillRate: opts.minKillRate,
    passed: scored > 0 && killRate >= opts.minKillRate,
    mutants: results,
    survivedMutants: results
      .filter(r => r.status === 'survived')
      .map(r => ({ file: r.file, line: r.line, op: r.op, snippet: byId.get(r.id)!.snippet })),
  }
}

class UsageError extends Error {}

function num(raw: string | undefined, fallback: number, name: string, int = true): number {
  if (raw === undefined) return fallback
  const v = Number(raw)
  if (!Number.isFinite(v) || (int && !Number.isInteger(v)) || v < 0)
    throw new UsageError(`invalid --${name}`)
  return v
}

export type CliOptions = CanaryOptions & { readonly list: boolean; readonly out?: string }

export function parseCanaryArgs(argv: readonly string[], cwd = process.cwd()): CliOptions {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      list: { type: 'boolean', default: false },
      file: { type: 'string', multiple: true },
      test: { type: 'string', multiple: true },
      root: { type: 'string' },
      out: { type: 'string' },
      seed: { type: 'string' },
      concurrency: { type: 'string' },
      'max-mutants': { type: 'string' },
      'min-kill-rate': { type: 'string' },
      'timeout-ms': { type: 'string' },
    },
  })
  const root = resolve(cwd, values.root ?? '.')
  const files = (values.file ?? DEFAULT_ORACLE_FILES).map(f => relative(root, resolve(root, f)))
  for (const f of files) {
    if (f.startsWith('..') || !fs.existsSync(join(root, f)))
      throw new UsageError(`--file not found under root: ${f}`)
  }
  const minKillRate = num(values['min-kill-rate'], DEFAULT_MIN_KILL_RATE, 'min-kill-rate', false)
  if (minKillRate > 1) throw new UsageError('invalid --min-kill-rate')
  return {
    list: values.list ?? false,
    out: values.out,
    root,
    files,
    tests: values.test,
    maxMutants: Math.max(1, num(values['max-mutants'], DEFAULT_MAX_MUTANTS, 'max-mutants')),
    seed: num(values.seed, 1, 'seed'),
    minKillRate,
    timeoutMs: Math.max(1000, num(values['timeout-ms'], DEFAULT_TIMEOUT_MS, 'timeout-ms')),
    concurrency: Math.max(1, num(values.concurrency, 4, 'concurrency')),
  }
}

export function listInventory(opts: CliOptions): Record<string, unknown> {
  const all = inventory(opts.root, opts.files)
  const picked = new Set(sampleMutants(all, opts.maxMutants, opts.seed).map(m => m.id))
  const byOp = Object.fromEntries(MUTATION_OPS.map(op => [op, all.filter(m => m.op === op).length]))
  return {
    schema: `${CANARY_SCHEMA}.inventory`,
    files: opts.files,
    seed: opts.seed,
    candidates: all.length,
    byOp,
    sampled: picked.size,
    mutants: all.map(({ id, file, line, op, snippet }) => {
      return { id, file, line, op, snippet, sampled: picked.has(id) }
    }),
  }
}

export async function main(argv: readonly string[]): Promise<number> {
  try {
    const opts = parseCanaryArgs(argv)
    if (opts.list) {
      process.stdout.write(`${JSON.stringify(listInventory(opts), null, 2)}\n`)
      return 0
    }
    const report = await runCanary(opts)
    const json = `${JSON.stringify(report, null, 2)}\n`
    if (opts.out) {
      fs.mkdirSync(dirname(resolve(opts.out)), { recursive: true })
      fs.writeFileSync(resolve(opts.out), json)
    }
    process.stdout.write(json)
    return report.passed ? 0 : 1
  } catch (err) {
    const usage = err instanceof UsageError || err instanceof CanaryBaselineError
    if (!usage && !String((err as NodeJS.ErrnoException).code).startsWith('ERR_PARSE_ARGS'))
      throw err
    process.stderr.write(`kernel-mutation-canary: ${(err as Error).message}\n`)
    return 2
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2))
}

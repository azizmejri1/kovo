#!/usr/bin/env node
/**
 * C8-S1 (R3-05) — raw HTTP status-literal ratchet for the confirmation kernel.
 *
 * Kernel oracles / receipts / floor recipes must classify exchanges through the pure `TypedOutcome` ADT
 * (`src/server/kernel/support/typed-outcome.ts`: `foldOutcome` / `foldStatus` + `outcomeIs*` predicates) instead of
 * raw status integers. This TypeScript-AST scan counts the remaining raw status heuristics in every kernel-manifest
 * file (`scripts/kernel-manifest.json`, loaded fail-closed) so the count can only go down:
 *
 *   - `status-compare`   a comparison (`===`, `!==`, `==`, `!=`, `<`, `<=`, `>`, `>=`) between an integer literal in
 *                        100..599 and a status-named operand (`status`, `step.status`, `statusCode`, `rawSt`, `st`, ...);
 *   - `status-set`       an array literal of >= 2 elements that are ALL integer literals in 100..599
 *                        (`new Set([401, 403])`, `[409, 422].includes(st)`);
 *   - `status-case`      a `case <100..599>:` clause in a `switch` over a status-named expression.
 *
 * `typed-outcome.ts` is the one authoritative fold and is exempt.
 *
 * Modes:
 *   node scripts/check-status-literals.ts                       # baseline mode: report per-file counts, exit 0
 *   node scripts/check-status-literals.ts --baseline <path>     # ratchet: exit 1 if any file grows past <path>
 *   node scripts/check-status-literals.ts --write-baseline <path>
 *   node scripts/check-status-literals.ts --strict              # any hit fails (end state)
 *   [--json] [--root <dir>] [--manifest <path>]
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import { KernelManifestError, loadKernelManifestStrict } from './gen-kernel-manifest.ts'

export type StatusLiteralRule = 'status-compare' | 'status-set' | 'status-case'

export interface StatusLiteralHit {
  readonly file: string
  readonly line: number
  readonly rule: StatusLiteralRule
  readonly text: string
}

export interface StatusLiteralReport {
  readonly ok: boolean
  readonly mode: 'baseline' | 'ratchet' | 'strict' | 'write-baseline'
  readonly error?: string
  readonly total: number
  readonly files: Readonly<Record<string, number>>
  readonly hits: readonly StatusLiteralHit[]
  readonly growth: ReadonlyArray<{ file: string; baseline: number; current: number }>
}

export const STATUS_LITERAL_EXEMPT_FILES: ReadonlySet<string> = new Set(['src/server/kernel/support/typed-outcome.ts'])

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const COMPARE_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken, ts.SyntaxKind.LessThanToken, ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken, ts.SyntaxKind.GreaterThanEqualsToken,
])

const isStatusInt = (node: ts.Node): boolean => {
  if (!ts.isNumericLiteral(node)) return false
  const v = Number(node.text)
  return Number.isInteger(v) && v >= 100 && v <= 599
}

/** Trailing identifier of `a.b.status`, `x?.st`, `(status)`, `status ?? 0`, `status!`. */
function trailingName(node: ts.Expression): string | null {
  let n: ts.Expression = node
  for (;;) {
    if (ts.isParenthesizedExpression(n) || ts.isNonNullExpression(n) || ts.isAsExpression(n)) { n = n.expression; continue }
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) { n = n.left; continue }
    break
  }
  if (ts.isIdentifier(n)) return n.text
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  if (ts.isElementAccessExpression(n) && ts.isStringLiteral(n.argumentExpression)) return n.argumentExpression.text
  return null
}

/** Status-named operand: `status`, `statusCode`, `httpStatus`, camel `...St` (`rawSt`, `effSt`), or bare `st`. */
export function isStatusName(name: string | null): boolean {
  if (!name) return false
  return name === 'st' || /status(?:code)?$/i.test(name) || /[a-z]St$/.test(name)
}

export function scanStatusLiterals(file: string, sourceText: string): StatusLiteralHit[] {
  const sf = ts.createSourceFile(file, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const hits: StatusLiteralHit[] = []
  const push = (node: ts.Node, rule: StatusLiteralRule): void => {
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
    hits.push({ file, line, rule, text: node.getText(sf).replace(/\s+/g, ' ').slice(0, 120) })
  }
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && COMPARE_OPS.has(node.operatorToken.kind)) {
      const lit = isStatusInt(node.left) ? node.right : isStatusInt(node.right) ? node.left : null
      if (lit && isStatusName(trailingName(lit))) push(node, 'status-compare')
    } else if (ts.isArrayLiteralExpression(node) && node.elements.length >= 2 && node.elements.every(isStatusInt)) {
      push(node, 'status-set')
    } else if (ts.isSwitchStatement(node) && isStatusName(trailingName(node.expression))) {
      for (const clause of node.caseBlock.clauses) if (ts.isCaseClause(clause) && isStatusInt(clause.expression)) push(clause.expression, 'status-case')
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

interface RunOptions {
  readonly rootDir?: string
  readonly manifestPath?: string | null
  readonly mode?: StatusLiteralReport['mode']
  readonly baselinePath?: string | null
}

export function runStatusLiteralCheck(opts: RunOptions = {}): StatusLiteralReport {
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const mode = opts.mode ?? (opts.baselinePath ? 'ratchet' : 'baseline')
  const empty = { total: 0, files: {}, hits: [], growth: [] }
  let kernelFiles: ReadonlySet<string>
  try {
    kernelFiles = loadKernelManifestStrict(rootDir, { manifestPath: opts.manifestPath ?? null }).files
  } catch (err) {
    if (err instanceof KernelManifestError) return { ok: false, mode, error: err.message, ...empty }
    throw err
  }
  const hits: StatusLiteralHit[] = []
  const files: Record<string, number> = {}
  for (const rel of [...kernelFiles].sort()) {
    if (STATUS_LITERAL_EXEMPT_FILES.has(rel) || !rel.endsWith('.ts')) continue
    const abs = resolve(rootDir, rel)
    if (!existsSync(abs)) return { ok: false, mode, error: `kernel manifest lists missing file ${rel}`, ...empty }
    const fileHits = scanStatusLiterals(rel, readFileSync(abs, 'utf8'))
    if (fileHits.length > 0) files[rel] = fileHits.length
    hits.push(...fileHits)
  }
  const growth: Array<{ file: string; baseline: number; current: number }> = []
  if (mode === 'ratchet') {
    const baselineAbs = resolve(rootDir, opts.baselinePath!)
    if (!existsSync(baselineAbs)) return { ok: false, mode, error: `baseline not found: ${opts.baselinePath}`, total: hits.length, files, hits, growth }
    let base: Record<string, number>
    try {
      const parsed = JSON.parse(readFileSync(baselineAbs, 'utf8')) as { files?: Record<string, number> }
      if (!parsed || typeof parsed.files !== 'object' || parsed.files === null) throw new Error('missing files map')
      base = parsed.files
    } catch (err) {
      return { ok: false, mode, error: `malformed baseline ${opts.baselinePath}: ${(err as Error).message}`, total: hits.length, files, hits, growth }
    }
    for (const [file, current] of Object.entries(files)) {
      const baseline = typeof base[file] === 'number' ? base[file]! : 0
      if (current > baseline) growth.push({ file, baseline, current })
    }
  }
  const ok = mode === 'strict' ? hits.length === 0 : growth.length === 0
  return { ok, mode, total: hits.length, files, hits, growth }
}

export function serializeStatusLiteralBaseline(report: StatusLiteralReport): string {
  return `${JSON.stringify({ version: 1, generator: 'scripts/check-status-literals.ts', total: report.total, files: report.files }, null, 2)}\n`
}

function formatReport(report: StatusLiteralReport): string {
  if (report.error) return `check-status-literals: ERROR ${report.error}`
  const lines = [`check-status-literals (${report.mode}): ${report.total} raw status literal(s) in ${Object.keys(report.files).length} kernel file(s)`]
  for (const [file, n] of Object.entries(report.files).sort((a, b) => b[1] - a[1])) lines.push(`  ${String(n).padStart(4)}  ${file}`)
  for (const g of report.growth) lines.push(`  GROWTH ${g.file}: ${g.baseline} -> ${g.current} (classify through TypedOutcome predicates instead)`)
  if (report.mode === 'strict' && !report.ok) for (const h of report.hits.slice(0, 50)) lines.push(`  ${h.file}:${h.line} [${h.rule}] ${h.text}`)
  return lines.join('\n')
}

export function main(argv: string[] = process.argv.slice(2)): number {
  let json = false, rootDir: string | undefined, manifestPath: string | null = null, baselinePath: string | null = null
  let mode: StatusLiteralReport['mode'] | undefined, writePath: string | null = null
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--json') { json = true; continue }
    if (arg === '--strict') { mode = 'strict'; continue }
    if (arg === '--root' || arg === '--manifest' || arg === '--baseline' || arg === '--write-baseline') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write(`error: ${arg} requires a value\n`); return 2 }
      if (arg === '--root') rootDir = resolve(next)
      else if (arg === '--manifest') manifestPath = next
      else if (arg === '--baseline') baselinePath = next
      else { writePath = next; mode = 'write-baseline' }
      i += 1
      continue
    }
    process.stderr.write(`error: unknown argument '${arg}'\n`)
    return 2
  }
  const report = runStatusLiteralCheck({ ...(rootDir ? { rootDir } : {}), manifestPath, baselinePath, ...(mode ? { mode } : {}) })
  if (mode === 'write-baseline' && writePath && !report.error) writeFileSync(resolve(rootDir ?? REPO_ROOT, writePath), serializeStatusLiteralBaseline(report), 'utf8')
  if (json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  else (report.ok && !report.error ? process.stdout : process.stderr).write(`${formatReport(report)}\n`)
  return report.ok && !report.error ? 0 : 1
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) process.exit(main())

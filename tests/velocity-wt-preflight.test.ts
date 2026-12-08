/**
 * VELOCITY: c — seeded worktree bootstrap, dispatch headroom preamble, `--suggest` headroom, and the safe
 * auto-ledger (`refresh-ledger-fingerprints` + `Ledger-refresh:` provenance audit).
 *
 * Behavioral and hermetic: every case runs the real scripts/APIs against throwaway fixture repos under
 * the OS tmpdir (never the live checkout's src/ or ledger).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { Writable } from 'node:stream'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { analyzeSource, buildHeadroomSuggestions } from '../scripts/check-function-growth.ts'
import type { HeadroomSuggestReport } from '../scripts/check-function-growth.ts'
import { evaluateCommitProvenance, parseLedgerRefreshTrailer } from '../scripts/check-fix-provenance.ts'
import { computeDeclarationsAstFingerprint } from '../scripts/lib/path-aliases.ts'
import { refreshLedgerFingerprints } from '../scripts/refresh-ledger-fingerprints.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const WT_NEW = join(REPO_ROOT, 'scripts', 'wt-new.sh')
const GROWTH_CLI = join(REPO_ROOT, 'scripts', 'check-function-growth.ts')

interface Headroom {
  file: string
  currentLines: number
  allowance: number
  headroom: number
  baselined: boolean
}
interface DispatchVelocityModule {
  countSourceLines(text: string): number
  computePromptHeadroom(prompt: string, opts: { worktree: string }): Headroom[]
  formatHeadroomLine(h: Headroom): string
  prepareWorkerPrompt(
    prompt: string,
    opts: { mode: string; preamble?: boolean },
    ctx: { worktree: string; baseEnv?: Record<string, string> },
  ): { prompt: string; preamble: string | null; headroom: Headroom[] }
  buildClaudeInvocation(input: { worktree: string; prompt: string; baseEnv?: Record<string, string> }): {
    env: Record<string, string>
    envOverrides: Record<string, string>
  }
  buildOpencodeInvocation(input: { worktree: string; prompt: string; baseEnv?: Record<string, string> }): { env: Record<string, string> }
  runDispatch(
    options: Record<string, unknown>,
    deps: { stdout: Writable; stderr: Writable; env: Record<string, string> },
  ): Promise<{ exitCode: number; plan?: { promptChars: number; workerEnv: Record<string, string>; velocity: { preambleChars: number; headroom: Headroom[] } } }>
  CLAUDE_KILL_SWITCH_ENV: Record<string, string>
}
const dispatch = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')).href)) as DispatchVelocityModule
const { DEFENSIVE_QA_BANNER } = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'check-worker-brief.mjs')).href)) as {
  DEFENSIVE_QA_BANNER: string
}

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix: string): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), `kovo-vel-${prefix}-`)))
  tmpRoots.push(d)
  return d
}
function write(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}
/** `n` total lines (as counted by check-function-growth) of filler statements. */
function linesOf(n: number): string {
  return Array.from({ length: n - 1 }, (_, i) => `export const v${i} = ${i}`).join('\n') + '\n'
}
function fnSource(name: string, bodyLines: number): string {
  return [`export function ${name}(): number {`, ...Array.from({ length: bodyLines }, (_, i) => `  const x${i} = ${i}`), '  return 0', '}'].join('\n')
}
function sink(): Writable & { text: () => string } {
  const chunks: string[] = []
  const w = new Writable({
    write(chunk: Buffer | string, _enc, cb) {
      chunks.push(String(chunk))
      cb()
    },
  }) as Writable & { text: () => string }
  w.text = () => chunks.join('')
  return w
}

// Hermetic git: no user/system config (hooks, signing, templates) leaks into fixture repos.
const GIT_ENV: Record<string, string> = {
  ...(process.env as Record<string, string>),
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_AUTHOR_NAME: 'vel',
  GIT_AUTHOR_EMAIL: 'vel@example.invalid',
  GIT_COMMITTER_NAME: 'vel',
  GIT_COMMITTER_EMAIL: 'vel@example.invalid',
}
function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

// ---------------------------------------------------------------------------------------------
// 1. scripts/wt-new.sh
// ---------------------------------------------------------------------------------------------

describe('wt-new.sh seeded worktree bootstrap', () => {
  const root = tmp('wt')
  const main = join(root, 'main')
  const cacheDir = join(root, 'cache')
  mkdirSync(main)
  mkdirSync(cacheDir)
  git(main, 'init', '-q', '-b', 'main')
  write(main, 'src/a.ts', 'export const a = 1\n')
  write(main, 'worker/package.json', '{}\n')
  git(main, 'add', '.')
  git(main, 'commit', '-q', '-m', 'init')
  write(main, 'node_modules/typescript/lib/lib.d.ts', '// lib\n')
  write(main, 'worker/node_modules/dep/index.d.ts', '// dep\n')
  // Seed recorded from some other worktree at a different depth.
  const seedFile = join(cacheDir, 'main.tsbuildinfo')
  writeFileSync(
    seedFile,
    JSON.stringify({
      program: { x: 1 },
      fileNames: [
        '../../../elsewhere/deep/node_modules/typescript/lib/lib.d.ts',
        '../../elsewhere/worker/node_modules/dep/index.d.ts',
        '../src/a.ts',
        7,
      ],
    }),
  )
  const env = { ...GIT_ENV, KOVO_TSC_CACHE_DIR: cacheDir, KOVO_TSC_CACHE_FILE: '' }
  const run = (...args: string[]) => spawnSync('bash', [WT_NEW, ...args], { cwd: main, env, encoding: 'utf8' })

  it('creates the worktree, links node_modules (excluded, not untracked) and seeds a rebased tsbuildinfo', () => {
    const wt = join(root, 'wt1')
    const r = run('agents/vel-a', wt, 'main')
    assert.equal(r.status, 0, r.stderr)
    const lines = r.stdout.trim().split('\n')
    assert.equal(lines.length, 1, 'exactly one summary line')
    assert.match(lines[0]!, /^wt-new: created agents\/vel-a @ /)
    assert.ok(lines[0]!.includes('npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo'))
    assert.equal(git(wt, 'rev-parse', '--abbrev-ref', 'HEAD'), 'agents/vel-a')

    for (const rel of ['node_modules', 'worker/node_modules']) {
      assert.ok(lstatSync(join(wt, rel)).isSymbolicLink(), `${rel} is a symlink`)
      assert.equal(realpathSync(join(wt, rel)), realpathSync(join(main, rel)))
    }
    const exclude = readFileSync(join(main, '.git', 'info', 'exclude'), 'utf8').split('\n')
    assert.ok(exclude.includes('/node_modules') && exclude.includes('/worker/node_modules'))
    assert.equal(git(wt, 'status', '--short'), '', 'symlinks never show up as untracked')

    const seeded = JSON.parse(readFileSync(join(wt, '.kovo', 'tsc.tsbuildinfo'), 'utf8')) as { fileNames: unknown[]; program: unknown }
    const localDir = join(wt, '.kovo')
    assert.deepEqual(seeded.fileNames, [
      `${relative(localDir, join(main, 'node_modules'))}/typescript/lib/lib.d.ts`,
      `${relative(localDir, join(main, 'worker', 'node_modules'))}/dep/index.d.ts`,
      '../src/a.ts',
      7,
    ])
    assert.deepEqual(seeded.program, { x: 1 }, 'non-fileNames payload preserved')
  })

  it('is idempotent with --reuse and refuses silent reuse without it', () => {
    const wt = join(root, 'wt2')
    assert.equal(run('agents/vel-b', wt).status, 0)
    const again = run('agents/vel-b', wt)
    assert.equal(again.status, 1)
    assert.match(again.stderr, /--reuse/)
    const reused = run('--reuse', 'agents/vel-b', wt)
    assert.equal(reused.status, 0, reused.stderr)
    assert.match(reused.stdout, /^wt-new: reused agents\/vel-b /)

    // Existing branch, new directory: needs --reuse, then attaches.
    git(main, 'worktree', 'remove', '--force', wt)
    const wt3 = join(root, 'wt3')
    assert.equal(run('agents/vel-b', wt3).status, 1)
    const attached = run('--reuse', 'agents/vel-b', wt3)
    assert.equal(attached.status, 0, attached.stderr)
    assert.match(attached.stdout, /^wt-new: attached agents\/vel-b /)
    assert.equal(git(wt3, 'status', '--short'), '')
  })

  it('--seed-only drops an invalid seed instead of installing it, and usage errors exit 2', () => {
    const wt = join(root, 'wt4')
    assert.equal(run('--no-tsc-seed', 'agents/vel-c', wt).status, 0)
    assert.equal(existsSync(join(wt, '.kovo', 'tsc.tsbuildinfo')), false)
    const badCache = join(root, 'badcache')
    mkdirSync(badCache)
    writeFileSync(join(badCache, 'main.tsbuildinfo'), JSON.stringify({ notFileNames: true }))
    const r = spawnSync('bash', [WT_NEW, '--seed-only', wt], { cwd: main, env: { ...env, KOVO_TSC_CACHE_DIR: badCache }, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /tsc-seed=invalid-seed/)
    assert.equal(existsSync(join(wt, '.kovo', 'tsc.tsbuildinfo')), false)
    assert.equal(run('only-one-arg').status, 2)
    assert.equal(run('bad..branch', join(root, 'wt5')).status, 2)
  })
})

// ---------------------------------------------------------------------------------------------
// 2. check-function-growth --suggest --json
// ---------------------------------------------------------------------------------------------

describe('check-function-growth --suggest', () => {
  const root = tmp('suggest')
  const big = [fnSource('alpha', 38), fnSource('beta', 8), 'export const anon = [1].map(() => {', ...Array.from({ length: 12 }, () => '  void 0'), '})', linesOf(10)].join('\n')
  write(root, 'src/server/big.ts', big)
  const small = fnSource('tiny', 2) + '\n'
  write(root, 'src/server/small.ts', small)
  const bigLines = analyzeSource(big, 'src/server/big.ts').lines
  write(
    root,
    'scripts/size-baseline.json',
    JSON.stringify({
      version: 1,
      dir: 'src/server',
      maxFileLines: 50,
      maxFnLines: 30,
      filesOver4000Lines: 0,
      files: { 'src/server/big.ts': bigLines + 3 },
      functions: { 'src/server/big.ts::alpha': 41 },
    }),
  )

  it('emits valid JSON with exact headroom and the largest named extraction candidates', () => {
    const r = spawnSync(process.execPath, [GROWTH_CLI, '--suggest', '--json', '--root', root, '--files', 'src/server/big.ts,src/server/missing.ts'], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as HeadroomSuggestReport
    assert.equal(report.mode, 'suggest')
    assert.equal(report.selection, 'files')
    assert.deepEqual(report.missing, ['src/server/missing.ts'])
    assert.equal(report.files.length, 1)
    const f = report.files[0]!
    assert.equal(f.file, 'src/server/big.ts')
    assert.equal(f.currentLines, bigLines)
    assert.equal(f.allowance, bigLines + 3)
    assert.equal(f.headroom, 3)
    assert.equal(f.baselined, true)
    assert.equal(f.overLimit, true)
    assert.deepEqual(
      f.functions.map(fn => [fn.name, fn.lineCount, fn.baselineAllowance, fn.headroom]),
      [
        ['alpha', 41, 41, 0],
        ['beta', 11, null, 19],
      ],
    )
    assert.equal(f.functions[0]!.startLine, 1)
    assert.ok(!f.functions.some(fn => fn.name === '<anonymous>'), 'anonymous callbacks are not extraction candidates')
  })

  it('selects modified files, else falls back to baselined/oversized files', () => {
    const modified = buildHeadroomSuggestions({ rootDir: root, changedFiles: ['src/server/small.ts', 'README.md'] })
    assert.equal(modified.selection, 'modified')
    const smallLines = analyzeSource(small, 'small.ts').lines
    assert.deepEqual(modified.files.map(f => [f.file, f.allowance, f.headroom]), [['src/server/small.ts', 50, 50 - smallLines]])
    const fallback = buildHeadroomSuggestions({ rootDir: root, changedFiles: [] })
    assert.equal(fallback.selection, 'oversized')
    assert.deepEqual(fallback.files.map(f => f.file), ['src/server/big.ts'])
  })
})

// ---------------------------------------------------------------------------------------------
// 3. refresh-ledger-fingerprints + Ledger-refresh provenance audit
// ---------------------------------------------------------------------------------------------

const STALE_FP = 'f'.repeat(64)

function ledgerFixture(opts: { homeFp?: 'fresh' | 'stale'; kernelFp?: 'fresh' | 'stale'; oversized?: boolean } = {}) {
  const root = tmp('ledger')
  write(root, 'src/server/feature/home.ts', 'export function home(): number {\n  return 2\n}\n')
  write(root, 'src/server/kernel/oracle.ts', 'export function oracle(): boolean {\n  return false\n}\n')
  if (opts.oversized) write(root, 'src/server/feature/huge.ts', linesOf(2005))
  write(root, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: ['src/server/kernel/oracle.ts'] }))
  write(
    root,
    'scripts/size-baseline.json',
    JSON.stringify({ version: 1, dir: 'src/server', maxFileLines: 2000, maxFnLines: 300, filesOver4000Lines: 0, files: {}, functions: {} }),
  )
  const fp = (rel: string, mode: 'fresh' | 'stale' | undefined) =>
    mode === 'stale' ? STALE_FP : computeDeclarationsAstFingerprint(join(root, rel))
  const ledger = {
    version: 1,
    moves: [
      { from: 'src/server/home.ts', to: 'src/server/feature/home.ts', kind: 'move', wave: 'W1', shimExpiresWave: 'W4-D', astFingerprint: fp('src/server/feature/home.ts', opts.homeFp) },
      { from: 'src/server/oracle.ts', to: 'src/server/kernel/oracle.ts', kind: 'move', wave: 'W1', shimExpiresWave: 'W4-D', astFingerprint: fp('src/server/kernel/oracle.ts', opts.kernelFp) },
    ],
  }
  write(root, 'scripts/path-moves.json', `${JSON.stringify(ledger, null, 2)}\n`)
  const ledgerText = () => readFileSync(join(root, 'scripts/path-moves.json'), 'utf8')
  return { root, ledgerText }
}

describe('refresh-ledger-fingerprints (safe auto-ledger)', () => {
  it('refreshes a stale non-kernel fingerprint, emits the trailer, and is idempotent', () => {
    const { root, ledgerText } = ledgerFixture({ homeFp: 'stale', kernelFp: 'fresh' })
    const changedFiles = ['src/server/feature/home.ts']
    const res = refreshLedgerFingerprints({ rootDir: root, changedFiles, commitMessages: [] })
    assert.equal(res.status, 'refreshed', res.message)
    assert.equal(res.trailer, 'Ledger-refresh: src/server/feature/home.ts')
    assert.equal(res.massCheck?.ok, true)
    const after = JSON.parse(ledgerText()) as { moves: Array<{ astFingerprint: string }> }
    assert.equal(after.moves[0]!.astFingerprint, computeDeclarationsAstFingerprint(join(root, 'src/server/feature/home.ts')))
    assert.ok(ledgerText().endsWith('}\n'))

    const snapshot = ledgerText()
    const again = refreshLedgerFingerprints({ rootDir: root, changedFiles, commitMessages: [] })
    assert.equal(again.status, 'noop')
    assert.equal(again.trailer, null)
    assert.deepEqual(again.alreadyFresh, ['src/server/feature/home.ts'])
    assert.equal(ledgerText(), snapshot, 'second run writes nothing')
  })

  it('only touches entries whose target changed in the range', () => {
    const { root, ledgerText } = ledgerFixture({ homeFp: 'stale', kernelFp: 'fresh' })
    const before = ledgerText()
    const res = refreshLedgerFingerprints({ rootDir: root, changedFiles: ['src/server/unrelated.ts'], commitMessages: [] })
    assert.equal(res.status, 'noop')
    assert.equal(ledgerText(), before)
  })

  it('refuses (all-or-nothing) when a stale fingerprint is on confirmation-kernel lineage', () => {
    const { root, ledgerText } = ledgerFixture({ homeFp: 'stale', kernelFp: 'stale' })
    const before = ledgerText()
    const res = refreshLedgerFingerprints({
      rootDir: root,
      changedFiles: ['src/server/feature/home.ts', 'src/server/kernel/oracle.ts'],
      commitMessages: [],
    })
    assert.equal(res.ok, false)
    assert.equal(res.status, 'refused')
    assert.deepEqual(res.refusedKernel, ['src/server/kernel/oracle.ts'])
    assert.equal(res.trailer, null)
    assert.equal(ledgerText(), before, 'nothing written, not even the non-kernel entry')
  })

  it('refuses when check-function-growth conserved mass / growth does not pass', () => {
    const { root, ledgerText } = ledgerFixture({ homeFp: 'stale', kernelFp: 'fresh', oversized: true })
    const before = ledgerText()
    const res = refreshLedgerFingerprints({ rootDir: root, changedFiles: ['src/server/feature/home.ts'], commitMessages: [] })
    assert.equal(res.status, 'refused')
    assert.ok((res.massCheck?.unticketedGrowthCount ?? 0) > 0)
    assert.equal(ledgerText(), before)
  })
})

describe('check-fix-provenance Ledger-refresh audit', () => {
  const kernel = new Set(['src/server/kernel/oracle.ts'])
  const plans = [{ file: 'plans/ROADMAP.md', content: 'R3-10 tracked here' }]
  const ledgerAt = (homeFp: string, oracleFp: string) =>
    JSON.stringify({
      version: 1,
      moves: [
        { from: 'src/server/home.ts', to: 'src/server/feature/home.ts', astFingerprint: homeFp },
        { from: 'src/server/oracle.ts', to: 'src/server/kernel/oracle.ts', astFingerprint: oracleFp },
      ],
    })
  const A = 'a'.repeat(64)
  const B = 'b'.repeat(64)
  const commit = (message: string, files: string[], ledgerPair = { base: ledgerAt(A, A), head: ledgerAt(B, A) }) => ({
    sha: 'c0ffee00c0ffee00',
    subject: message.split('\n')[0]!,
    message,
    files,
    parentSha: null,
    ledgerPair,
  })

  it('parses the trailer and accepts an exact, non-kernel refresh', () => {
    assert.deepEqual(parseLedgerRefreshTrailer('x\n\nLedger-refresh: src/server/b.ts, src/server/a.ts').files, ['src/server/a.ts', 'src/server/b.ts'])
    const r = evaluateCommitProvenance(
      commit('chore(ledger): refresh\n\nLedger-refresh: src/server/feature/home.ts', ['scripts/path-moves.json', 'src/server/feature/home.ts']),
      kernel,
      plans,
    )
    assert.deepEqual(r.violations, [])
    assert.deepEqual(r.ledgerRefreshFiles, ['src/server/feature/home.ts'])
  })

  it('flags kernel listings, missing ledger edits, unlisted or unchanged targets, and malformed trailers', () => {
    const kinds = (message: string, files: string[], pair?: { base: string; head: string }) =>
      evaluateCommitProvenance(commit(message, files, pair), kernel, plans).violations.map(v => v.split(':')[0])
    assert.ok(kinds('x\n\nLedger-refresh: src/server/kernel/oracle.ts', ['scripts/path-moves.json'], { base: ledgerAt(A, A), head: ledgerAt(A, B) }).includes('ledger_refresh_kernel_file'))
    assert.deepEqual(kinds('x\n\nLedger-refresh: src/server/feature/home.ts', ['src/server/feature/home.ts']), ['ledger_refresh_without_ledger_change'])
    assert.deepEqual(kinds('x\n\nLedger-refresh: src/server/feature/home.ts', ['scripts/path-moves.json'], { base: ledgerAt(A, A), head: ledgerAt(B, B) }), [
      'ledger_refresh_unlisted_fingerprint',
    ])
    assert.deepEqual(kinds('x\n\nLedger-refresh: src/server/feature/home.ts', ['scripts/path-moves.json'], { base: ledgerAt(A, A), head: ledgerAt(A, A) }), [
      'ledger_refresh_stale_listing',
    ])
    assert.ok(kinds('x\n\nLedger-refresh: ../escape.ts', ['scripts/path-moves.json']).includes('malformed_ledger_refresh_trailer'))
  })

  it('never exempts the Fixes: requirement for kernel-touching commits', () => {
    const r = evaluateCommitProvenance(
      commit('feat: tweak oracle\n\nLedger-refresh: src/server/feature/home.ts', ['scripts/path-moves.json', 'src/server/kernel/oracle.ts']),
      kernel,
      plans,
    )
    assert.equal(r.requiresFixes, true)
    assert.ok(r.violations.some(v => v.startsWith('missing_fixes_trailer')))
    const withoutTrailer = evaluateCommitProvenance(commit('chore: no trailer', ['scripts/path-moves.json']), kernel, plans)
    assert.deepEqual(withoutTrailer.violations, [], 'commits without the trailer are unaffected')
  })
})

// ---------------------------------------------------------------------------------------------
// 4. dispatch-worker headroom preamble + worker env
// ---------------------------------------------------------------------------------------------

describe('dispatch-worker velocity preamble and headroom', () => {
  const wt = tmp('dispatch')
  write(wt, 'scripts/worker-gate.sh', '#!/usr/bin/env bash\n# supports --preflight\n')
  write(wt, 'src/server/execution.ts', linesOf(120))
  write(wt, 'src/server/core/scope/policy.ts', linesOf(90))
  write(wt, 'src/server/near-limit.ts', linesOf(1950))
  write(wt, 'src/server/roomy.ts', linesOf(100))
  write(
    wt,
    'scripts/size-baseline.json',
    JSON.stringify({
      version: 1,
      dir: 'src/server',
      maxFileLines: 2000,
      files: { 'src/server/execution.ts': 121, 'src/server/core/scope/policy.ts': 85 },
    }),
  )

  it('line counts match check-function-growth exactly (incl. CRLF and trailing newline)', () => {
    for (const text of ['', 'a', 'a\n', 'a\r\nb\r\n', 'a\rb\nc', linesOf(37)]) {
      assert.equal(dispatch.countSourceLines(text), analyzeSource(text, 'x.ts').lines, JSON.stringify(text.slice(0, 20)))
    }
  })

  it('computes exact headroom for baselined and near-limit files named in the prompt', () => {
    const prompt = 'Split execution.ts, then ./src/server/core/scope/policy.ts; also src/server/near-limit.ts, src/server/roomy.ts and src/server/brand-new.ts'
    const rows = dispatch.computePromptHeadroom(prompt, { worktree: wt })
    assert.deepEqual(
      rows.map(h => [h.file, h.currentLines, h.allowance, h.headroom, h.baselined]),
      [
        ['src/server/core/scope/policy.ts', 90, 85, -5, true],
        ['src/server/execution.ts', 120, 121, 1, true],
        ['src/server/near-limit.ts', 1950, 2000, 50, false],
      ],
    )
    assert.equal(dispatch.formatHeadroomLine(rows[1]!), 'src/server/execution.ts: 120 / 121L (1L headroom — extract helpers to a new file!)')
    assert.match(dispatch.formatHeadroomLine(rows[0]!), /^src\/server\/core\/scope\/policy\.ts: 90 \/ 85L \(OVER by 5L/)
  })

  it('prepends the preamble only for implement-mode dispatches into a Kovo checkout', () => {
    const task = 'Refactor src/server/execution.ts'
    const res = dispatch.prepareWorkerPrompt(task, { mode: 'implement' }, { worktree: wt })
    assert.ok(res.preamble)
    assert.ok(res.prompt.endsWith(task) && res.prompt.startsWith(res.preamble!))
    for (const needle of ['--incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo', 'NEVER run the full `scripts/worker-gate.sh`', 'worker-gate.sh --preflight', 'scripts/sim-gate.sh', 'KOVO_FAST_TEST_JOBS=4', 'src/server/execution.ts: 120 / 121L']) {
      assert.ok(res.preamble!.includes(needle), needle)
    }
    assert.equal(dispatch.prepareWorkerPrompt(task, { mode: 'review' }, { worktree: wt }).prompt, task)
    assert.equal(dispatch.prepareWorkerPrompt(task, { mode: 'implement', preamble: false }, { worktree: wt }).prompt, task)
    assert.equal(dispatch.prepareWorkerPrompt(task, { mode: 'implement' }, { worktree: tmp('notkovo') }).prompt, task)
  })

  it('caps worker KOVO_FAST_TEST_JOBS at 4 without touching the kill-switch overrides', async () => {
    const hostile = { PATH: '/bin', KOVO_FAST_TEST_JOBS: '32' }
    const claude = dispatch.buildClaudeInvocation({ worktree: wt, prompt: 'p', baseEnv: hostile })
    assert.equal(claude.env.KOVO_FAST_TEST_JOBS, '4')
    assert.deepEqual(claude.envOverrides, dispatch.CLAUDE_KILL_SWITCH_ENV)
    assert.equal(dispatch.buildOpencodeInvocation({ worktree: wt, prompt: 'p', baseEnv: hostile }).env.KOVO_FAST_TEST_JOBS, '4')
    assert.equal(dispatch.buildClaudeInvocation({ worktree: wt, prompt: 'p', baseEnv: { KOVO_DISPATCH_FAST_TEST_JOBS: '6' } }).env.KOVO_FAST_TEST_JOBS, '6')
    assert.equal(dispatch.buildClaudeInvocation({ worktree: wt, prompt: 'p', baseEnv: { KOVO_DISPATCH_FAST_TEST_JOBS: 'lots' } }).env.KOVO_FAST_TEST_JOBS, '4')

    const res = await dispatch.runDispatch(
      { dryRun: true, worktree: wt, prompt: 'Touch execution.ts' },
      { stdout: sink(), stderr: sink(), env: hostile },
    )
    assert.equal(res.exitCode, 0)
    assert.deepEqual(res.plan!.workerEnv, { KOVO_FAST_TEST_JOBS: '4' })
    assert.deepEqual(res.plan!.velocity.headroom.map(h => h.file), ['src/server/execution.ts'])
    // Worker prompt = defensive-QA banner + velocity preamble + task (banner gated like the preamble; default mode is implement).
    assert.ok(DEFENSIVE_QA_BANNER.length > 0)
    assert.equal(res.plan!.promptChars, DEFENSIVE_QA_BANNER.length + res.plan!.velocity.preambleChars + 'Touch execution.ts'.length)
  })
})

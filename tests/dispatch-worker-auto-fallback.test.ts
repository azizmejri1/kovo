import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const EXPECTED = 'claude-opus-5-5'
const OPENCODE_ARGS_PREFIX = ['run', '--format', 'json', '-m', 'opencode-go/deepseek-v4.1-flash', '--auto', '--archived']
const TASK = 'Implement the widget stream.'

type Mode = 'implement' | 'review' | 'research'
type GitFn = (cwd: string, args: string[]) => string | null

interface AutoFallbackModule {
  HANDOFF_FILENAME: string
  CLEAN_FALLBACK_STATUS: string
  parseArgs(argv: string[]): { autoFallback?: string }
  resolveAutoFallback(opts: { autoFallback?: string }, env?: Record<string, string | undefined>): string
  autoFallbackApplicability(opts: { autoFallback?: string; tier: string; fallback: string }): { mode: string; applies: boolean; why: string }
  classifyDispatchOutcome(facts: Record<string, unknown>): { stopKind: string; stopClass: string | null }
  resolveExecutable(bin: string, env?: Record<string, string | undefined>): string | null
  buildAutoFallbackPrompt(prompt: string, opts?: { mode?: Mode; stopClass?: string }): string
  verifyAutoFallbackOutcome(input: {
    mode: Mode
    worktree: string
    beforeHead: string | null
    beforeDirty: string[] | null
    resultText?: string
    git?: GitFn
  }): { ok: boolean; why: string }
}

const mod = (await import(pathToFileURL(SCRIPT).href)) as AutoFallbackModule
const outcome = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'dispatch-outcome.mjs')).href)) as {
  violationSignal(kind: string, detail?: Record<string, unknown>): unknown
}

// ---------- fixtures ----------

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  tmpRoots.push(d)
  return d
}

const GIT_ENV: Record<string, string> = {
  GIT_AUTHOR_NAME: 'kovo-test',
  GIT_AUTHOR_EMAIL: 'kovo-test@example.invalid',
  GIT_COMMITTER_NAME: 'kovo-test',
  GIT_COMMITTER_EMAIL: 'kovo-test@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
}

function git(cwd: string, args: string[]): string {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  assert.equal(r.status, 0, `git ${args.join(' ')} failed: ${r.stderr}`)
  return r.stdout.trim()
}

/** A throwaway git worktree on `agents/af-test` with one base commit. */
function makeGitWorktree(): string {
  const wt = tmp('kovo-af-wt-')
  git(wt, ['init', '-q', '-b', 'agents/af-test'])
  writeFileSync(join(wt, 'README.md'), 'base\n')
  git(wt, ['add', 'README.md'])
  git(wt, ['commit', '-q', '-m', 'base'])
  return wt
}

interface Bins {
  claude: string
  opencode: string
  log: string
}

/**
 * Stubs. claude: logs argv, optionally leaves partial WIP (`MOCK_CLAUDE_WIP=1`), emits stream-json
 * frames with `safety_stops = MOCK_SAFETY_STOPS` (default 1), or exits `MOCK_CLAUDE_EXIT` frameless.
 * opencode: logs argv/cwd, then acts per `MOCK_OPENCODE_MODE` (commit | commit-all | fail | nocommit | dirty | text).
 */
function makeBins(): Bins {
  const dir = tmp('kovo-af-bin-')
  const log = join(dir, 'calls.jsonl')
  const logger = `
import { appendFileSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
const log = (who, extra = {}) => appendFileSync(process.env.MOCK_LOG, JSON.stringify({ who, argv: process.argv.slice(2), cwd: process.cwd(), ...extra }) + '\\n')
const git = (...a) => execFileSync('git', a, { stdio: ['ignore', 'ignore', 'inherit'] })
`
  const claude = join(dir, 'mock-claude.mjs')
  writeFileSync(
    claude,
    `#!/usr/bin/env node
${logger}
log('claude')
if (process.env.MOCK_CLAUDE_WIP === '1') writeFileSync('wip.ts', 'export const wip = 1\\n')
if (process.env.MOCK_CLAUDE_EXIT) { process.exitCode = Number(process.env.MOCK_CLAUDE_EXIT) }
else {
  const stops = Number(process.env.MOCK_SAFETY_STOPS ?? 1)
  const out = (f) => process.stdout.write(JSON.stringify(f) + '\\n')
  out({ type: 'system', subtype: 'init', model: '${EXPECTED}', session_id: 's' })
  out({ type: 'assistant', message: { model: '${EXPECTED}', role: 'assistant', content: [{ type: 'text', text: 'ok' }] } })
  out({ type: 'result', subtype: 'success', is_error: false, safety_stops: stops, result: 'claude says done',
        usage: { input_tokens: 1, output_tokens: 1, fallback_credit: null }, modelUsage: { '${EXPECTED}': { inputTokens: 1, outputTokens: 1 } } })
}
`,
  )
  const opencode = join(dir, 'mock-opencode.mjs')
  writeFileSync(
    opencode,
    `#!/usr/bin/env node
${logger}
log('opencode')
const mode = process.env.MOCK_OPENCODE_MODE || 'commit'
if (mode === 'fail') { console.log('opencode could not finish'); process.exit(3) }
if (mode === 'text') { console.log('research finding: helper lives in src/server/x.ts:10'); process.exit(0) }
if (mode === 'nocommit') { console.log('nothing to do'); process.exit(0) }
writeFileSync('feature.ts', 'export const feature = 1\\n')
if (mode === 'commit-all') git('add', '-A')
else git('add', '-A', '--', '.', ':(exclude).kovo-handoff.json')
git('commit', '-q', '-m', 'feat: finish widget stream')
if (mode === 'dirty') writeFileSync('leftover.ts', 'x\\n')
console.log('opencode finished the task')
`,
  )
  chmodSync(claude, 0o755)
  chmodSync(opencode, 0o755)
  return { claude, opencode, log }
}

interface CallLog {
  who: 'claude' | 'opencode'
  argv: string[]
  cwd: string
}

function calls(bins: Bins): CallLog[] {
  if (!existsSync(bins.log)) return []
  return readFileSync(bins.log, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l) as CallLog)
}

function runCli(args: string[], bins: Bins, extraEnv: Record<string, string> = {}) {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && !k.startsWith('CLAUDE_CODE_') && !k.startsWith('KOVO_')) env[k] = v
  }
  Object.assign(env, GIT_ENV, {
    KOVO_DISPATCH_CLAUDE_BIN: bins.claude,
    KOVO_OPENCODE_BIN: bins.opencode,
    KOVO_DISPATCH_LOG_DIR: tmp('kovo-af-logs-'),
    KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_WORKER_REGISTRY: '0',
    MOCK_LOG: bins.log,
    ...extraEnv,
  })
  return spawnSync(process.execPath, [SCRIPT, ...args], { env, encoding: 'utf8', timeout: 30_000 })
}

function doneLine(stdout: string): string {
  const line = stdout.split('\n').find((l) => l.startsWith('[dispatch-worker] DONE '))
  assert.ok(line, `no DONE line in:\n${stdout}`)
  return line
}

function readHandoff(path: string): Record<string, unknown> & { autoFallback?: Record<string, unknown> } {
  return JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown> & { autoFallback?: Record<string, unknown> }
}

const implementArgs = (wt: string, ...extra: string[]) => ['--worktree', wt, '--prompt', TASK, ...extra]

// ---------- pure helpers ----------

describe('dispatch-worker auto-fallback: option resolution', () => {
  it('defaults to none; flag wins over env; env applies when the flag is absent', () => {
    assert.equal(mod.parseArgs(['--prompt', 'p']).autoFallback, undefined)
    assert.equal(mod.resolveAutoFallback({}, {}), 'none')
    assert.equal(mod.resolveAutoFallback({}, { KOVO_DISPATCH_AUTO_FALLBACK: ' opencode ' }), 'opencode')
    assert.equal(mod.resolveAutoFallback({ autoFallback: 'none' }, { KOVO_DISPATCH_AUTO_FALLBACK: 'opencode' }), 'none')
    assert.equal(mod.parseArgs(['--prompt', 'p', '--auto-fallback=opencode']).autoFallback, 'opencode')
  })

  it('rejects invalid flag and env values', () => {
    assert.throws(() => mod.parseArgs(['--prompt', 'p', '--auto-fallback', 'sonnet']), /invalid --auto-fallback "sonnet"/)
    assert.throws(() => mod.resolveAutoFallback({}, { KOVO_DISPATCH_AUTO_FALLBACK: 'haiku' }), /invalid KOVO_DISPATCH_AUTO_FALLBACK "haiku"/)
  })

  it('applies only to the standard tier with the plain handoff ladder', () => {
    assert.deepEqual(mod.autoFallbackApplicability({ autoFallback: 'opencode', tier: 'standard', fallback: 'handoff' }).applies, true)
    assert.equal(mod.autoFallbackApplicability({ autoFallback: 'none', tier: 'standard', fallback: 'handoff' }).applies, false)
    assert.equal(mod.autoFallbackApplicability({ tier: 'standard', fallback: 'handoff' }).applies, false)
    assert.match(mod.autoFallbackApplicability({ autoFallback: 'opencode', tier: 'security-adjacent', fallback: 'handoff' }).why, /tier=security-adjacent/)
    assert.match(mod.autoFallbackApplicability({ autoFallback: 'opencode', tier: 'standard', fallback: 'opencode' }).why, /superseded/)
  })

  it('maps only genuine exit-42 stops to an auto-fallback stop class; transient / max-turns / signal are not', () => {
    const sig = outcome.violationSignal
    const cases: Array<[unknown[], { safetyStops?: number; fallbackCredit?: unknown }, string, string | null]> = [
      [[sig('safety_stops', { count: 1 })], { safetyStops: 1 }, 'safety_stop', 'safety-stop'],
      [
        [sig('is_error', { subtype: 'error_during_execution' }), sig('safety_stops', { count: 2 })],
        { safetyStops: 2 },
        'safety_stop',
        'safety-stop',
      ],
      [[sig('refusal')], {}, 'safety_stop', 'refusal'],
      [[sig('is_error', { subtype: 'policy_violation' })], {}, 'safety_stop', 'refusal'],
      [[sig('model_mismatch', { where: 'assistant', model: 'claude-opus-4-8' })], {}, 'model_downgrade', 'model-downgrade'],
      [[sig('fallback_credit')], { fallbackCredit: 12 }, 'fallback_credit', 'fallback-credit'],
      [[sig('exit', { code: 1 })], {}, 'cli_error', null],
      [[sig('no_result')], {}, 'cli_error', null],
      [[sig('is_error', { subtype: 'error_max_turns' })], {}, 'cli_error', null],
      [[sig('signal', { signal: 'SIGKILL' })], {}, 'cli_error', null],
    ]
    for (const [signals, state, kind, stopClass] of cases) {
      const o = mod.classifyDispatchOutcome({ ...state, signals })
      assert.equal(o.stopKind, kind, JSON.stringify(signals))
      assert.equal(o.stopClass, stopClass, JSON.stringify(signals))
    }
  })

  it('resolves executables by explicit path or $PATH and reports missing ones as null', () => {
    const bins = makeBins()
    assert.equal(mod.resolveExecutable(bins.opencode, {}), bins.opencode)
    assert.equal(mod.resolveExecutable('mock-opencode.mjs', { PATH: `/nonexistent:${dirname(bins.opencode)}` }), bins.opencode)
    assert.equal(mod.resolveExecutable('definitely-not-a-kovo-bin', { PATH: dirname(bins.opencode) }), null)
    assert.equal(mod.resolveExecutable(join(dirname(bins.opencode), 'calls.jsonl'), {}), null)
  })

  it('handoff note is neutral, mode-aware, and keeps the original prompt verbatim', () => {
    const impl = mod.buildAutoFallbackPrompt(TASK, { mode: 'implement', stopClass: 'safety-stop' })
    assert.ok(impl.endsWith(`--- original task ---\n\n${TASK}`))
    assert.match(impl, /stop class: safety-stop/)
    assert.match(impl, /never commit \.kovo-handoff\.json/)
    assert.match(impl, /do not push, do not touch main/)
    const ro = mod.buildAutoFallbackPrompt(TASK, { mode: 'research', stopClass: 'refusal' })
    assert.match(ro, /Do not modify, stage, or commit anything/)
    assert.doesNotMatch(ro, /Finish by committing/)
  })

  it('verifyAutoFallbackOutcome fails closed (fake git seam)', () => {
    const fakeGit = (head: string, status: string, diff = 'src/a.ts'): GitFn => (_cwd, args) =>
      args[0] === 'rev-parse' ? head : args[0] === 'status' ? status : args[0] === 'diff' ? diff : null
    const v = (mode: Mode, g: GitFn, extra: Partial<{ beforeHead: string | null; beforeDirty: string[] | null; resultText: string }> = {}) =>
      mod.verifyAutoFallbackOutcome({ mode, worktree: '/wt', beforeHead: 'a1', beforeDirty: [], resultText: 'r', git: g, ...extra }).why
    assert.equal(v('implement', fakeGit('b2', '?? .kovo-handoff.json')), 'clean-commit')
    assert.equal(v('implement', fakeGit('a1', '')), 'no-new-commit')
    assert.equal(v('implement', fakeGit('b2', ' M src/a.ts\n?? .kovo-handoff.json')), 'dirty-tree:1')
    assert.equal(v('implement', fakeGit('b2', '', 'src/a.ts\n.kovo-handoff.json')), 'handoff-record-committed')
    assert.equal(v('implement', () => null), 'not-a-git-worktree')
    assert.equal(v('research', fakeGit('a1', '')), 'clean-result')
    assert.equal(v('research', fakeGit('a1', ''), { resultText: '  ' }), 'empty-result')
    assert.equal(v('research', fakeGit('b2', '')), 'read-only-head-moved')
    assert.equal(v('review', fakeGit('a1', '?? new.ts')), 'read-only-tree-mutated')
  })
})

// ---------- CLI end to end (stub claude returns safety_stops: 1) ----------

describe('dispatch-worker auto-fallback: CLI', () => {
  it('--auto-fallback none (default): exits 42, writes the handoff, never runs opencode', () => {
    const bins = makeBins()
    const wt = makeGitWorktree()
    const head = git(wt, ['rev-parse', 'HEAD'])
    const r = runCli(implementArgs(wt), bins, { MOCK_CLAUDE_WIP: '1' })
    assert.equal(r.status, 42, r.stderr)
    assert.match(doneLine(r.stdout), /^\[dispatch-worker\] DONE status=handoff exit=42 mode=implement /)
    assert.doesNotMatch(r.stdout, /fallback=/)
    const h = readHandoff(join(wt, mod.HANDOFF_FILENAME))
    assert.match(String(h.reason), /safety_stops:1/)
    assert.equal(h.safetyStops, 1)
    assert.equal(h.autoFallback, undefined)
    assert.deepEqual(calls(bins).map((c) => c.who), ['claude'])
    assert.equal(git(wt, ['rev-parse', 'HEAD']), head)
    assert.equal(readFileSync(join(wt, 'wip.ts'), 'utf8'), 'export const wip = 1\n', 'partial work preserved')

    // explicit flag beats an env opt-in
    const bins2 = makeBins()
    const r2 = runCli(implementArgs(makeGitWorktree(), '--auto-fallback', 'none'), bins2, { KOVO_DISPATCH_AUTO_FALLBACK: 'opencode' })
    assert.equal(r2.status, 42, r2.stderr)
    assert.deepEqual(calls(bins2).map((c) => c.who), ['claude'])
  })

  it('--auto-fallback opencode + succeeding stub: self-heals on the preserved worktree, exit 0 clean-fallback', () => {
    const bins = makeBins()
    const wt = makeGitWorktree()
    const head = git(wt, ['rev-parse', 'HEAD'])
    const r = runCli(implementArgs(wt, '--auto-fallback', 'opencode'), bins, { MOCK_CLAUDE_WIP: '1' })
    assert.equal(r.status, 0, r.stderr)
    const done = doneLine(r.stdout)
    assert.match(done, /^\[dispatch-worker\] DONE status=clean-fallback exit=0 fallback=opencode mode=implement /)
    assert.match(done, /model=claude-opus-5-5,opencode-go\/deepseek-v4\.1-flash /)
    assert.match(r.stdout, /auto-fallback: opencode outcome=clean-fallback stop=safety-stop detail=clean-commit/)
    assert.match(r.stdout, /opencode finished the task/)

    const seq = calls(bins)
    assert.deepEqual(seq.map((c) => c.who), ['claude', 'opencode'])
    const claudeArgv = seq[0]!.argv
    assert.equal(claudeArgv[claudeArgv.indexOf('--model') + 1], 'opus', 'claude stays pinned to opus')
    assert.ok(!claudeArgv.some((a) => /sonnet|haiku/i.test(a)))
    const oc = seq[1]!
    // process.cwd() is physical; run-fast-tests.sh points TMPDIR at a /tmp symlink, so compare realpaths.
    assert.equal(realpathSync(oc.cwd), realpathSync(wt), 'opencode runs on the preserved worktree')
    assert.deepEqual(oc.argv.slice(0, OPENCODE_ARGS_PREFIX.length), OPENCODE_ARGS_PREFIX)
    const ocPrompt = oc.argv[OPENCODE_ARGS_PREFIX.length]!
    assert.match(ocPrompt, /^HANDOFF NOTE \(dispatch-worker auto-fallback, single job\):/)
    assert.ok(ocPrompt.includes(TASK))
    assert.doesNotMatch(ocPrompt, /safety_stops/, 'no raw reason text in the handoff note')

    assert.notEqual(git(wt, ['rev-parse', 'HEAD']), head)
    assert.equal(git(wt, ['log', '-1', '--format=%s']), 'feat: finish widget stream')
    assert.deepEqual(git(wt, ['show', '--name-only', '--format=', 'HEAD']).split('\n').sort(), ['feature.ts', 'wip.ts'])
    const h = readHandoff(join(wt, mod.HANDOFF_FILENAME))
    assert.equal(h.autoFallback?.outcome, 'clean-fallback')
    assert.equal(h.autoFallback?.tool, 'opencode')
    assert.equal(h.autoFallback?.head, git(wt, ['rev-parse', 'HEAD']))
  })

  it('KOVO_DISPATCH_AUTO_FALLBACK=opencode opts in without the flag', () => {
    const bins = makeBins()
    const r = runCli(implementArgs(makeGitWorktree()), bins, { KOVO_DISPATCH_AUTO_FALLBACK: 'opencode' })
    assert.equal(r.status, 0, r.stderr)
    assert.match(doneLine(r.stdout), /status=clean-fallback exit=0 fallback=opencode /)
  })

  it('--auto-fallback opencode + failing stub: preserves the worktree and exits 42', () => {
    const bins = makeBins()
    const wt = makeGitWorktree()
    const head = git(wt, ['rev-parse', 'HEAD'])
    const r = runCli(implementArgs(wt, '--auto-fallback', 'opencode'), bins, { MOCK_CLAUDE_WIP: '1', MOCK_OPENCODE_MODE: 'fail' })
    assert.equal(r.status, 42, r.stderr)
    assert.match(doneLine(r.stdout), /^\[dispatch-worker\] DONE status=handoff exit=42 fallback=opencode-failed /)
    assert.match(r.stdout, /auto-fallback: opencode outcome=failed stop=safety-stop detail=opencode-exit:3/)
    assert.deepEqual(calls(bins).map((c) => c.who), ['claude', 'opencode'])
    assert.equal(git(wt, ['rev-parse', 'HEAD']), head)
    assert.equal(readFileSync(join(wt, 'wip.ts'), 'utf8'), 'export const wip = 1\n')
    assert.deepEqual(readdirSync(wt).filter((f) => f !== '.git').sort(), [mod.HANDOFF_FILENAME, 'README.md', 'wip.ts'].sort())
    const h = readHandoff(join(wt, mod.HANDOFF_FILENAME))
    assert.match(String(h.reason), /safety_stops:1/)
    assert.equal(h.autoFallback?.outcome, 'failed')
    assert.equal(h.nextTier, 'gemini-neon')
  })

  it('rejects an exit-0 opencode run that leaves no commit, a dirty tree, or commits the handoff record', () => {
    for (const [modeEnv, why] of [['nocommit', 'no-new-commit'], ['dirty', 'dirty-tree:1'], ['commit-all', 'handoff-record-committed']] as const) {
      const bins = makeBins()
      const r = runCli(implementArgs(makeGitWorktree(), '--auto-fallback', 'opencode'), bins, { MOCK_OPENCODE_MODE: modeEnv })
      assert.equal(r.status, 42, `${modeEnv}: ${r.stderr}`)
      assert.match(r.stdout, new RegExp(`outcome=rejected stop=safety-stop detail=${why}`), modeEnv)
    }
  })

  it('missing opencode binary: exits 42 without spawning anything', () => {
    const bins = makeBins()
    const wt = makeGitWorktree()
    const r = runCli(implementArgs(wt, '--auto-fallback', 'opencode'), bins, { KOVO_OPENCODE_BIN: join(tmp('kovo-af-none-'), 'opencode') })
    assert.equal(r.status, 42, r.stderr)
    assert.match(r.stdout, /fallback=opencode-failed/)
    assert.match(r.stdout, /outcome=unavailable/)
    assert.deepEqual(calls(bins).map((c) => c.who), ['claude'])
    assert.equal(readHandoff(join(wt, mod.HANDOFF_FILENAME)).autoFallback?.outcome, 'unavailable')
  })

  it('persistent transient failure (not a safety stop) never triggers opencode', () => {
    const bins = makeBins()
    const r = runCli(implementArgs(makeGitWorktree(), '--auto-fallback', 'opencode'), bins, { MOCK_CLAUDE_EXIT: '1' })
    assert.equal(r.status, 42, r.stderr)
    assert.deepEqual(calls(bins).map((c) => c.who), ['claude', 'claude'], 'one transient retry, then plain handoff')
    assert.doesNotMatch(r.stdout, /fallback=/)
  })

  it('a clean Opus session never runs opencode (not sticky across jobs)', () => {
    const bins = makeBins()
    const wt = makeGitWorktree()
    assert.equal(runCli(implementArgs(wt, '--auto-fallback', 'opencode'), bins).status, 0)
    assert.deepEqual(calls(bins).map((c) => c.who), ['claude', 'opencode'])
    const r = runCli(implementArgs(makeGitWorktree(), '--auto-fallback', 'opencode'), bins, { MOCK_SAFETY_STOPS: '0' })
    assert.equal(r.status, 0, r.stderr)
    assert.match(doneLine(r.stdout), /^\[dispatch-worker\] DONE status=clean exit=0 mode=implement /)
    assert.deepEqual(calls(bins).map((c) => c.who), ['claude', 'opencode', 'claude'], 'next job starts back on Opus only')
  })

  it('research mode: clean text result exits 0 and the handoff stays outside the repo', () => {
    const bins = makeBins()
    const wt = makeGitWorktree()
    const handoffDir = tmp('kovo-af-research-')
    const r = runCli(['--mode', 'research', '--worktree', wt, '--prompt', 'Where is the helper?', '--auto-fallback', 'opencode'], bins, {
      MOCK_OPENCODE_MODE: 'text',
      KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: handoffDir,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(doneLine(r.stdout), /status=clean-fallback exit=0 fallback=opencode mode=research /)
    assert.match(r.stdout, /research finding: helper lives/)
    const ocPrompt = calls(bins)[1]!.argv[OPENCODE_ARGS_PREFIX.length]!
    assert.ok(ocPrompt.startsWith('READ-ONLY RESEARCH TASK'), 'research directive stays first')
    assert.equal(existsSync(join(wt, mod.HANDOFF_FILENAME)), false)
    const [rec] = readdirSync(handoffDir)
    assert.equal(readHandoff(join(handoffDir, rec!)).autoFallback?.outcome, 'clean-fallback')
    assert.equal(git(wt, ['status', '--porcelain']), '')
  })

  it('--dry-run shows the configured autoFallback mode and spawns nothing', () => {
    const bins = makeBins()
    const wt = makeGitWorktree()
    const plan = (args: string[], env: Record<string, string> = {}) => {
      const r = runCli([...implementArgs(wt), '--dry-run', ...args], bins, env)
      assert.equal(r.status, 0, r.stderr)
      return (JSON.parse(r.stdout) as { autoFallback: Record<string, unknown> }).autoFallback
    }
    assert.deepEqual(plan([]), { mode: 'none', applies: false, why: 'disabled', sticky: false })
    const on = plan(['--auto-fallback', 'opencode'])
    assert.equal(on.mode, 'opencode')
    assert.equal(on.applies, true)
    assert.equal(on.binAvailable, true)
    assert.equal(on.command, bins.opencode)
    assert.deepEqual(on.onClean, { exitCode: 0, status: 'clean-fallback' })
    assert.deepEqual(on.onFailure, { exitCode: 42, status: 'handoff' })
    assert.equal(plan([], { KOVO_DISPATCH_AUTO_FALLBACK: 'opencode' }).mode, 'opencode')
    assert.match(String(plan(['--auto-fallback', 'opencode', '--fallback', 'opencode']).why), /superseded/)
    assert.equal(plan(['--auto-fallback', 'opencode'], { KOVO_OPENCODE_BIN: '/nonexistent/opencode' }).binAvailable, false)
    assert.deepEqual(calls(bins), [])
    assert.equal(existsSync(join(wt, mod.HANDOFF_FILENAME)), false)

    const bad = runCli([...implementArgs(wt), '--dry-run'], bins, { KOVO_DISPATCH_AUTO_FALLBACK: 'sonnet' })
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /invalid KOVO_DISPATCH_AUTO_FALLBACK "sonnet"/)
  })
})

/**
 * VELOCITY c — fail-fast worker gate, `--preflight`, warm merge slots, and the batched merge train.
 *
 *  1. `scripts/worker-gate.sh` fail-fast: a static check failure kills the fast-suite process group
 *     (a stub `run-fast-tests.sh` that sleeps 60s) and returns FAIL in < 5s, still printing every
 *     sibling static result; a sibling that outlives `KOVO_GATE_FAILFAST_GRACE_S` is ABORTED.
 *  2. `scripts/worker-gate.sh --preflight`: runs every static/trailer/tsc/unwired check, never starts
 *     the fast suites, exits < 20s, and catches a deliberate static failure.
 *  3. `scripts/merge-stream.sh --train` on an isolated git repo with the real main-ref guard
 *     (`.githooks/reference-transaction`): clean branches land with valid `refs/notes/merge-gate`
 *     notes, a gate-failing branch is bisected out, a conflicting branch is ejected, and an
 *     unreviewed confirmation-kernel branch is excluded (`TRAIN_SKIP_KERNEL`) — never gated around.
 *  4. Warm merge slots: fixed `flock`-guarded slot reused across runs, reset to a clean tree while
 *     keeping `.kovo/` caches; a busy slot falls back to a throw-away mktemp worktree.
 *  5. Plan J2b: `main` moving while the gate runs (BASE_MOVED) re-merges + re-gates ONCE
 *     (`KOVO_MERGE_BASE_MOVED_RETRIES=0` disables it), the CAS fast-forward runs under the short
 *     `<git-common-dir>/kovo-ref-update.lock` flock, and a successful landing fires
 *     `scripts/sync-remote-main.mjs --async` (skipped under `KOVO_NO_REMOTE_SYNC=1`).
 *
 * All repos are hermetic temp repos with stub check scripts (no 600-file suite, no network).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const WORKER_GATE_SH = join(REPO_ROOT, 'scripts/worker-gate.sh')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const MAIN_GUARD_HOOK = join(REPO_ROOT, '.githooks/reference-transaction')

// Every script worker-gate.sh invokes as a static/unwired check (stubbed in the mini repo).
const GATE_CHECK_STUBS = [
  'check-v8-contamination.ts',
  'check-fixture-contamination.ts',
  'check-direct-db-writes.ts',
  'check-run-scoped-state.ts',
  'check-clones.ts',
  'check-function-growth.ts',
  'check-test-shape.ts',
  'check-security-optional.ts',
  'check-empty-catch.ts',
  'check-exhaustive.ts',
  'check-kernel-purity.ts',
  'check-layer-boundaries.ts',
  'check-boundaries-fast.ts',
  'check-no-prose-regex.ts',
  'check-extension-footprint.ts',
  'check-prod-deps.ts',
  'check-contract-change.ts',
  'check-verdict-flip.ts',
  'check-fix-provenance.ts',
  'check-unwired.ts',
] as const

type TestCtx = { after: (fn: () => void) => void }

function makeTempDir(t: TestCtx, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gitIn(cwd: string) {
  return (...args: string[]) =>
    execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

function initRepo(t: TestCtx, prefix: string) {
  const repo = makeTempDir(t, prefix)
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'velocity-test@example.invalid')
  git('config', 'user.name', 'Velocity Tester')
  git('config', 'commit.gpgsign', 'false')
  return { repo, git }
}

interface SpawnResult { status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }

/**
 * Async `spawnSync` equivalent. The describes below declare `{ concurrency: true }`; a synchronous spawn would
 * block the event loop and silently serialize them, so every gate / merge-stream run goes through this.
 */
function spawnAsync(cmd: string, args: string[], opts: { cwd: string; env: NodeJS.ProcessEnv; timeout: number }): Promise<SpawnResult> {
  return new Promise((resolveRun, reject) => {
    const child = spawn(cmd, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (d: string) => { stdout += d })
    child.stderr.setEncoding('utf8').on('data', (d: string) => { stderr += d })
    child.on('error', reject)
    child.on('close', (status, signal) => resolveRun({ status, signal, stdout, stderr }))
  })
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

/**
 * Mini repo carrying the REAL worker-gate.sh plus stub checks. Stubs honour:
 *   STUB_FAIL=<script>  -> that stub exits 1
 *   STUB_SLOW=<script>  -> that stub sleeps 30s before passing
 * The fast-suite stub records `<bash pid> <sleep pid>` into FAST_PID_FILE then sleeps FAST_SLEEP_S.
 */
function createGateRepo(t: TestCtx) {
  const { repo, git } = initRepo(t, 'vel-gate-')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  copyFileSync(WORKER_GATE_SH, join(repo, 'scripts/worker-gate.sh'))
  writeFileSync(join(repo, '.gitignore'), '/.kovo/\n')
  writeFileSync(
    join(repo, 'package.json'),
    JSON.stringify({ name: 'vel-gate', private: true, type: 'module', scripts: { check: 'node -e "process.exit(0)"' } }) + '\n',
  )
  for (const name of GATE_CHECK_STUBS) {
    writeFileSync(
      join(repo, 'scripts', name),
      `const me = ${JSON.stringify(name)}\n` +
        `if (process.env.STUB_SLOW === me) await new Promise((r) => setTimeout(r, 30000))\n` +
        `if (process.env.STUB_FAIL === me) { console.log('STUB_FAILURE: ' + me); process.exit(1) }\n` +
        `console.log('PASS: ' + me)\n`,
    )
  }
  writeFileSync(
    join(repo, 'scripts/run-fast-tests.sh'),
    '#!/usr/bin/env bash\n' +
      'sleep "${FAST_SLEEP_S:-60}" &\n' +
      'echo "$$ $!" >"${FAST_PID_FILE:?}"\n' +
      'wait\n' +
      'echo "FAST_SUITES_DONE"\n',
  )
  chmodSync(join(repo, 'scripts/run-fast-tests.sh'), 0o755)
  writeFileSync(
    join(repo, 'src/server/execution.ts'),
    'export function evaluateDispatchStop() {}\nexport function planMultiTrialExpansion() {}\n',
  )
  writeFileSync(
    join(repo, 'src/server/store.ts'),
    "export const a = 'invariant.confirmation_evidence'\nexport const b = 'findings_confirmation_evidence_insert'\nexport function enforceConfirmationEvidence() {}\n",
  )
  git('add', '.')
  git('commit', '-q', '-m', 'mini gate repo')
  return { repo, git }
}

async function runGate(repo: string, args: string[], env: Record<string, string>) {
  const fullEnv: NodeJS.ProcessEnv = { ...process.env, KOVO_TSC_INCREMENTAL: '0', ...env }
  delete fullEnv.KOVO_GATE_FULL
  delete fullEnv.KOVO_GATE_BASE_REF
  delete fullEnv.KOVO_CONTRACT_BASE
  const started = Date.now()
  const res = await spawnAsync('bash', ['scripts/worker-gate.sh', ...args], {
    cwd: repo,
    env: fullEnv,
    timeout: 90_000,
  })
  return { ...res, ms: Date.now() - started, out: `${res.stdout}\n${res.stderr}` }
}

describe('VELOCITY c: worker-gate fail-fast + --preflight', { concurrency: true }, () => {
  test('static failure kills the 60s fast-suite process group and FAILs in < 5s, printing every sibling result', async (t) => {
    const { repo } = createGateRepo(t)
    const pidFile = join(makeTempDir(t, 'vel-pid-'), 'fast.pid')
    const res = await runGate(repo, [], { STUB_FAIL: 'check-clones.ts', FAST_PID_FILE: pidFile })

    assert.notEqual(res.status, 0, `gate must FAIL:\n${res.out}`)
    assert.ok(res.ms < 5000, `fail-fast must return in < 5s, took ${res.ms}ms:\n${res.out}`)
    assert.match(res.out, /mode=full/)
    assert.match(res.out, /FAILED: clone & safety-primitive dedup ratchet/)
    assert.match(res.out, /STUB_FAILURE: check-clones\.ts/)
    assert.match(res.out, /FAIL-FAST — 'clone & safety-primitive dedup ratchet' failed; killing fast suites/)
    assert.match(res.out, /fast-tests: KILLED \(fail-fast/)
    assert.doesNotMatch(res.out, /FAST_SUITES_DONE/)
    assert.match(res.out, /worker-gate: FAIL/)
    // Every other static check still ran and reported (all static issues visible in one run).
    for (const name of GATE_CHECK_STUBS) {
      if (name === 'check-clones.ts') continue
      assert.ok(res.out.includes(`PASS: ${name}`), `sibling ${name} must still report:\n${res.out}`)
    }
    // The fast-suite subtree (bash + its sleep 60 child) is dead.
    assert.ok(existsSync(pidFile), 'fast-suite stub must have started before the kill')
    for (const pid of readFileSync(pidFile, 'utf8').trim().split(/\s+/).map(Number)) {
      assert.equal(isAlive(pid), false, `fast-suite process ${pid} must be killed`)
    }
  })

  test('a sibling static check outliving the fail-fast grace is ABORTED (never reported as PASS)', async (t) => {
    const { repo } = createGateRepo(t)
    const pidFile = join(makeTempDir(t, 'vel-pid-'), 'fast.pid')
    const res = await runGate(repo, [], {
      STUB_FAIL: 'check-v8-contamination.ts',
      STUB_SLOW: 'check-exhaustive.ts',
      KOVO_GATE_FAILFAST_GRACE_S: '1',
      FAST_PID_FILE: pidFile,
    })
    assert.notEqual(res.status, 0)
    assert.ok(res.ms < 5000, `grace-bounded fail-fast must return in < 5s, took ${res.ms}ms:\n${res.out}`)
    assert.match(res.out, /FAILED: v8 anti-contamination lint/)
    assert.match(res.out, /ABORTED \(fail-fast\): exhaustive union switch lint/)
    assert.ok(!res.out.includes('PASS: check-exhaustive.ts'))
  })

  test('all-green full gate still waits for the fast suites and PASSes (no false kill)', async (t) => {
    const { repo } = createGateRepo(t)
    const pidFile = join(makeTempDir(t, 'vel-pid-'), 'fast.pid')
    const res = await runGate(repo, [], { FAST_SLEEP_S: '1', FAST_PID_FILE: pidFile })
    assert.equal(res.status, 0, `all-green gate must PASS:\n${res.out}`)
    assert.match(res.out, /FAST_SUITES_DONE/)
    assert.match(res.out, /worker-gate: PASS/)
  })

  test('--preflight skips the fast suites, runs every static check + typecheck, exits < 20s, and catches a static failure', async (t) => {
    const { repo } = createGateRepo(t)
    const pidFile = join(makeTempDir(t, 'vel-pid-'), 'fast.pid')

    const bad = await runGate(repo, ['--preflight'], { STUB_FAIL: 'check-fix-provenance.ts', FAST_PID_FILE: pidFile })
    assert.notEqual(bad.status, 0, `preflight must catch the static failure:\n${bad.out}`)
    assert.ok(bad.ms < 20_000, `preflight must exit < 20s, took ${bad.ms}ms`)
    assert.match(bad.out, /FAILED: fix provenance trailer guard/)
    assert.match(bad.out, /worker-gate: PREFLIGHT FAIL/)
    assert.equal(existsSync(pidFile), false, 'preflight must never start run-fast-tests.sh')

    const good = await runGate(repo, ['--preflight'], { FAST_PID_FILE: pidFile })
    assert.equal(good.status, 0, `clean preflight must PASS:\n${good.out}`)
    assert.ok(good.ms < 20_000, `preflight must exit < 20s, took ${good.ms}ms`)
    assert.match(good.out, /preflight=1/)
    assert.match(good.out, /PASS: typecheck/)
    assert.match(good.out, /fast-tests: SKIPPED \(--preflight/)
    assert.match(good.out, /worker-gate: PREFLIGHT PASS/)
    for (const name of GATE_CHECK_STUBS) {
      assert.ok(good.out.includes(`PASS: ${name}`), `preflight must run ${name}`)
    }
    assert.equal(existsSync(pidFile), false, 'preflight must never start run-fast-tests.sh')

    const combo = await runGate(repo, ['--preflight', '--full'], {})
    assert.equal(combo.status, 2, '--preflight --full must be rejected')
  })
})

// ================================================================================================
// merge-stream.sh --train + warm slots
// ================================================================================================

function commitFile(git: (...a: string[]) => string, repo: string, rel: string, body: string, msg: string) {
  mkdirSync(join(repo, rel, '..'), { recursive: true })
  writeFileSync(join(repo, rel), body)
  git('add', rel)
  git('commit', '-q', '-m', msg)
}

function noteIsValid(git: (...a: string[]) => string, sha: string): boolean {
  let note = ''
  try {
    note = git('notes', '--ref=refs/notes/merge-gate', 'show', sha)
  } catch {
    return false
  }
  const tree = git('rev-parse', `${sha}^{tree}`)
  return note.split('\n').some((l) => new RegExp(`^merge-gate: PASS [a-f0-9]{16,64} ${tree}$`).test(l))
}

function createTrainRepo(t: TestCtx) {
  const { repo, git } = initRepo(t, 'vel-train-')
  mkdirSync(join(repo, '.githooks'), { recursive: true })
  copyFileSync(MAIN_GUARD_HOOK, join(repo, '.githooks/reference-transaction'))
  chmodSync(join(repo, '.githooks/reference-transaction'), 0o755)
  writeFileSync(join(repo, 'shared.txt'), 'base\n')
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), 'export const ruleVersion = 1\n')
  git('add', '.')
  git('commit', '-q', '-m', 'initial main')
  const baseSha = git('rev-parse', 'main')

  git('checkout', '-q', '-b', 'feat/a')
  commitFile(git, repo, 'shared.txt', 'A\n', 'a: edit shared')
  commitFile(git, repo, 'a.txt', 'a\n', 'a: add a.txt')

  git('checkout', '-q', '-b', 'feat/bad', 'main')
  commitFile(git, repo, 'bad.txt', 'gate must reject this tree\n', 'bad: add gate-failing file')

  git('checkout', '-q', '-b', 'feat/conflict', 'main')
  commitFile(git, repo, 'shared.txt', 'C\n', 'conflict: edit shared differently')

  git('checkout', '-q', '-b', 'feat/b', 'main')
  commitFile(git, repo, 'b.txt', 'b\n', 'b: add b.txt')

  git('checkout', '-q', '-b', 'feat/kernel', 'main')
  commitFile(git, repo, 'src/server/oracle-invariants.ts', 'export const ruleVersion = 2\n', 'fix(oracle): unreviewed kernel edit')

  git('checkout', '-q', 'main')
  // Main-ref guard active AFTER setup: every main update must carry a valid merge-gate note.
  git('config', 'core.hooksPath', '.githooks')
  return { repo, git, baseSha }
}

function runMergeStream(repo: string, args: string[], env: Record<string, string>): Promise<SpawnResult> {
  // Progress assertions below need the full stream (merge-stream.sh is quiet by default).
  // KOVO_NO_REMOTE_SYNC=1: never fire a real post-landing pool sync from a test (overridable per test).
  const fullEnv: NodeJS.ProcessEnv = { ...process.env, KOVO_MERGE_STREAM_VERBOSE: '1', KOVO_NO_REMOTE_SYNC: '1', ...env }
  delete fullEnv.KOVO_MAIN_GUARD_OVERRIDE
  delete fullEnv.KOVO_GATE_FULL
  return spawnAsync('bash', [MERGE_STREAM_SH, ...args], { cwd: repo, env: fullEnv, timeout: 120_000 })
}

describe('VELOCITY c: merge-stream.sh --train + warm merge slots', { concurrency: true }, () => {
  test('train lands clean branches with valid merge-gate notes, bisects out the failing one, ejects conflict, skips unreviewed kernel', async (t) => {
    const { repo, git, baseSha } = createTrainRepo(t)
    const stateDir = makeTempDir(t, 'vel-state-')
    const slotsDir = makeTempDir(t, 'vel-slots-')
    const env = { KOVO_GATE_STATE_DIR: stateDir, KOVO_MERGE_SLOTS_DIR: slotsDir, KOVO_MERGE_WARM_SLOTS: '1' }

    // Guard sanity: a direct, un-noted main update is refused.
    const unnoted = git('rev-parse', 'feat/b')
    assert.throws(() => git('update-ref', 'refs/heads/main', unnoted, baseSha), /main-guard|REFUSED|reference-transaction|aborted/i)
    assert.equal(git('rev-parse', 'main'), baseSha)

    const res = await runMergeStream(
      repo,
      ['--train', 'feat/a', 'feat/bad', 'feat/conflict', 'feat/b', 'feat/kernel', '--base', 'main', '--skip-ci-check',
        '--gate-cmd', 'test ! -e bad.txt', '--json'],
      env,
    )
    const out = `${res.stdout}\n${res.stderr}`
    assert.equal(res.status, 1, `partial train exits 1:\n${out}`)
    const summary = JSON.parse(res.stdout) as {
      ok: boolean
      status: string
      merged: string[]
      failed: string[]
      conflict: string[]
      skippedKernel: string[]
      landings: string[]
      gateRuns: number
      newSha: string
    }
    // One structured comparison carrying the full transcript: a bare per-array deepEqual only
    // reports `+ []`, hiding which bucket a branch was diverted into and why.
    assert.deepEqual(
      {
        status: summary.status,
        merged: [...summary.merged].sort(),
        failed: summary.failed,
        conflict: summary.conflict,
        skippedKernel: summary.skippedKernel,
      },
      {
        status: 'TRAIN_PARTIAL',
        merged: ['feat/a', 'feat/b'],
        failed: ['feat/bad'],
        conflict: ['feat/conflict'],
        skippedKernel: ['feat/kernel'],
      },
      `train buckets:\n${out}`,
    )
    assert.match(res.stderr, /TRAIN_SKIP_KERNEL feat\/kernel/)
    assert.match(res.stderr, /TRAIN_EJECT_CONFLICT feat\/conflict/)
    assert.match(res.stderr, /TRAIN_EJECT_FAILED feat\/bad/)
    assert.match(res.stderr, /TRAIN_MERGED=feat\/a,feat\/b TRAIN_FAILED=feat\/bad TRAIN_CONFLICT=feat\/conflict TRAIN_SKIP_KERNEL=feat\/kernel/)
    // full train + [a,bad] + [a] + [bad] + [b]: "[bad] after [a] landed" is re-gated (never ejected untested).
    assert.equal(summary.gateRuns, 5)

    const mainSha = git('rev-parse', 'main')
    assert.equal(summary.newSha, mainSha)
    const tree = git('ls-tree', '--name-only', '-r', 'main').split('\n')
    assert.ok(tree.includes('a.txt') && tree.includes('b.txt'), `clean branches landed: ${tree.join(',')}`)
    assert.ok(!tree.includes('bad.txt'), 'failing branch must not land')
    assert.equal(git('show', 'main:shared.txt'), 'A')
    assert.equal(git('show', 'main:src/server/oracle-invariants.ts'), 'export const ruleVersion = 1')
    assert.equal(git('merge-base', '--is-ancestor', baseSha, 'main'), '')
    // Every landing fast-forwarded through the guard with a valid note on its tip.
    assert.ok(summary.landings.length >= 1)
    for (const sha of summary.landings) assert.ok(noteIsValid(git, sha), `landing ${sha} needs a valid merge-gate note`)
    assert.ok(noteIsValid(git, mainSha))

    // Warm slot persisted (registered, detached, clean) for reuse.
    const slot = readdirSync(slotsDir).map((ns) => join(slotsDir, ns, 'slot-1')).find((p) => existsSync(p))
    assert.ok(slot, `warm slot must persist under ${slotsDir}`)
    assert.ok(git('worktree', 'list', '--porcelain').includes(`worktree ${realpathSync(slot)}`))
  })

  test('single-branch merge reuses the warm slot (clean reset, .kovo kept), and a busy slot falls back to mktemp', async (t) => {
    const { repo, git, baseSha } = createTrainRepo(t)
    const stateDir = makeTempDir(t, 'vel-state-')
    const slotsDir = makeTempDir(t, 'vel-slots-')
    const env = {
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_MERGE_SLOTS_DIR: slotsDir,
      KOVO_MERGE_WARM_SLOTS: '1',
      KOVO_MERGE_SLOT_COUNT: '1',
    }
    const gate = ['--skip-ci-check', '--skip-kernel-review', '--gate-cmd', 'test ! -e stray.txt && test ! -e bad.txt']

    const first = await runMergeStream(repo, ['feat/b', '--base', 'main', ...gate, '--json'], env)
    assert.equal(first.status, 0, `first merge failed:\n${first.stdout}\n${first.stderr}`)
    assert.match(first.stderr, /created warm merge slot/)
    assert.ok(noteIsValid(git, git('rev-parse', 'main')))
    const ns = readdirSync(slotsDir).find((d) => existsSync(join(slotsDir, d, 'slot-1')))
    assert.ok(ns)
    const slot = join(slotsDir, ns, 'slot-1')

    // Dirty the slot: stray untracked file (must be cleaned) + .kovo cache (must survive).
    writeFileSync(join(slot, 'stray.txt'), 'leftover\n')
    mkdirSync(join(slot, '.kovo'), { recursive: true })
    writeFileSync(join(slot, '.kovo/tsc.tsbuildinfo'), '{"fileNames":[]}\n')

    const second = await runMergeStream(repo, ['feat/a', '--base', 'main', ...gate, '--json'], env)
    assert.equal(second.status, 0, `warm-slot merge failed:\n${second.stdout}\n${second.stderr}`)
    assert.match(second.stderr, /reusing warm merge slot/)
    assert.equal(existsSync(join(slot, 'stray.txt')), false, 'slot reset must remove untracked files')
    assert.equal(existsSync(join(slot, '.kovo/tsc.tsbuildinfo')), true, 'slot reset must keep .kovo caches warm')
    const parsed = JSON.parse(second.stdout) as { status: string; newSha: string }
    assert.equal(parsed.status, 'PASS')
    assert.equal(git('rev-parse', 'main'), parsed.newSha)
    assert.ok(noteIsValid(git, parsed.newSha))
    assert.notEqual(parsed.newSha, baseSha)

    // Busy slot (lock held elsewhere) -> throw-away mktemp worktree, still gated + stamped.
    const lockFile = join(slotsDir, ns, 'slot-1.lock')
    const holder = spawn('flock', [lockFile, '-c', 'echo locked; sleep 30'], {
      stdio: ['ignore', 'pipe', 'ignore'],
      detached: true,
    })
    const releaseLock = () => {
      try {
        process.kill(-holder.pid!, 'SIGKILL')
      } catch {
        // already gone
      }
    }
    t.after(releaseLock)
    await new Promise<void>((resolveLock, reject) => {
      holder.stdout.on('data', (d: Buffer) => { if (d.toString().includes('locked')) resolveLock() })
      holder.on('error', reject)
    })
    git('checkout', '-q', '-b', 'feat/c', 'main')
    commitFile(git, repo, 'c.txt', 'c\n', 'c: add c.txt')
    git('checkout', '-q', 'main')
    const third = await runMergeStream(repo, ['feat/c', '--base', 'main', ...gate, '--json'], env)
    releaseLock()
    assert.equal(third.status, 0, `busy-slot fallback merge failed:\n${third.stdout}\n${third.stderr}`)
    assert.doesNotMatch(third.stderr, /warm merge slot/)
    assert.equal(git('show', 'main:c.txt'), 'c')
    assert.ok(noteIsValid(git, git('rev-parse', 'main')))
    // The throw-away worktree was removed; only main + the warm slot remain registered.
    assert.equal(git('worktree', 'list', '--porcelain').split('\n').filter((l) => l.startsWith('worktree ')).length, 2)
  })

  test('all-green train fast-forwards main exactly once with a single gate run', async (t) => {
    const { repo, git } = createTrainRepo(t)
    const stateDir = makeTempDir(t, 'vel-state-')
    const slotsDir = makeTempDir(t, 'vel-slots-')
    const res = await runMergeStream(
      repo,
      ['--train', 'feat/a', 'feat/b', '--base', 'main', '--skip-ci-check', '--gate-cmd', 'test ! -e bad.txt', '--json'],
      { KOVO_GATE_STATE_DIR: stateDir, KOVO_MERGE_SLOTS_DIR: slotsDir, KOVO_MERGE_WARM_SLOTS: '1' },
    )
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    const summary = JSON.parse(res.stdout) as { status: string; gateRuns: number; landings: string[]; newSha: string }
    assert.equal(summary.status, 'TRAIN_PASS')
    assert.equal(summary.gateRuns, 1)
    assert.equal(summary.landings.length, 1)
    assert.equal(git('rev-parse', 'main'), summary.newSha)
    assert.ok(noteIsValid(git, summary.newSha))
  })

  test('train respects main-red.lock exactly like single-branch mode', async (t) => {
    const { repo, git, baseSha } = createTrainRepo(t)
    const stateDir = makeTempDir(t, 'vel-state-')
    writeFileSync(join(stateDir, 'main-red.lock'), 'reason=test red\n')
    const res = await runMergeStream(
      repo,
      ['--train', 'feat/a', 'feat/b', '--base', 'main', '--skip-ci-check', '--gate-cmd', 'true', '--json'],
      { KOVO_GATE_STATE_DIR: stateDir, KOVO_MERGE_WARM_SLOTS: '0' },
    )
    assert.equal(res.status, 1)
    assert.equal((JSON.parse(res.stdout) as { status: string }).status, 'BLOCKED_RED_MAIN')
    assert.equal(git('rev-parse', 'main'), baseSha)
  })
})

// ================================================================================================
// Plan J2b: BASE_MOVED auto-retry, ref-update flock, post-landing remote sync hook
// ================================================================================================

/**
 * Train repo with `main` detached in the primary checkout (so landings go through the flock-guarded
 * `git update-ref` path) plus `feat/sibling`, which the gate command lands "concurrently" exactly once
 * (first gate run) via an audited main-guard override — simulating another merge winning the race.
 */
function createRaceRepo(t: TestCtx) {
  const ctx = createTrainRepo(t)
  const { repo, git } = ctx
  git('checkout', '-q', '-b', 'feat/sibling', 'main')
  commitFile(git, repo, 'sibling.txt', 'sibling\n', 'sibling: lands while the gate runs')
  git('checkout', '-q', '--detach', 'main')
  const dir = makeTempDir(t, 'vel-race-')
  const env = {
    KOVO_GATE_STATE_DIR: dir,
    KOVO_MERGE_WARM_SLOTS: '0',
    RACE_REPO: repo,
    RACE_MARK: join(dir, 'raced'),
    RACE_COUNT: join(dir, 'gate-runs'),
    RACE_SIBLING: git('rev-parse', 'feat/sibling'),
    RACE_BASE: ctx.baseSha,
  }
  const gateCmd = [
    'echo run >> "$RACE_COUNT"',
    'if [ ! -e "$RACE_MARK" ]; then : > "$RACE_MARK"; KOVO_MAIN_GUARD_OVERRIDE=1 KOVO_MAIN_GUARD_OVERRIDE_REASON=race-test git -C "$RACE_REPO" update-ref refs/heads/main "$RACE_SIBLING" "$RACE_BASE"; fi',
    'test ! -e bad.txt',
  ].join('; ')
  const gateRuns = () => (existsSync(env.RACE_COUNT) ? readFileSync(env.RACE_COUNT, 'utf8').trim().split('\n').length : 0)
  return { ...ctx, env, gateCmd, gateRuns }
}

describe('Plan J2b: merge-stream.sh BASE_MOVED retry + remote sync hook', { concurrency: true }, () => {
  test('main moving during the gate re-merges onto the new main and re-gates once, landing a gated tip', async (t) => {
    const { repo, git, env, gateCmd, gateRuns } = createRaceRepo(t)
    // Quiet (default) mode: the re-exec must restore stdout/stderr from the merge-log redirection.
    const logDir = join(env.KOVO_GATE_STATE_DIR, 'merge-logs')
    const res = await runMergeStream(
      repo,
      ['feat/b', '--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', gateCmd, '--json'],
      { ...env, KOVO_MERGE_STREAM_VERBOSE: '0', KOVO_MERGE_LOG_DIR: logDir },
    )
    const out = `${res.stdout}\n${res.stderr}`
    assert.equal(res.status, 0, `BASE_MOVED must auto-retry and PASS:\n${out}`)
    assert.match(res.stderr, /BASE_MOVED retry 1\/1: re-merging 'feat\/b' onto the new 'main' and re-gating/)
    assert.equal(gateRuns(), 2, 'the re-merged tree is gated again (never landed ungated)')
    const parsed = JSON.parse(res.stdout.trim()) as { status: string; oldSha: string; newSha: string }
    assert.equal(parsed.status, 'PASS')
    assert.equal(parsed.oldSha, env.RACE_SIBLING, 'the retry merged onto the moved main')
    assert.equal(git('rev-parse', 'main'), parsed.newSha)
    assert.equal(git('show', 'main:sibling.txt'), 'sibling')
    assert.equal(git('show', 'main:b.txt'), 'b')
    assert.ok(noteIsValid(git, parsed.newSha), 'retried landing carries a valid merge-gate note')
    const common = git('rev-parse', '--path-format=absolute', '--git-common-dir')
    assert.ok(existsSync(join(common, 'kovo-ref-update.lock')), 'fast-forward ran under the repo-wide ref-update flock')
    assert.equal(readdirSync(logDir).filter((f) => f.endsWith('.log')).length, 2, 'one quiet log per attempt')
  })

  test('KOVO_MERGE_BASE_MOVED_RETRIES=0 reports BASE_MOVED and leaves the moved main untouched', async (t) => {
    const { repo, git, env, gateCmd, gateRuns } = createRaceRepo(t)
    const res = await runMergeStream(
      repo,
      ['feat/b', '--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', gateCmd, '--json'],
      { ...env, KOVO_MERGE_BASE_MOVED_RETRIES: '0' },
    )
    assert.equal(res.status, 1, `${res.stdout}\n${res.stderr}`)
    assert.equal((JSON.parse(res.stdout.trim()) as { status: string }).status, 'BASE_MOVED')
    assert.doesNotMatch(res.stderr, /BASE_MOVED retry/)
    assert.equal(gateRuns(), 1)
    assert.equal(git('rev-parse', 'main'), env.RACE_SIBLING)
  })

  test('a successful landing fires scripts/sync-remote-main.mjs --async for the new main (skipped under KOVO_NO_REMOTE_SYNC=1)', async (t) => {
    const { repo, git } = createTrainRepo(t)
    const stateDir = makeTempDir(t, 'vel-sync-')
    const mark = join(stateDir, 'sync-argv')
    // Stub committed on main so the merged repo carries it; records its argv instead of touching the pool.
    git('config', 'core.hooksPath', '/dev/null')
    commitFile(git, repo, 'scripts/sync-remote-main.mjs', "import { appendFileSync } from 'node:fs'\nappendFileSync(process.env.SYNC_MARK, process.argv.slice(2).join(' ') + '\\n')\n", 'add sync stub')
    git('config', 'core.hooksPath', '.githooks')
    const gate = ['--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--gate-cmd', 'true', '--json']
    const base = { KOVO_GATE_STATE_DIR: stateDir, KOVO_MERGE_WARM_SLOTS: '0', SYNC_MARK: mark }

    const quiet = await runMergeStream(repo, ['feat/b', ...gate], { ...base, KOVO_NO_REMOTE_SYNC: '1' })
    assert.equal(quiet.status, 0, `${quiet.stdout}\n${quiet.stderr}`)
    assert.equal(existsSync(mark), false, 'KOVO_NO_REMOTE_SYNC=1 skips the hook')

    const res = await runMergeStream(repo, ['feat/a', ...gate], { ...base, KOVO_NO_REMOTE_SYNC: '' })
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    const landed = (JSON.parse(res.stdout.trim()) as { newSha: string }).newSha
    assert.equal(git('rev-parse', 'main'), landed)
    assert.equal(readFileSync(mark, 'utf8'), `--async --branch main --sha ${landed}\n`)

    // No movement (already merged) -> no sync.
    const noop = await runMergeStream(repo, ['feat/a', ...gate], { ...base, KOVO_NO_REMOTE_SYNC: '' })
    assert.equal(noop.status, 0, `${noop.stdout}\n${noop.stderr}`)
    assert.equal(readFileSync(mark, 'utf8').trim().split('\n').length, 1)
  })
})

/**
 * VELOCITY c — `scripts/merge-queue-daemon.mjs`: flock-serialized merge-train queue + auto-rework classifier.
 *
 *  1. Discovery: only clean + ahead `agents/*` branches are `ready`; dirty worktrees, worktrees with a live
 *     `claude` worker process, and non-ahead branches are filtered out.
 *  2. `main-red.lock` blocks the pass cleanly (exit 0, merge command never invoked).
 *  3. `--once` drives `<merge-cmd> --train`, parses TRAIN_MERGED / TRAIN_FAILED / TRAIN_CONFLICT /
 *     TRAIN_SKIP_KERNEL, retries the flake ONCE in isolation, writes structured rework briefs for the
 *     deterministic `check-function-growth` failure and the conflict, pushes, and cleans up ONLY merged
 *     worktrees; the next pass parks rework/kernel branches at unchanged heads and re-arms on new commits.
 *  4. A flake that fails its isolated retry is parked as deterministic rework.
 *  5. The `flock` queue lock makes a concurrent `--once` a no-op `LOCK_BUSY`.
 *  6. End-to-end against the REAL `scripts/merge-stream.sh --train` (stub gate command): the clean branch
 *     lands, the gate-failing branch gets a `check-function-growth` brief.
 *
 * Hermetic: temp git repos, a fake merge command (or the real merge-stream.sh with --skip-ci-check),
 * isolated KOVO_GATE_STATE_DIR. No network, no real gate.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DAEMON = join(REPO_ROOT, 'scripts/merge-queue-daemon.mjs')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')

type TestCtx = { after: (fn: () => void) => void }
type Git = (...args: string[]) => string

interface Brief {
  schema: string
  branch: string
  headSha: string
  classification: string
  retried: boolean
  primaryCheck: string
  failingChecks: Array<{ check: string; label: string; suggestedFix: string[] }>
  errorLines: string[]
  conflictFiles: string[]
  suggestedFixCommands: string[]
}

interface PassResult {
  status: string
  ok: boolean
  queue?: Record<string, Array<{ branch: string }> | string[]>
  failed_rework?: Array<{ branch: string; classification: string; check: string; retried: boolean; brief: string }>
  train?: {
    merged: string[]
    trainMerged: string[]
    failed: string[]
    conflict: string[]
    skippedKernel: string[]
    retried: Array<{ branch: string; status: string | null }>
    pushed: boolean | null
    cleanup: Array<{ branch: string; ok: boolean; action: string }>
  }
}

function makeTempDir(t: TestCtx, prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gitIn(cwd: string): Git {
  return (...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

function commitFile(git: Git, cwd: string, rel: string, body: string, msg: string) {
  writeFileSync(join(cwd, rel), body)
  git('add', rel)
  git('commit', '-q', '-m', msg)
}

/** Repo with `main`, a detached primary checkout, and `agents/<name>` branches in their own worktrees. */
function createQueueRepo(t: TestCtx, branches: string[]) {
  const root = makeTempDir(t, 'vel-mq-')
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'velocity-test@example.invalid')
  git('config', 'user.name', 'Velocity Tester')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, '.gitignore'), '/node_modules\n')
  commitFile(git, repo, 'shared.txt', 'base\n', 'initial main')
  git('checkout', '-q', '--detach', 'main')
  const worktrees: Record<string, string> = {}
  for (const name of branches) {
    const wt = join(root, `wt-${name}`)
    git('worktree', 'add', '-q', '-b', `agents/${name}`, wt, 'main')
    worktrees[name] = wt
  }
  const wgit = (name: string) => gitIn(worktrees[name])
  const stateDir = join(root, 'state')
  return { root, repo, git, worktrees, wgit, stateDir }
}

/**
 * Fake merge command. `--train` prints `$FAKE/train.out`, lands every branch in `$FAKE/train.land` onto main
 * (merge commit via merge-tree/commit-tree), and exits `$FAKE/train.rc`; with `$FAKE/hold` present the train blocks
 * until `$FAKE/release` exists. `<branch>` (isolated retry) prints
 * `$FAKE/single-<slug>.out`, lands the branch when `$FAKE/single-<slug>.land` exists. Every call is logged.
 */
function writeFakeMerge(root: string) {
  const fake = join(root, 'fake')
  mkdirSync(fake, { recursive: true })
  const script = join(fake, 'merge.sh')
  writeFileSync(
    script,
    `#!/usr/bin/env bash
set -u
FAKE=${JSON.stringify(fake)}
echo "$*" >>"$FAKE/calls.log"
land() {
  local b="$1" tree commit
  tree="$(git merge-tree --write-tree main "refs/heads/$b")" || return 1
  commit="$(git commit-tree "$tree" -p main -p "refs/heads/$b" -m "merge $b")"
  git update-ref refs/heads/main "$commit"
}
if [[ "$1" == "--train" ]]; then
  if [[ -f "$FAKE/hold" ]]; then
    # Hold the train (and so the daemon's queue lock) until the test drops $FAKE/release (or removes $FAKE; 30s cap).
    for _ in $(seq 1 1500); do [[ -f "$FAKE/release" || ! -d "$FAKE" ]] && break; sleep 0.02; done
  fi
  if [[ -f "$FAKE/train.land" ]]; then while read -r b; do [[ -n "$b" ]] && land "$b"; done <"$FAKE/train.land"; fi
  cat "$FAKE/train.out" 2>/dev/null
  exit "$(cat "$FAKE/train.rc" 2>/dev/null || echo 0)"
fi
slug="$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '-')"
[[ -f "$FAKE/single-$slug.land" ]] && land "$1"
cat "$FAKE/single-$slug.out" 2>/dev/null
exit "$(cat "$FAKE/single-$slug.rc" 2>/dev/null || echo 1)"
`,
  )
  chmodSync(script, 0o755)
  const calls = () => (existsSync(join(fake, 'calls.log')) ? readFileSync(join(fake, 'calls.log'), 'utf8').trim().split('\n') : [])
  return { fake, cmd: `bash ${script}`, calls }
}

function runDaemon(repo: string, stateDir: string, args: string[], env: Record<string, string> = {}) {
  const res = spawnSync(process.execPath, [DAEMON, ...args], {
    cwd: repo,
    env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir, ...env },
    encoding: 'utf8',
    timeout: 120_000,
  })
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, out: `${res.stdout}\n${res.stderr}` }
}

function lastJson<T>(stdout: string): T {
  const lines = stdout.trim().split('\n').filter((l) => l.startsWith('{'))
  assert.ok(lines.length > 0, `expected JSON on stdout, got:\n${stdout}`)
  return JSON.parse(lines[lines.length - 1]) as T
}

function names(list: unknown): string[] {
  return ((list as Array<{ branch: string } | string>) ?? []).map((e) => (typeof e === 'string' ? e : e.branch)).sort()
}

function readBrief(stateDir: string, branch: string): Brief {
  return JSON.parse(readFileSync(join(stateDir, 'rework-briefs', `${branch.replace(/\//g, '-')}.json`), 'utf8')) as Brief
}

/** Spawn a long-lived process whose argv[0] is `claude` with cwd inside `cwd` (a live worker session). */
function spawnFakeWorker(t: TestCtx, cwd: string): ChildProcess {
  const child = spawn('bash', ['-c', 'exec -a claude sleep 60'], { cwd, stdio: 'ignore' })
  t.after(() => { child.kill('SIGKILL') })
  return child
}

async function waitForArgv0(pid: number, name: string) {
  for (let i = 0; i < 100; i++) {
    try {
      if (readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0')[0] === name) return
    } catch { /* not yet exec'd */ }
    await new Promise((r) => setTimeout(r, 20))
  }
  throw new Error(`process ${pid} never exec'd as ${name}`)
}

// Realistic `merge-stream.sh --train` transcript (stderr folded into stdout): one combined gate that fails,
// bisection isolating agents/grow (deterministic function-growth) and agents/flaky (transient test timeout).
const TRAIN_TRANSCRIPT = `merge-stream: notice — skipping CI check (gh unavailable/offline or no GitHub remote for 'main')
TRAIN_SKIP_KERNEL agents/kern (kernel:rc=1; independent kernel review lane required — merge it alone once reviewed)
== merge-train: 4 candidate(s) onto main@0000aaaa in /tmp/slot-1 (max bisection depth 3)
TRAIN_EJECT_CONFLICT agents/conf
== merge-train: gate #1 on main@0000aaaa + [agents/clean,agents/grow,agents/flaky] -> 1111aaaa
FAILED: function growth & file size baseline ratchet
not ok 4 - tests/sse-stream.test.ts
FAILED: fast behavioral suites / quarantine / orphan check
worker-gate: FAIL (14s)
TRAIN_GATE FAIL [agents/clean,agents/grow,agents/flaky]
== merge-train: bisecting (depth 1/3) [agents/clean,agents/grow] | [agents/flaky]
== merge-train: gate #2 on main@0000aaaa + [agents/clean,agents/grow] -> 2222aaaa
FAILED: function growth & file size baseline ratchet
TRAIN_GATE FAIL [agents/clean,agents/grow]
== merge-train: gate #3 on main@0000aaaa + [agents/clean] -> 3333aaaa
PASS: typecheck
TRAIN_GATE PASS [agents/clean]
TRAIN_LANDED 3333aaaa [agents/clean]
== merge-train: gate #4 on main@3333aaaa + [agents/grow] -> 4444aaaa
function-growth: src/server/execution.ts grew 140 -> 210 lines; ledger fingerprint stale in scripts/path-moves.json
FAILED: function growth & file size baseline ratchet
worker-gate: FAIL (4s)
TRAIN_GATE FAIL [agents/grow]
TRAIN_EJECT_FAILED agents/grow (isolated by bisection)
== merge-train: gate #5 on main@3333aaaa + [agents/flaky] -> 5555aaaa
not ok 4 - tests/sse-stream.test.ts
  error: 'test timed out after 30000ms'
FAILED: fast behavioral suites / quarantine / orphan check
TRAIN_GATE FAIL [agents/flaky]
TRAIN_EJECT_FAILED agents/flaky (isolated by bisection)
TRAIN_MERGED=agents/clean TRAIN_FAILED=agents/grow,agents/flaky TRAIN_CONFLICT=agents/conf TRAIN_SKIP_KERNEL=agents/kern
merge-stream: TRAIN_PARTIAL (base=main 0000aaaa..3333aaaa, gate-runs=5, elapsed=31s)
`

describe('VELOCITY c: merge-queue-daemon.mjs', () => {
  test('discovery: only clean + ahead branches are ready; dirty, in-progress and non-ahead are skipped', async (t) => {
    const { repo, worktrees, wgit, stateDir } = createQueueRepo(t, ['clean', 'dirty', 'busy', 'behind'])
    for (const name of ['clean', 'dirty', 'busy']) commitFile(wgit(name), worktrees[name], `${name}.txt`, `${name}\n`, `${name}: work`)
    writeFileSync(join(worktrees.dirty, 'wip.txt'), 'uncommitted\n')
    const worker = spawnFakeWorker(t, worktrees.busy)
    await waitForArgv0(worker.pid!, 'claude')

    const res = runDaemon(repo, stateDir, ['--status', '--json'])
    assert.equal(res.status, 0, res.out)
    const s = lastJson<Record<string, unknown>>(res.stdout)
    assert.deepEqual(names(s.ready), ['agents/clean'])
    assert.deepEqual(names(s.skipped_dirty), ['agents/dirty'])
    assert.deepEqual(names(s.skipped_in_progress), ['agents/busy'])
    const all = JSON.stringify(s)
    assert.ok(!all.includes('agents/behind'), 'non-ahead branch must never be queued')
    assert.equal(s.redLock, false)

    // Explicit --branches narrows the scan; the same safety filters still apply.
    const fm = writeFakeMerge(join(stateDir, '..'))
    writeFileSync(join(fm.fake, 'train.out'), 'TRAIN_MERGED= TRAIN_FAILED= TRAIN_CONFLICT= TRAIN_SKIP_KERNEL=\nmerge-stream: TRAIN_PASS\n')
    const once = runDaemon(repo, stateDir, ['--once', '--json', '--branches', 'agents/dirty,agents/busy,agents/behind', '--merge-cmd', fm.cmd])
    assert.equal(once.status, 0, once.out)
    assert.equal(lastJson<PassResult>(once.stdout).status, 'IDLE')
    assert.deepEqual(fm.calls(), [], 'no eligible branch -> merge command never invoked')
  })

  test('main-red.lock blocks the pass cleanly without invoking the merge command', (t) => {
    const { root, repo, worktrees, wgit, stateDir } = createQueueRepo(t, ['clean'])
    commitFile(wgit('clean'), worktrees.clean, 'clean.txt', 'c\n', 'clean: work')
    mkdirSync(stateDir, { recursive: true })
    writeFileSync(join(stateDir, 'main-red.lock'), 'reason=ci red\n')
    const fm = writeFakeMerge(root)

    const res = runDaemon(repo, stateDir, ['--once', '--json', '--merge-cmd', fm.cmd])
    assert.equal(res.status, 0, `BLOCKED_RED_LOCK exits cleanly:\n${res.out}`)
    assert.equal(lastJson<PassResult>(res.stdout).status, 'BLOCKED_RED_LOCK')
    assert.match(res.stderr, /BLOCKED_RED_LOCK/)
    assert.deepEqual(fm.calls(), [])
  })

  test('--once: parses the train, retries the flake once, writes rework briefs, pushes, cleans up only merged', (t) => {
    const { root, repo, git, worktrees, wgit, stateDir } = createQueueRepo(t, ['clean', 'grow', 'flaky', 'conf', 'kern'])
    for (const name of ['clean', 'grow', 'flaky', 'kern']) commitFile(wgit(name), worktrees[name], `${name}.txt`, `${name}\n`, `${name}: work`)
    commitFile(wgit('conf'), worktrees.conf, 'shared.txt', 'conflicting\n', 'conf: edit shared')
    // agents/clean also edits shared.txt, so once it lands agents/conf genuinely conflicts with main.
    commitFile(wgit('clean'), worktrees.clean, 'shared.txt', 'clean edit\n', 'clean: edit shared')
    const origin = join(root, 'origin.git')
    execFileSync('git', ['init', '-q', '--bare', origin])
    git('remote', 'add', 'origin', origin)

    const fm = writeFakeMerge(root)
    writeFileSync(join(fm.fake, 'train.out'), TRAIN_TRANSCRIPT)
    writeFileSync(join(fm.fake, 'train.rc'), '1')
    writeFileSync(join(fm.fake, 'train.land'), 'agents/clean\n')
    writeFileSync(join(fm.fake, 'single-agents-flaky.out'), 'merge-stream: PASS (base=main 3333aaaa..6666aaaa, stream=agents/flaky, elapsed=9s)\n')
    writeFileSync(join(fm.fake, 'single-agents-flaky.rc'), '0')
    writeFileSync(join(fm.fake, 'single-agents-flaky.land'), '')

    const res = runDaemon(repo, stateDir, ['--once', '--json', '--push', '--cleanup-worktrees', '--merge-cmd', fm.cmd])
    assert.equal(res.status, 1, `unresolved rework -> exit 1:\n${res.out}`)
    const r = lastJson<PassResult>(res.stdout)
    assert.equal(r.status, 'PARTIAL')

    // Train invoked once with every eligible branch, then exactly one isolated retry of the flake.
    const calls = fm.calls()
    assert.equal(calls.length, 2, calls.join('\n'))
    assert.match(calls[0], /^--train .* --remote-gate auto$/)
    assert.deepEqual(calls[0].split(' ').slice(1, -2).sort(), ['agents/clean', 'agents/conf', 'agents/flaky', 'agents/grow', 'agents/kern'])
    assert.equal(calls[1], 'agents/flaky --remote-gate auto')

    assert.ok(r.train)
    assert.deepEqual(r.train.trainMerged, ['agents/clean'])
    assert.deepEqual([...r.train.merged].sort(), ['agents/clean', 'agents/flaky'])
    assert.deepEqual(r.train.failed, ['agents/grow', 'agents/flaky'])
    assert.deepEqual(r.train.conflict, ['agents/conf'])
    assert.deepEqual(r.train.skippedKernel, ['agents/kern'])
    assert.deepEqual(r.train.retried.map((x) => [x.branch, x.status]), [['agents/flaky', 'PASS']])
    assert.equal(r.train.pushed, true)
    assert.equal(execFileSync('git', ['--git-dir', origin, 'rev-parse', 'main'], { encoding: 'utf8' }).trim(), git('rev-parse', 'main'))

    // Deterministic function-growth failure -> structured brief from ITS isolated gate segment.
    const grow = readBrief(stateDir, 'agents/grow')
    assert.equal(grow.schema, 'kovo.merge-queue.rework-brief/v1')
    assert.equal(grow.classification, 'deterministic')
    assert.equal(grow.primaryCheck, 'check-function-growth')
    assert.equal(grow.headSha, git('rev-parse', 'agents/grow'))
    assert.ok(grow.errorLines.some((l) => l.includes('src/server/execution.ts grew 140 -> 210')), grow.errorLines.join('\n'))
    assert.ok(!grow.errorLines.some((l) => l.includes('sse-stream')), 'other branches’ failures must not leak into the brief')
    assert.ok(grow.suggestedFixCommands.some((c) => c.includes('refresh-ledger-fingerprints.ts --only-changed --base main')))
    assert.ok(grow.suggestedFixCommands.some((c) => c.includes('check-function-growth.ts --suggest --json')))
    assert.ok(existsSync(join(stateDir, 'rework-briefs', 'agents-grow.md')))

    const conf = readBrief(stateDir, 'agents/conf')
    assert.equal(conf.primaryCheck, 'conflict')
    assert.deepEqual(conf.conflictFiles, ['shared.txt'])
    assert.ok(!existsSync(join(stateDir, 'rework-briefs', 'agents-flaky.json')), 'retried-and-merged flake leaves no brief')
    assert.deepEqual(names(r.failed_rework).sort(), ['agents/conf', 'agents/grow'])

    // Cleanup touched ONLY merged branches.
    assert.deepEqual(r.train.cleanup.map((c) => [c.branch, c.ok]).sort(), [['agents/clean', true], ['agents/flaky', true]])
    assert.ok(!existsSync(worktrees.clean) && !existsSync(worktrees.flaky))
    const branchesLeft = git('for-each-ref', '--format=%(refname:short)', 'refs/heads/agents/').split('\n').sort()
    assert.deepEqual(branchesLeft, ['agents/conf', 'agents/grow', 'agents/kern'])
    for (const name of ['grow', 'conf', 'kern']) assert.ok(existsSync(worktrees[name]))

    // Next pass: rework + unreviewed-kernel branches at unchanged heads are parked; no train runs.
    const again = runDaemon(repo, stateDir, ['--once', '--json', '--merge-cmd', fm.cmd])
    assert.equal(again.status, 0, again.out)
    const a = lastJson<PassResult>(again.stdout)
    assert.equal(a.status, 'IDLE')
    assert.deepEqual(names(a.queue?.skipped_rework), ['agents/conf', 'agents/grow'])
    assert.deepEqual(names(a.queue?.skipped_kernel), ['agents/kern'])
    assert.equal(fm.calls().length, 2)

    // A fix commit re-arms the branch.
    commitFile(wgit('grow'), worktrees.grow, 'grow-fix.txt', 'fix\n', 'grow: shrink function')
    const status = lastJson<Record<string, unknown>>(runDaemon(repo, stateDir, ['--status', '--json']).stdout)
    assert.deepEqual(names(status.ready), ['agents/grow'])
    assert.deepEqual(names(status.skipped_kernel), ['agents/kern'])
    const stale = (status.failed_rework as Array<{ branch: string; stale: boolean }>).find((b) => b.branch === 'agents/grow')
    assert.equal(stale?.stale, true)
  })

  test('a flake that fails its isolated retry is parked as deterministic rework', (t) => {
    const { root, repo, worktrees, wgit, stateDir } = createQueueRepo(t, ['flaky'])
    commitFile(wgit('flaky'), worktrees.flaky, 'flaky.txt', 'f\n', 'flaky: work')
    const fm = writeFakeMerge(root)
    writeFileSync(
      join(fm.fake, 'train.out'),
      [
        '== merge-train: gate #1 on main@0000aaaa + [agents/flaky] -> 1111aaaa',
        'not ok 2 - tests/db-pool.test.ts',
        '  Error: SQLITE_BUSY: database is locked',
        'FAILED: fast behavioral suites / quarantine / orphan check',
        'TRAIN_GATE FAIL [agents/flaky]',
        'TRAIN_EJECT_FAILED agents/flaky',
        'TRAIN_MERGED= TRAIN_FAILED=agents/flaky TRAIN_CONFLICT= TRAIN_SKIP_KERNEL=',
        'merge-stream: TRAIN_FAILED (base=main)',
      ].join('\n'),
    )
    writeFileSync(join(fm.fake, 'train.rc'), '1')
    writeFileSync(
      join(fm.fake, 'single-agents-flaky.out'),
      'not ok 2 - tests/db-pool.test.ts\n  AssertionError: expected 3 rows\nFAILED: fast behavioral suites / quarantine / orphan check\nmerge-stream: GATE_FAILED (base=main)\n',
    )
    writeFileSync(join(fm.fake, 'single-agents-flaky.rc'), '1')

    const res = runDaemon(repo, stateDir, ['--once', '--json', '--merge-cmd', fm.cmd])
    assert.equal(res.status, 1, res.out)
    assert.deepEqual(fm.calls(), ['--train agents/flaky --remote-gate auto', 'agents/flaky --remote-gate auto'], 'exactly one isolated retry')
    const brief = readBrief(stateDir, 'agents/flaky')
    assert.equal(brief.classification, 'deterministic')
    assert.equal(brief.retried, true)
    assert.equal(brief.primaryCheck, 'test_failure')
    assert.ok(brief.suggestedFixCommands.some((c) => c.includes('node --test tests/db-pool.test.ts')), brief.suggestedFixCommands.join('\n'))
    assert.ok(brief.errorLines.some((l) => l.includes('AssertionError')))
  })

  test('flock queue lock: a concurrent --once is a LOCK_BUSY no-op', async (t) => {
    const { root, repo, worktrees, wgit, stateDir } = createQueueRepo(t, ['clean'])
    commitFile(wgit('clean'), worktrees.clean, 'clean.txt', 'c\n', 'clean: work')
    const fm = writeFakeMerge(root)
    writeFileSync(join(fm.fake, 'hold'), '')
    t.after(() => { if (existsSync(fm.fake)) writeFileSync(join(fm.fake, 'release'), '') })
    writeFileSync(join(fm.fake, 'train.land'), 'agents/clean\n')
    writeFileSync(join(fm.fake, 'train.out'), 'TRAIN_MERGED=agents/clean TRAIN_FAILED= TRAIN_CONFLICT= TRAIN_SKIP_KERNEL=\nmerge-stream: TRAIN_PASS\n')

    const first = spawn(process.execPath, [DAEMON, '--once', '--json', '--merge-cmd', fm.cmd], {
      cwd: repo,
      env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    t.after(() => { first.kill('SIGKILL') })
    let firstOut = ''
    first.stdout.on('data', (c: Buffer) => { firstOut += c.toString() })
    const firstDone = new Promise<number | null>((r) => first.on('close', (code) => r(code)))
    // Wait until the first pass is inside the train (lock held).
    for (let i = 0; i < 200 && fm.calls().length === 0; i++) await new Promise((r) => setTimeout(r, 25))
    assert.equal(fm.calls().length, 1, 'first pass started the train')

    const t0 = Date.now()
    const second = runDaemon(repo, stateDir, ['--once', '--json', '--merge-cmd', fm.cmd])
    assert.ok(Date.now() - t0 < 2500, 'busy lock never blocks by default')
    assert.equal(second.status, 0, second.out)
    assert.equal(lastJson<PassResult>(second.stdout).status, 'LOCK_BUSY')

    const status = runDaemon(repo, stateDir, ['--status', '--json'])
    assert.equal(lastJson<{ queueLockHeld: boolean }>(status.stdout).queueLockHeld, true)

    writeFileSync(join(fm.fake, 'release'), '')
    assert.equal(await firstDone, 0)
    assert.equal(lastJson<PassResult>(firstOut).status, 'MERGED')
    assert.equal(fm.calls().length, 1, 'only one train ran')
    // Lock released once the pass finished: the next pass runs (and is idle — clean already landed).
    const third = runDaemon(repo, stateDir, ['--once', '--json', '--merge-cmd', fm.cmd])
    assert.equal(lastJson<PassResult>(third.stdout).status, 'IDLE', third.out)
  })

  test('--daemon runs a pass immediately and shuts down gracefully on SIGTERM', async (t) => {
    const { root, repo, stateDir } = createQueueRepo(t, ['idle'])
    const fm = writeFakeMerge(root)
    const d = spawn(process.execPath, [DAEMON, '--daemon', '--interval', '60', '--json', '--merge-cmd', fm.cmd], {
      cwd: repo,
      env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    t.after(() => { d.kill('SIGKILL') })
    let out = ''
    let err = ''
    d.stdout.on('data', (c: Buffer) => { out += c.toString() })
    d.stderr.on('data', (c: Buffer) => { err += c.toString() })
    const done = new Promise<number | null>((r) => d.on('close', (code) => r(code)))
    for (let i = 0; i < 200 && !out.includes('"status"'); i++) await new Promise((r) => setTimeout(r, 25))
    assert.equal(lastJson<PassResult>(out).status, 'IDLE', err)
    const t0 = Date.now()
    d.kill('SIGTERM')
    assert.equal(await done, 0, err)
    assert.ok(Date.now() - t0 < 3000, 'SIGTERM interrupts the interval sleep')
    assert.match(err, /daemon stopped/)
  })

  // Regression (red main @ 1debad498): the daemon passes an explicit `--remote-gate auto`, which skipped
  // merge-stream.sh's CI/KOVO_POOL_OFF -> local default and spent the 120s bounded placement wait re-polling a
  // saturated pool on CI runners. The stub scheduler ALWAYS reports pool_saturated and logs every call, so any
  // pool pick would both be observed and stall well past the wall-clock bound.
  const HERMETIC_ENVS: Array<[string, Record<string, string>]> = [
    ['CI=true', { CI: 'true', GITHUB_ACTIONS: 'true', KOVO_POOL_OFF: '', KOVO_COMPUTE_POOL: '' }],
    ['KOVO_POOL_OFF=1', { CI: '', GITHUB_ACTIONS: '', KOVO_POOL_OFF: '1', KOVO_COMPUTE_POOL: 'local,kovo-worker-1' }],
  ]
  for (const [label, hermeticEnv] of HERMETIC_ENVS) {
    test(`end-to-end through the real merge-stream.sh --train (stub gate, ${label}: --remote-gate auto -> local)`, (t) => {
      const { root, repo, git, worktrees, wgit, stateDir } = createQueueRepo(t, ['ok', 'bad'])
      commitFile(wgit('ok'), worktrees.ok, 'ok.txt', 'ok\n', 'ok: work')
      commitFile(wgit('bad'), worktrees.bad, 'bad.txt', 'bad\n', 'bad: work')
      const gate = join(root, 'gate.sh')
      writeFileSync(
        gate,
        '#!/usr/bin/env bash\nif [[ -e bad.txt ]]; then\n  echo "function-growth: src/server/x.ts grew 10 -> 99 lines"\n' +
          '  echo "FAILED: function growth & file size baseline ratchet" >&2\n  exit 1\nfi\necho "PASS: typecheck"\n',
      )
      chmodSync(gate, 0o755)
      const pickLog = join(root, 'pool-picks.log')
      const scheduler = join(root, 'pool-scheduler-saturated.mjs')
      writeFileSync(
        scheduler,
        `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(pickLog)}, process.argv.slice(2).join(' ') + '\\n')\n` +
          `console.log(JSON.stringify({ action: 'wait', reason: 'pool_saturated', bestNode: 'local', bestHeadroom: 0.01 }))\n`,
      )
      const tmp = makeTempDir(t, 'vel-mq-tmp-')
      const mergeCmd = `bash ${MERGE_STREAM_SH} --skip-ci-check --skip-kernel-review --no-warm-slot --gate-cmd 'bash ${gate}'`
      const t0 = Date.now()
      const res = runDaemon(repo, stateDir, ['--once', '--json', '--merge-cmd', mergeCmd], {
        ...hermeticEnv,
        TMPDIR: tmp,
        KOVO_MAIN_GUARD_OVERRIDE: '',
        KOVO_POOL_SCHEDULER_BIN: scheduler,
      })
      const elapsedMs = Date.now() - t0
      assert.equal(res.status, 1, res.out)
      assert.equal(existsSync(pickLog), false, `--remote-gate auto must not consult the pool under ${label}`)
      assert.ok(elapsedMs < 15_000, `${label} train took ${elapsedMs}ms (placement wait not short-circuited)`)
      const r = lastJson<PassResult>(res.stdout)
      assert.deepEqual(r.train?.merged, ['agents/ok'], res.out)
      assert.deepEqual(r.train?.failed, ['agents/bad'])
      assert.equal(git('merge-base', '--is-ancestor', 'agents/ok', 'main'), '')
      const brief = readBrief(stateDir, 'agents/bad')
      assert.equal(brief.primaryCheck, 'check-function-growth')
      assert.equal(brief.classification, 'deterministic')
      assert.ok(brief.errorLines.some((l) => l.includes('grew 10 -> 99')), brief.errorLines.join('\n'))
    })
  }
})

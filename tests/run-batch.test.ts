/**
 * run-batch.mjs: N parallel jobs -> ONE summary table + one exit (one coordinator wakeup per batch),
 * plus streaming per-job signals (--on-job-done hook, immediate HANDOFF_IMMEDIATE on exit 42) and a
 * per-job timeout. Uses fast fake shell commands only.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'run-batch.mjs')

interface Job { name: string; state: string; exit: number | null; endedAt?: number; last?: string; node?: string }
interface BatchJobInput {
  name: string
  cmd: string
  cwd?: string
  kind?: string
  remoteCmd?: string
  remoteBundle?: boolean
  remoteBranch?: string
  remoteBaseRef?: string
  remoteRepoDir?: string
  repoDir?: string
}
interface BatchOpts {
  jobs: BatchJobInput[]
  maxParallel: number
  pool?: string
  remoteBundle?: boolean
  remoteRepoDir?: string
  failFast: boolean
  keepRunning: boolean
  logDir?: string
  onJobDone?: string
  jobTimeoutSec?: number
}
interface BatchModule {
  parseArgs(argv: string[], deps?: { readFile?: (p: string) => string; env?: NodeJS.ProcessEnv }): BatchOpts
  resolveRemoteBundleConfig(job: BatchJobInput, opts?: Partial<BatchOpts>, env?: NodeJS.ProcessEnv): Record<string, string> | null
  batchExitCode(jobs: Job[]): number
  statusLine(text: string): string
  runBatch(
    opts: BatchOpts,
    deps?: {
      env?: NodeJS.ProcessEnv
      stdout?: { write(s: string): unknown }
      stderr?: { write(s: string | Buffer): unknown }
      signalTarget?: EventEmitter
      killGraceMs?: number
      poolNodes?: Array<Record<string, unknown>>
      probePool?: (nodes: Array<Record<string, unknown>>) => Promise<{ probedAt: number; nodes: Array<Record<string, unknown>> }>
      poolPollMs?: number
    },
  ): Promise<{ exitCode: number; jobs: Job[]; table: string }>
  BatchUsageError: new (m: string) => Error
  TIMEOUT_EXIT_CODE: number
}
const mod = (await import(pathToFileURL(SCRIPT).href)) as BatchModule

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix = 'kovo-run-batch-'): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

/**
 * CLI runs stay hermetic and fast: KOVO_POOL_OFF=1 keeps the default pool mode off so no test waits on
 * an SSH ConnectTimeout to an unreachable pool node (pool placement is covered in pool-scheduler.test.ts).
 */
const CLI_ENV = { ...process.env, KOVO_POOL_OFF: '1' }

function runCli(args: string[], logDir = tmp(), env: NodeJS.ProcessEnv = CLI_ENV) {
  const started = Date.now()
  const r = spawnSync(process.execPath, [SCRIPT, '--log-dir', logDir, ...args], { encoding: 'utf8', timeout: 30_000, env })
  return { ...r, logDir, ms: Date.now() - started }
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

describe('run-batch: argument parsing', () => {
  it('parses --job, --jobs-file, --max-parallel, --fail-fast, --keep-running', () => {
    const files: Record<string, string> = { '/x/jobs.json': JSON.stringify([{ name: 'c', cmd: 'echo c', cwd: '/tmp' }]) }
    const o = mod.parseArgs(['--job', 'a=echo a=1', '--job=b=echo b', '--jobs-file', '/x/jobs.json', '--max-parallel', '2', '--fail-fast', '--keep-running'], {
      readFile: (p) => files[p],
    })
    assert.deepEqual(o.jobs, [{ name: 'a', cmd: 'echo a=1' }, { name: 'b', cmd: 'echo b' }, { name: 'c', cmd: 'echo c', cwd: '/tmp' }])
    assert.equal(o.maxParallel, 2)
    assert.equal(o.failFast, true)
    assert.equal(o.keepRunning, true)
  })

  it('rejects bad input with usage exit 2', () => {
    for (const bad of [
      [], ['--job', 'noequals'], ['--job', 'a=x', '--job', 'a=y'], ['--job', 'bad name=x'], ['--max-parallel', '0', '--job', 'a=x'],
      ['--keep-running', '--job', 'a=x'], ['--bogus'], ['--on-job-done', ' ', '--job', 'a=x'], ['--job-timeout-sec', '0', '--job', 'a=x'],
      ['--job-timeout-sec', '1.5', '--job', 'a=x'], ['--job-timeout-sec', '9999999', '--job', 'a=x'], ['--job', 'a=x', '--on-job-done'],
    ]) {
      assert.throws(() => mod.parseArgs(bad), mod.BatchUsageError, JSON.stringify(bad))
    }
    const r = runCli(['--job', 'oops'])
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--job expects/)
  })

  it('parses --on-job-done and --job-timeout-sec (both default unset)', () => {
    const d = mod.parseArgs(['--job', 'a=x'])
    assert.equal(d.onJobDone, undefined)
    assert.equal(d.jobTimeoutSec, undefined)
    const o = mod.parseArgs(['--job', 'a=x', '--on-job-done', 'echo "$JOB_NAME"', '--job-timeout-sec=90'])
    assert.equal(o.onJobDone, 'echo "$JOB_NAME"')
    assert.equal(o.jobTimeoutSec, 90)
  })

  it('pool default: off under --max-parallel, CI, or KOVO_POOL_OFF=1; explicit --pool always wins', () => {
    const pool = (argv: string[], env: NodeJS.ProcessEnv = {}) => mod.parseArgs(['--job', 'a=x', ...argv], { env }).pool
    assert.equal(pool([]), 'auto')
    assert.equal(pool([], { CI: 'false', KOVO_POOL_OFF: '0' }), 'auto')
    assert.equal(pool(['--max-parallel', '2']), 'off')
    for (const env of [{ CI: 'true' }, { CI: '1' }, { KOVO_POOL_OFF: '1' }]) {
      assert.equal(pool([], env), 'off', JSON.stringify(env))
      assert.equal(pool(['--pool', 'auto'], env), 'auto', JSON.stringify(env))
      assert.equal(pool(['--pool', 'local', '--max-parallel', '2'], env), 'local', JSON.stringify(env))
    }
  })

  it('CLI under CI=true never touches the pool unless --pool is explicit', () => {
    // A malformed pool config fails fast (exit 2) only when the pool is consulted, so it proves
    // CI=true skips the pool entirely while an explicit --pool auto still routes through it.
    const env = { ...process.env, CI: 'true', KOVO_POOL_OFF: '', KOVO_COMPUTE_POOL: '{not json' }
    const off = runCli(['--job', 'a=true'], tmp(), env)
    assert.equal(off.status, 0, off.stderr)
    assert.doesNotMatch(off.stdout, / pool=/)
    const auto = runCli(['--pool', 'auto', '--job', 'a=true'], tmp(), env)
    assert.equal(auto.status, 2, auto.stdout)
    assert.match(auto.stderr, /KOVO_COMPUTE_POOL: invalid JSON/)
  })

  it('exit-code policy: first failure wins; 42 only when no other failure; 0 when all ok', () => {
    const j = (name: string, exit: number, endedAt: number): Job => ({ name, state: 'done', exit, endedAt })
    assert.equal(mod.batchExitCode([j('a', 0, 1), j('b', 0, 2)]), 0)
    assert.equal(mod.batchExitCode([j('a', 42, 1), j('b', 0, 2)]), 42)
    assert.equal(mod.batchExitCode([j('a', 42, 1), j('b', 3, 3), j('c', 5, 2)]), 5)
  })

  it('statusLine prefers the dispatch-worker DONE / merge-stream line over trailing result text', () => {
    assert.equal(mod.statusLine('x\n[dispatch-worker] DONE status=clean exit=0 log=/l\n--- result ---\nall good\n\n'), '[dispatch-worker] DONE status=clean exit=0 log=/l')
    assert.equal(mod.statusLine('noise\nmerge-stream: PASS (base=main a..b)\n'), 'merge-stream: PASS (base=main a..b)')
    assert.equal(mod.statusLine('a\nlast line\n\n'), 'last line')
    assert.equal(mod.statusLine(''), '')
  })
})

describe('run-batch: execution', () => {
  it('runs jobs in parallel, logs each job, prints ONE table, exits 0', () => {
    const r = runCli([
      '--job', 'alpha=echo noisy-alpha-1; echo "[dispatch-worker] DONE status=clean exit=0 log=/x"; echo "--- result ---"; echo fine; sleep 0.3',
      '--job', 'beta=echo beta-out; echo beta-err >&2; sleep 0.3',
      '--job', 'gamma=sleep 0.3; echo gamma-done',
    ])
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.ok(r.ms < 2500, `parallel, not serial (${r.ms}ms)`)
    const lines = r.stdout.trimEnd().split('\n')
    assert.match(lines[0], /^\[run-batch\] DONE jobs=3 ok=3 failed=0 handoff=0 exit=0 dur=\d+s logs=/)
    assert.match(lines[1], /^NAME\s+EXIT\s+DUR\s+LAST\s+LOG$/)
    assert.match(r.stdout, /alpha\s+0\s+\d+s\s+\[dispatch-worker\] DONE status=clean exit=0 log=\/x /)
    assert.match(r.stdout, /gamma\s+0\s+\d+s\s+gamma-done /)
    assert.ok(!r.stdout.includes('noisy-alpha-1'), 'job output stays in the log')
    assert.equal(lines.length, 5)
    const logs = readdirSync(r.logDir)
    assert.equal(logs.length, 3)
    const beta = readFileSync(join(r.logDir, logs.find((f) => f.endsWith('-beta.log'))!), 'utf8')
    assert.ok(beta.includes('beta-out') && beta.includes('beta-err'), 'stdout+stderr in the job log')
  })

  it('failed jobs show their last <= 10 lines; exit = first failing code; handoff 42 does not mask failures', () => {
    const r = runCli([
      '--job', 'ok=echo fine',
      '--job', 'handoff=echo "[dispatch-worker] DONE status=handoff exit=42"; exit 42',
      '--job', 'bad=for i in $(seq 1 30); do echo "bad line $i"; done; sleep 0.2; exit 3',
    ])
    assert.equal(r.status, 3)
    assert.match(r.stdout, /ok=1 failed=1 handoff=1 exit=3/)
    assert.match(r.stdout, /--- bad \(exit 3\) last 10 lines:\n {2}bad line 21\n[\s\S]* {2}bad line 30\n$/)
    assert.ok(!r.stdout.includes('bad line 20\n'))
    assert.ok(!r.stdout.includes('--- handoff'), 'no tail for handoffs')
  })

  it('exits 42 when the only non-zero exits are handoffs', () => {
    const r = runCli(['--job', 'a=true', '--job', 'b=exit 42'])
    assert.equal(r.status, 42)
    assert.match(r.stdout, /handoff=1 exit=42/)
  })

  it('--max-parallel 1 serializes jobs', () => {
    const r = runCli(['--max-parallel', '1', '--job', 'a=sleep 0.3', '--job', 'b=sleep 0.3', '--job', 'c=sleep 0.3'])
    assert.equal(r.status, 0)
    assert.ok(r.ms >= 850, `serialized (${r.ms}ms)`)
  })

  it('--jobs-file honors cwd', () => {
    const dir = tmp()
    const work = tmp()
    writeFileSync(join(dir, 'jobs.json'), JSON.stringify([{ name: 'where', cmd: 'pwd', cwd: work }]))
    const r = runCli(['--jobs-file', join(dir, 'jobs.json')])
    assert.equal(r.status, 0, r.stderr)
    // `pwd` prints the physical path; run-fast-tests.sh points TMPDIR at a /tmp symlink, so compare realpaths.
    assert.ok(r.stdout.includes(realpathSync(work)), r.stdout)
  })

  it('--fail-fast prints immediately, kills running jobs, skips pending ones', () => {
    const marker = join(tmp(), 'slow.pid')
    const r = runCli([
      '--fail-fast', '--max-parallel', '2',
      '--job', `slow=echo $$ > ${marker}; sleep 20`,
      '--job', 'boom=sleep 0.3; echo kaboom; exit 9',
      '--job', 'never=echo should-not-run',
    ])
    assert.equal(r.status, 9)
    assert.ok(r.ms < 8000, `did not wait for the slow job (${r.ms}ms)`)
    assert.match(r.stdout, /^\[run-batch\] FAIL-FAST DONE jobs=3 ok=0 failed=1 handoff=0 killed=1 skipped=1 exit=9 /)
    assert.match(r.stdout, /slow\s+killed\s/)
    assert.match(r.stdout, /never\s+skipped\s+-\s+-\s+/)
    assert.match(r.stdout, /--- boom \(exit 9\) last 10 lines:\n {2}kaboom\n/)
    const pid = Number(readFileSync(marker, 'utf8'))
    assert.equal(alive(pid), false, 'slow job process group was killed')
    assert.equal(readdirSync(r.logDir).some((f) => f.endsWith('-never.log')), false)
  })

  it('--fail-fast --keep-running leaves running jobs alive (detached)', () => {
    const marker = join(tmp(), 'slow.pid')
    const r = runCli(['--fail-fast', '--keep-running', '--job', `slow=echo $$ > ${marker}; sleep 5`, '--job', 'boom=sleep 0.3; exit 4'])
    assert.equal(r.status, 4)
    assert.match(r.stdout, /slow\s+running\s/)
    const pid = Number(readFileSync(marker, 'utf8'))
    assert.equal(alive(pid), true, 'slow job still running')
    process.kill(-pid, 'SIGKILL')
  })

  it('SIGTERM kills every job process group and still prints the table', async () => {
    const logDir = tmp()
    const marker = join(tmp(), 'pids')
    const child = spawn(process.execPath, [SCRIPT, '--log-dir', logDir, '--job', `a=echo $$ >> ${marker}; sleep 20`, '--job', `b=echo $$ >> ${marker}; sleep 20`], { stdio: ['ignore', 'pipe', 'pipe'], env: CLI_ENV })
    let out = ''
    child.stdout.setEncoding('utf8').on('data', (d: string) => { out += d })
    const deadline = Date.now() + 5000
    while (Date.now() < deadline && !(existsSync(marker) && readFileSync(marker, 'utf8').trim().split('\n').length >= 2)) {
      await new Promise((r) => setTimeout(r, 50))
    }
    child.kill('SIGTERM')
    const code = await new Promise<number | null>((r) => child.on('close', (c) => r(c)))
    assert.equal(code, 143)
    assert.match(out, /^\[run-batch\] SIGTERM DONE jobs=2 ok=0 failed=0 handoff=0 killed=2 exit=143 /)
    for (const pid of readFileSync(marker, 'utf8').trim().split('\n').map(Number)) assert.equal(alive(pid), false, `job ${pid} killed`)
  })
})

/** Spawn the CLI asynchronously and timestamp every stderr chunk (to prove streaming, not end-of-batch). */
function runCliAsync(args: string[], logDir = tmp()) {
  const started = Date.now()
  const child = spawn(process.execPath, [SCRIPT, '--log-dir', logDir, ...args], { stdio: ['ignore', 'pipe', 'pipe'], env: CLI_ENV })
  let stdout = ''
  let stderr = ''
  const stderrAt: Array<{ ms: number; text: string }> = []
  child.stdout.setEncoding('utf8').on('data', (d: string) => { stdout += d })
  child.stderr.setEncoding('utf8').on('data', (d: string) => {
    stderr += d
    stderrAt.push({ ms: Date.now() - started, text: d })
  })
  const done = new Promise<{ status: number | null; ms: number }>((r) => child.on('close', (c) => r({ status: c, ms: Date.now() - started })))
  return { child, done, logDir, out: () => ({ stdout, stderr, stderrAt }) }
}

async function waitFor(pred: () => boolean, timeoutMs = 5000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (pred()) return true
    await new Promise((r) => setTimeout(r, 25))
  }
  return pred()
}

describe('run-batch: streaming per-job completion', () => {
  it('HANDOFF_IMMEDIATE hits stderr as soon as a job exits 42, before a slow sibling finishes', async () => {
    const slowDone = join(tmp(), 'slow.done')
    const run = runCliAsync(['--job', 'handoff=sleep 0.1; exit 42', '--job', `slow=sleep 1.5; touch ${slowDone}`])
    const seen = await waitFor(() => run.out().stderr.includes('HANDOFF_IMMEDIATE'))
    assert.ok(seen, 'handoff line printed')
    assert.equal(existsSync(slowDone), false, 'slow sibling still running when the handoff surfaced')
    assert.equal(run.child.exitCode, null, 'batch still running')
    const { status, ms } = await run.done
    const { stdout, stderr, stderrAt } = run.out()
    assert.equal(status, 42)
    assert.match(stderr, /^\[run-batch\] HANDOFF_IMMEDIATE job=handoff exit=42 dur=\d+s log=\S+-handoff\.log$/m)
    const first = stderrAt.find((c) => c.text.includes('HANDOFF_IMMEDIATE'))!
    assert.ok(first.ms < ms - 700, `surfaced at ${first.ms}ms, batch ended at ${ms}ms`)
    assert.ok(!stdout.includes('HANDOFF_IMMEDIATE'), 'stdout stays the single summary table')
    assert.match(stdout, /handoff=1 exit=42/)
  })

  it('no HANDOFF_IMMEDIATE line for non-42 exits', () => {
    const r = runCli(['--job', 'a=true', '--job', 'b=exit 3'])
    assert.equal(r.status, 3)
    assert.ok(!r.stderr.includes('HANDOFF_IMMEDIATE'), r.stderr)
  })

  it('--on-job-done fires per job (JOB_NAME/JOB_EXIT/JOB_LOG/JOB_DUR_SEC) without waiting for siblings', async () => {
    const marker = join(tmp(), 'hook.out')
    const slowDone = join(tmp(), 'slow.done')
    const hook = `printf '%s|%s|%s|%s\\n' "$JOB_NAME" "$JOB_EXIT" "$JOB_DUR_SEC" "$JOB_LOG" >> ${marker}; echo "hook-ran $JOB_NAME"`
    const run = runCliAsync(['--on-job-done', hook, '--job', 'fast=exit 7', '--job', `slow=sleep 1.5; touch ${slowDone}`])
    const fired = await waitFor(() => existsSync(marker) && readFileSync(marker, 'utf8').includes('fast|'))
    assert.ok(fired, 'hook ran for the fast job')
    assert.equal(existsSync(slowDone), false, 'slow sibling still running when the fast job hook fired')
    const { status } = await run.done
    assert.equal(status, 7, 'hook never changes the batch exit code')
    const rows = readFileSync(marker, 'utf8').trim().split('\n').map((l) => l.split('|'))
    assert.deepEqual(rows.map((r) => r[0]), ['fast', 'slow'], 'one hook call per job, in completion order')
    const fast = rows[0]
    assert.equal(fast[1], '7')
    assert.match(fast[2], /^\d+$/)
    assert.ok(fast[3].endsWith('-fast.log') && existsSync(fast[3]), fast[3])
    assert.equal(rows[1][1], '0')
    assert.ok(Number(rows[1][2]) >= 1, `slow JOB_DUR_SEC=${rows[1][2]}`)
    const { stdout, stderr } = run.out()
    assert.match(stderr, /hook-ran fast/)
    assert.ok(!stdout.includes('hook-ran'), 'hook output never pollutes the summary stdout')
  })

  it('a failing --on-job-done hook is reported on stderr and does not fail the batch', () => {
    const r = runCli(['--on-job-done', 'exit 5', '--job', 'a=true'])
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.match(r.stderr, /\[run-batch\] on-job-done hook for a exited 5/)
  })

  it('the batch waits for the last job hook before exiting', () => {
    const marker = join(tmp(), 'late.out')
    const r = runCli(['--on-job-done', `sleep 0.4; echo "$JOB_NAME" > ${marker}`, '--job', 'only=true'])
    assert.equal(r.status, 0)
    assert.equal(readFileSync(marker, 'utf8').trim(), 'only')
  })
})

describe('run-batch: --job-timeout-sec', () => {
  it('kills a wedged job (process group) with exit 124 while siblings finish normally', () => {
    const marker = join(tmp(), 'wedge.pid')
    const r = runCli(['--job-timeout-sec', '1', '--job', `wedge=echo $$ > ${marker}; echo wedged-start; sleep 30`, '--job', 'ok=sleep 0.2; echo fine'])
    assert.equal(r.status, 124, r.stdout + r.stderr)
    assert.ok(r.ms < 8000, `did not wait for the wedged job (${r.ms}ms)`)
    assert.match(r.stdout, /ok=1 failed=1 handoff=0 exit=124 /)
    assert.match(r.stdout, /wedge\s+124\s+\d+s\s+\[run-batch\] TIMEOUT after 1s \(killed\)/)
    assert.match(r.stdout, /--- wedge \(exit 124\) last 10 lines:\n {2}wedged-start\n {2}\[run-batch\] TIMEOUT after 1s \(killed\)\n/)
    assert.equal(alive(Number(readFileSync(marker, 'utf8'))), false, 'wedged job process group killed')
  })

  it('escalates to SIGKILL when the job ignores SIGTERM', async () => {
    const logDir = tmp()
    const marker = join(tmp(), 'stubborn.pid')
    const opts = mod.parseArgs(['--log-dir', logDir, '--job-timeout-sec', '1', '--job', `stubborn=trap '' TERM; echo $$ > ${marker}; sleep 30 & wait`])
    const started = Date.now()
    const { exitCode, jobs } = await mod.runBatch(opts, { stdout: { write: () => true }, stderr: { write: () => true }, signalTarget: new EventEmitter(), killGraceMs: 300 })
    assert.equal(exitCode, mod.TIMEOUT_EXIT_CODE)
    assert.equal(jobs[0].exit, 124)
    assert.ok(Date.now() - started < 6000, `SIGKILL escalation after the grace (${Date.now() - started}ms)`)
    assert.equal(alive(Number(readFileSync(marker, 'utf8'))), false)
  })

  it('jobs finishing inside the timeout are unaffected', () => {
    const r = runCli(['--job-timeout-sec', '5', '--job', 'a=sleep 0.2', '--job', 'b=exit 42'])
    assert.equal(r.status, 42)
    assert.ok(!r.stdout.includes('TIMEOUT'))
  })
})

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.com',
    },
  }).trim()
}

function makeFakeSshScp(remoteHome: string, mode: 'ok' | 'unreachable' = 'ok') {
  const dir = tmp('kovo-rb-ssh-')
  const sshPath = join(dir, 'ssh')
  const scpPath = join(dir, 'scp')
  writeFileSync(
    sshPath,
    `#!/usr/bin/env bash
set -euo pipefail
MODE=${JSON.stringify(mode)}
REMOTE_HOME=${JSON.stringify(remoteHome)}
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) shift 2 ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
HOST="$1"; shift
SCRIPT="$*"
if [[ "$MODE" == "unreachable" ]]; then
  echo "ssh: connect to $HOST failed" >&2
  exit 255
fi
HOME="$REMOTE_HOME" /bin/sh -c "$SCRIPT"
`,
  )
  writeFileSync(
    scpPath,
    `#!/usr/bin/env bash
set -euo pipefail
MODE=${JSON.stringify(mode)}
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) shift 2 ;;
    -q) shift ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
if [[ "$MODE" == "unreachable" ]]; then exit 255; fi
SRC="\${1#*:}"
DST="\${2#*:}"
cp "$SRC" "$DST"
`,
  )
  chmodSync(sshPath, 0o755)
  chmodSync(scpPath, 0o755)
  return { sshPath, scpPath }
}

function makeLocalAndRemoteRepos() {
  const localRepo = tmp('kovo-rb-local-')
  const remoteHome = tmp('kovo-rb-rhome-')
  const remoteRepo = join(remoteHome, 'guardian-lab', 'repo')
  mkdirSync(dirname(remoteRepo), { recursive: true })
  git(localRepo, 'init', '-b', 'main')
  writeFileSync(join(localRepo, 'base.txt'), 'v1\n')
  git(localRepo, 'add', 'base.txt')
  git(localRepo, 'commit', '-m', 'init')
  execFileSync('git', ['clone', '--quiet', localRepo, remoteRepo], { encoding: 'utf8' })
  return { localRepo, remoteHome, remoteRepo }
}

describe('run-batch: remote git-bundle SSH dispatch', () => {
  it('parses --remote-bundle, --remote-repo-dir, and per-job remoteBranch/remoteBundle; rejects invalid targets', () => {
    const o = mod.parseArgs(['--pool', 'remote', '--remote-bundle', '--remote-repo-dir', '~/guardian-lab/repo', '--job', 'cw=echo hi'])
    assert.equal(o.remoteBundle, true)
    assert.equal(o.remoteRepoDir, '~/guardian-lab/repo')
    assert.deepEqual(mod.resolveRemoteBundleConfig(o.jobs[0], o, {}), { remoteRepoDir: '~/guardian-lab/repo', baseRef: 'HEAD' })
    // Without remoteCmd or remote bundle config, resolveRemoteBundleConfig returns null (executes locally).
    assert.equal(mod.resolveRemoteBundleConfig({ name: 'plain', cmd: 'echo hi' }, {}, {}), null)
    // Explicit remoteCmd wins over remoteBundle.
    assert.equal(mod.resolveRemoteBundleConfig({ name: 'x', cmd: 'a', remoteCmd: 'b', remoteBundle: true }, {}, {}), null)

    const files: Record<string, string> = {
      '/rb.json': JSON.stringify([{ name: 'cw', cmd: 'echo ok', kind: 'coding-worker', remoteBranch: 'agents/rb-1', remoteRepoDir: '~/guardian-lab/repo' }]),
    }
    const parsed = mod.parseArgs(['--pool', 'remote', '--jobs-file', '/rb.json'], { readFile: (p) => files[p] })
    assert.equal(parsed.jobs[0].remoteBranch, 'agents/rb-1')

    for (const bad of [
      ['--remote-repo-dir', 'relative/path', '--job', 'a=x'],
      ['--pool', 'remote', '--job', 'a=x'],
    ]) {
      assert.throws(() => mod.parseArgs(bad), mod.BatchUsageError, JSON.stringify(bad))
    }
    files['/bad-branch.json'] = JSON.stringify([{ name: 'cw', cmd: 'x', remoteBranch: '../bad' }])
    assert.throws(() => mod.parseArgs(['--jobs-file', '/bad-branch.json'], { readFile: (p) => files[p] }), mod.BatchUsageError)
  })

  const GB = 1024 * 1024
  const poolRegistry = [
    { name: 'local', local: true, interactive: true },
    { name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, interactive: false },
  ]
  const idleRemoteProbe = async (nodes: Array<Record<string, unknown>>) => ({
    probedAt: Date.now(),
    nodes: [
      { name: 'local', local: true, interactive: true, online: true, load1: 18, load5: 18, nproc: 32, memTotalKb: 92 * GB, memAvailKb: 60 * GB, hasClaude: true, hasDocker: true, hasKvm: true },
      { name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, interactive: false, online: true, load1: 0.5, load5: 0.5, nproc: 32, memTotalKb: 92 * GB, memAvailKb: 85 * GB, hasClaude: true, hasDocker: true, hasKvm: true },
    ].filter((n) => nodes.some((x) => x.name === n.name)),
  })

  it('dispatches coding-worker over SSH via git bundle when hasClaude=true, pulls back branch commit on exit 0, and keeps unconfigured jobs local', async () => {
    const { localRepo, remoteHome, remoteRepo } = makeLocalAndRemoteRepos()
    const { sshPath, scpPath } = makeFakeSshScp(remoteHome, 'ok')
    const outChunks: string[] = []
    const errChunks: string[] = []

    const commitCmd = [
      'echo "node=$KOVO_POOL_NODE remote=$KOVO_POOL_REMOTE kind=$KOVO_POOL_JOB_KIND branch=$KOVO_REMOTE_BRANCH" > remote-output.txt',
      'git config user.name Test && git config user.email test@example.com',
      'git add remote-output.txt && git commit -q -m "remote worker change"',
      'echo "[dispatch-worker] DONE status=clean exit=0 log=/tmp/remote.log"',
    ].join(' && ')

    const r = await mod.runBatch(
      {
        jobs: [
          {
            name: 'cw1',
            cmd: commitCmd,
            kind: 'coding-worker',
            repoDir: localRepo,
            remoteBranch: 'agents/remote-coding-1',
            remoteRepoDir: '~/guardian-lab/repo',
          },
          {
            name: 'plain',
            cmd: 'echo "plain-local $KOVO_POOL_NODE $KOVO_POOL_REMOTE"',
          },
        ],
        maxParallel: Infinity,
        failFast: false,
        keepRunning: false,
        logDir: tmp('kovo-rb-logs-'),
        pool: 'auto',
      },
      {
        env: { ...process.env, CI: 'true', KOVO_SSH_BIN: sshPath, KOVO_SCP_BIN: scpPath },
        stdout: { write: (s) => outChunks.push(s) },
        stderr: { write: (s) => errChunks.push(String(s)) },
        poolNodes: poolRegistry,
        probePool: idleRemoteProbe,
        poolPollMs: 20,
      },
    )
    assert.equal(r.exitCode, 0, outChunks.join('') + errChunks.join(''))
    const byName = Object.fromEntries(r.jobs.map((j) => [j.name, j]))
    assert.equal(byName.cw1.node, 'kovo-worker-1')
    assert.equal(byName.cw1.last, '[dispatch-worker] DONE status=clean exit=0 log=/tmp/remote.log')
    assert.equal(byName.plain.node, 'local')
    assert.equal(byName.plain.last, 'plain-local local 0')

    // Resulting commit was pulled back into local refs/heads/agents/remote-coding-1 via git bundle!
    const pulled = git(localRepo, 'show', 'refs/heads/agents/remote-coding-1:remote-output.txt')
    assert.equal(pulled, 'node=kovo-worker-1 remote=1 kind=coding-worker branch=agents/remote-coding-1')
    // Remote repo stays clean (isolated worktree removed).
    const wts = git(remoteRepo, 'worktree', 'list', '--porcelain').split('\n').filter((l) => l.startsWith('worktree '))
    assert.equal(wts.length, 1)
  })

  it('never reads the operator ledger from a copied env under a --test-isolation=none batch (no NODE_TEST_CONTEXT)', () => {
    // Gate shape: shared isolation=none batches set no NODE_TEST_CONTEXT, and runBatch gets a copied env.
    // A saturated real ledger (e.g. the merge gate's own live leases) must not stall placement.
    const stateDir = tmp('kovo-rb-ledger-')
    const ledgerFile = join(stateDir, 'pool-leases.json')
    const busy = { id: 'pl-gate', pid: process.pid, caller: 'merge-gate', node: 'kovo-worker-1', jobKind: 'coding-worker' }
    const lease = { ...busy, cores: 32, ramGb: 92, containers: 8, ttlMs: 3_600_000, expiresAt: Date.now() + 3_600_000 }
    const seeded = JSON.stringify({ version: 2, leases: [lease], lastPlacedAt: {} })
    writeFileSync(ledgerFile, seeded)
    const leasesUrl = pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'run-batch-leases.mjs')).href
    const probe = join(tmp('kovo-rb-probe-'), 'isolation-none.test.mjs')
    writeFileSync(
      probe,
      [
        `import { it } from 'node:test'`,
        `import assert from 'node:assert/strict'`,
        `import { createInflightLedger } from ${JSON.stringify(leasesUrl)}`,
        `it('places on an idle probe view', () => {`,
        `  const ledger = createInflightLedger({ env: { ...process.env } })`,
        `  const node = { name: 'kovo-worker-1', host: 'kovo-worker-1', online: true, load1: 0, load5: 0, nproc: 32,`,
        `    memTotalKb: ${92 * GB}, memAvailKb: ${90 * GB}, hasClaude: true, hasDocker: true, hasKvm: true }`,
        `  const job = { name: 'cw', kind: 'coding-worker' }`,
        `  assert.equal(ledger.place(job, { nodes: [node] }).decision.action, 'place')`,
        `  ledger.remove(job)`,
        `})`,
      ].join('\n'),
    )
    const env: NodeJS.ProcessEnv = { ...process.env, KOVO_STATE_DIR: stateDir }
    delete env.NODE_TEST_CONTEXT
    delete env.KOVO_POOL_LEASES_PATH
    delete env.KOVO_POOL_LEASES_OFF
    const r = spawnSync(process.execPath, ['--test', '--test-isolation=none', probe], { encoding: 'utf8', timeout: 20_000, env })
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.equal(readFileSync(ledgerFile, 'utf8'), seeded)
  })

  it('pulls back commits when a remote job exits non-zero (exit 42 handoff preserved, commits never lost)', async () => {
    const { localRepo, remoteHome } = makeLocalAndRemoteRepos()
    const { sshPath, scpPath } = makeFakeSshScp(remoteHome, 'ok')
    const errChunks: string[] = []
    const r = await mod.runBatch(
      {
        jobs: [
          {
            name: 'cw42',
            cmd: 'echo partial > p.txt && git config user.name Test && git config user.email test@example.com && git add p.txt && git commit -q -m partial && exit 42',
            kind: 'coding-worker',
            repoDir: localRepo,
            remoteBranch: 'agents/pulled-on-42',
            remoteRepoDir: '~/guardian-lab/repo',
          },
        ],
        maxParallel: Infinity,
        failFast: false,
        keepRunning: false,
        logDir: tmp('kovo-rb-logs-'),
        pool: 'auto',
      },
      {
        env: { ...process.env, CI: 'true', KOVO_SSH_BIN: sshPath, KOVO_SCP_BIN: scpPath },
        stdout: { write: () => true },
        stderr: { write: (s) => errChunks.push(String(s)) },
        poolNodes: poolRegistry,
        probePool: idleRemoteProbe,
        poolPollMs: 20,
      },
    )
    assert.equal(r.exitCode, 42)
    assert.match(errChunks.join(''), /HANDOFF_IMMEDIATE job=cw42 exit=42/)
    assert.equal(git(localRepo, 'log', '-1', '--format=%s', 'agents/pulled-on-42'), 'partial')
  })

  it('auto-falls back to local execution under --pool auto if remote SSH becomes unreachable', async () => {
    const { localRepo, remoteHome } = makeLocalAndRemoteRepos()
    const { sshPath, scpPath } = makeFakeSshScp(remoteHome, 'unreachable')
    const errChunks: string[] = []
    const r = await mod.runBatch(
      {
        jobs: [
          {
            name: 'cw-fb',
            cmd: 'echo "ran-on-$KOVO_POOL_NODE-$KOVO_POOL_REMOTE"',
            kind: 'coding-worker',
            repoDir: localRepo,
            remoteBranch: 'agents/fb-1',
            remoteRepoDir: '~/guardian-lab/repo',
          },
        ],
        maxParallel: Infinity,
        failFast: false,
        keepRunning: false,
        logDir: tmp('kovo-rb-logs-'),
        pool: 'auto',
      },
      {
        env: { ...process.env, CI: 'true', KOVO_SSH_BIN: sshPath, KOVO_SCP_BIN: scpPath },
        stdout: { write: () => true },
        stderr: { write: (s) => errChunks.push(String(s)) },
        poolNodes: poolRegistry,
        probePool: idleRemoteProbe,
        poolPollMs: 20,
      },
    )
    assert.equal(r.exitCode, 0, errChunks.join(''))
    assert.equal(r.jobs[0].node, 'local')
    assert.equal(r.jobs[0].last, 'ran-on-local-0')
    assert.match(errChunks.join(''), /REMOTE_FALLBACK_LOCAL job=cw-fb host=kovo-worker-1/)
  })
})

/**
 * run-batch.mjs: N parallel jobs -> ONE summary table + one exit (one coordinator wakeup per batch).
 * Uses fast fake shell commands only.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'run-batch.mjs')

interface Job { name: string; state: string; exit: number | null; endedAt?: number }
interface BatchModule {
  parseArgs(argv: string[], deps?: { readFile?: (p: string) => string }): { jobs: Array<{ name: string; cmd: string; cwd?: string }>; maxParallel: number; failFast: boolean; keepRunning: boolean }
  batchExitCode(jobs: Job[]): number
  statusLine(text: string): string
  BatchUsageError: new (m: string) => Error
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

function runCli(args: string[], logDir = tmp()) {
  const started = Date.now()
  const r = spawnSync(process.execPath, [SCRIPT, '--log-dir', logDir, ...args], { encoding: 'utf8', timeout: 30_000 })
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
    for (const bad of [[], ['--job', 'noequals'], ['--job', 'a=x', '--job', 'a=y'], ['--job', 'bad name=x'], ['--max-parallel', '0', '--job', 'a=x'], ['--keep-running', '--job', 'a=x'], ['--bogus']]) {
      assert.throws(() => mod.parseArgs(bad), mod.BatchUsageError, JSON.stringify(bad))
    }
    const r = runCli(['--job', 'oops'])
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--job expects/)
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
    const child = spawn(process.execPath, [SCRIPT, '--log-dir', logDir, '--job', `a=echo $$ >> ${marker}; sleep 20`, '--job', `b=echo $$ >> ${marker}; sleep 20`], { stdio: ['ignore', 'pipe', 'pipe'] })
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

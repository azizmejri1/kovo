/**
 * Shadow-CI sentinel (`scripts/shadow-ci-sentinel.mjs`) guards, hermetic via the injectable `exec`:
 *
 *  1. CLI parsing (--once / --daemon --interval / --sha / --dry-run / --json) fails fast on bad input.
 *  2. A green cycle runs cassettes -> layer1 -> layer2 in order inside the per-commit worktree with
 *     hard per-lane timeouts, records state.json + runs.jsonl, and an unchanged tip is idle.
 *  3. Layer 2 exit 3 (Docker missing) is SKIPPED, never FAIL.
 *  4. Green->red is retried once: red twice = regression (exit 1), red->green = flake (reported,
 *     exit 2, never hidden), an already-red lane is not retried (still_red).
 *  5. Fail-closed preconditions: KOVO_LLM_CASSETTE_RECORD set, dependency drift (deferred), dry-run
 *     is read-only; nothing ever pushes or touches main-red.lock.
 *  6. PID + start-time lock: live holder = busy, dead or recycled PID = stale.
 *  7. The real default exec kills the whole process group on timeout.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

interface ExecResult {
  code: number
  signal?: string | null
  timedOut: boolean
  durationMs: number
  stdout?: string
}
interface ExecOpts {
  cwd?: string
  env?: Record<string, string | undefined>
  timeoutMs?: number
  logFile?: string
  killGraceMs?: number
}
type Exec = (cmd: string, args: string[], opts?: ExecOpts) => Promise<ExecResult>
interface Opts {
  mode: string
  interval: number
  sha: string | null
  dryRun: boolean
  json: boolean
  repo: string
  stateDir: string
  lanes: string[]
  timeouts: Record<string, number>
  keep: number
}
interface LaneRecord {
  lane: string
  status: string
  verdict: string
  attempts: Array<{ status: string; code: number; gates?: Record<string, unknown> }>
}
interface CycleRecord {
  outcome: string
  sha?: string
  reason?: string
  lanes?: LaneRecord[]
  alerts?: Array<{ lane: string; kind: string }>
  skipped?: { since: string; count: number; shas: string[] }
  plan?: Array<{ lane: string; argv: string[]; timeoutSec: number }>
}
interface Deps {
  exec?: Exec
  env?: Record<string, string | undefined>
  sleep?: (ms: number) => Promise<void>
  out?: (s: string) => void
  err?: (s: string) => void
  signals?: boolean
  stopSignal?: AbortSignal
  lock?: Record<string, unknown>
}
interface SentinelModule {
  EXIT: Record<'OK' | 'REGRESSION' | 'FLAKE' | 'INFRA' | 'USAGE', number>
  parseArgs(argv: string[], env?: Record<string, string | undefined>): Opts
  runCycle(o: Opts, deps?: Deps): Promise<{ code: number; record: CycleRecord }>
  main(argv: string[], deps?: Deps): Promise<number>
  acquireLock(
    file: string,
    deps?: Record<string, unknown>,
  ): { ok: boolean; holder?: { pid: number } | null; release?: () => void }
  assertSafe(cmd: string, args: string[]): void
  defaultExec: Exec
}

const S = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/shadow-ci-sentinel.mjs')).href
)) as SentinelModule

const TIP = 'a'.repeat(40)
const NEXT = 'b'.repeat(40)
const MID = 'c'.repeat(40)

function sandbox(t: { after: (fn: () => void) => void }) {
  const root = mkdtempSync(join(tmpdir(), 'shadow-ci-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'node_modules'), { recursive: true })
  mkdirSync(join(repo, 'worker', 'node_modules'), { recursive: true })
  return { repo, stateDir: join(root, 'state') }
}

type LaneScript = Record<string, number[]>

/** Fake git + lane runner. `lanes` maps lane -> queued exit codes (default 0). */
function fakeExec(state: {
  tip: string
  lanes?: LaneScript
  lockHash?: string
  installed?: string
}) {
  const calls: Array<{ cmd: string; args: string[]; opts?: ExecOpts }> = []
  const ok = (stdout = '') => ({ code: 0, timedOut: false, durationMs: 1, stdout })
  const exec: Exec = async (cmd, args, opts) => {
    calls.push({ cmd, args, opts })
    if (cmd === 'git') {
      const [sub, a1] = args.slice(2)
      if (sub === 'rev-parse' && a1 === '--verify') {
        const ref = args[4].replace('^{commit}', '')
        return ok(ref === 'main' ? state.tip : ref.padEnd(40, ref[0]))
      }
      if (sub === 'rev-parse' && a1 === '--absolute-git-dir') return ok(join(args[1], '.git'))
      if (sub === 'rev-parse') return ok(state.lockHash ?? 'L1')
      if (sub === 'hash-object') return ok(state.installed ?? 'L1')
      if (sub === 'rev-list') return ok(`${state.tip}\n${MID}\n`)
      if (sub === 'worktree' && a1 === 'add')
        mkdirSync(join(args[6], 'worker'), { recursive: true })
      return ok()
    }
    const lane = args[0] === 'scripts/sim-gate.sh' ? 'cassettes' : args[1].slice(2)
    const code = state.lanes?.[lane]?.shift() ?? 0
    if (lane !== 'cassettes') {
      const verdict = { schema: 'kovo.flip-gates.v1', [lane]: { passed: code === 0, raw: 'x' } }
      writeFileSync(
        args[5],
        JSON.stringify({ ...verdict, kernelPostReview: { passed: true, openCount: 0 } }),
      )
    }
    return { code, timedOut: false, durationMs: 5 }
  }
  return { exec, calls }
}

const opts = (box: { repo: string; stateDir: string }, extra: string[] = []) =>
  S.parseArgs(['--repo', box.repo, '--state-dir', box.stateDir, ...extra], {})

test('parseArgs: modes, overrides, and fail-fast validation', () => {
  const o = S.parseArgs(['--daemon', '--interval', '30', '--json', '--timeout', 'layer1=90'], {
    KOVO_STATE_DIR: '/x',
  })
  assert.equal(o.mode, 'daemon')
  assert.equal(o.interval, 30)
  assert.equal(o.json, true)
  assert.equal(o.timeouts.layer1, 90)
  assert.equal(o.stateDir, '/x/shadow-ci')
  assert.deepEqual(S.parseArgs(['--lanes', 'layer2,cassettes'], {}).lanes, ['cassettes', 'layer2'])
  for (const bad of [
    ['--sha', 'zz'],
    ['--daemon', '--sha', 'abcdef1'],
    ['--interval', '0'],
    ['--lanes', 'nope'],
    ['--timeout', 'layer9=1'],
    ['--bogus'],
    ['--sha'],
  ])
    assert.throws(() => S.parseArgs(bad, {}), /invalid|unknown|needs a value|cannot/, bad.join(' '))
})

test('green cycle: ordered lanes in the worktree with hard timeouts; state + runs recorded; idle', async t => {
  const box = sandbox(t)
  const f = fakeExec({ tip: TIP })
  const { code, record } = await S.runCycle(opts(box), { exec: f.exec, env: {} })
  assert.equal(code, S.EXIT.OK)
  assert.equal(record.outcome, 'green')
  const lanes = f.calls.filter(c => c.cmd === 'bash')
  assert.deepEqual(
    lanes.map(c => c.args.slice(0, 2).join(' ')),
    [
      'scripts/sim-gate.sh',
      'scripts/verify-flip-gates.sh --layer1',
      'scripts/verify-flip-gates.sh --layer2',
    ],
  )
  const wt = join(box.stateDir, 'worktrees', TIP)
  for (const c of lanes) {
    assert.equal(c.opts?.cwd, wt)
    assert.ok((c.opts?.timeoutMs ?? 0) > 0, 'every lane has a hard timeout')
  }
  assert.equal(lanes[0].opts?.timeoutMs, 600_000)
  assert.ok(existsSync(join(wt, 'node_modules')) && existsSync(join(wt, 'worker', 'node_modules')))
  const gates = record.lanes?.[1].attempts[0].gates as Record<string, Record<string, unknown>>
  assert.deepEqual(gates.layer1, { passed: true }, 'only structured booleans survive')
  const state = JSON.parse(readFileSync(join(box.stateDir, 'state.json'), 'utf8'))
  assert.equal(state.lastTestedSha, TIP)
  assert.equal(state.lanes.layer1.lastGreenSha, TIP)
  const runs = readFileSync(join(box.stateDir, 'runs.jsonl'), 'utf8').trim().split('\n')
  assert.equal(runs.length, 1)
  const again = await S.runCycle(opts(box), { exec: f.exec, env: {} })
  assert.equal(again.record.outcome, 'idle')
  const pinned = await S.runCycle(opts(box, ['--sha', TIP, '--lanes', 'cassettes']), {
    exec: f.exec,
    env: {},
  })
  assert.equal(pinned.record.outcome, 'green', '--sha re-tests a seen commit')
})

test('layer2 exit 3 (Docker missing) is SKIPPED, never FAIL', async t => {
  const box = sandbox(t)
  const f = fakeExec({ tip: TIP, lanes: { layer2: [3] } })
  const { code, record } = await S.runCycle(opts(box), { exec: f.exec, env: {} })
  assert.equal(code, S.EXIT.OK)
  assert.deepEqual(
    record.lanes?.map(l => [l.lane, l.status, l.verdict]),
    [
      ['cassettes', 'PASS', 'green'],
      ['layer1', 'PASS', 'green'],
      ['layer2', 'SKIPPED', 'skipped'],
    ],
  )
  assert.equal(f.calls.filter(c => c.args[1] === '--layer2').length, 1, 'a skip is not retried')
})

test('green->red retries once: regression vs flake (reported), and still_red is not retried', async t => {
  const box = sandbox(t)
  const lanes: LaneScript = { cassettes: [0], layer1: [0], layer2: [0] }
  const f = fakeExec({ tip: TIP, lanes })
  assert.equal((await S.runCycle(opts(box), { exec: f.exec, env: {} })).record.outcome, 'green')

  // Next tip: layer1 red twice -> regression; cassettes red then green -> flake.
  const errs: string[] = []
  Object.assign(lanes, { cassettes: [1, 0], layer1: [1, 1], layer2: [0] })
  const s2 = fakeExec({ tip: NEXT, lanes })
  const code = await S.main(['--repo', box.repo, '--state-dir', box.stateDir, '--json'], {
    exec: s2.exec,
    env: {},
    out: () => {},
    err: s => errs.push(s),
    signals: false,
  })
  assert.equal(code, S.EXIT.REGRESSION)
  const runs = readFileSync(join(box.stateDir, 'runs.jsonl'), 'utf8').trim().split('\n')
  const r2 = JSON.parse(runs.at(-1)!) as CycleRecord
  assert.deepEqual(
    r2.lanes?.map(l => [l.lane, l.verdict, l.attempts.length]),
    [
      ['cassettes', 'flake', 2],
      ['layer1', 'regression', 2],
      ['layer2', 'green', 1],
    ],
  )
  assert.deepEqual(
    r2.skipped,
    { since: TIP, count: 1, shas: [MID] },
    'skipped range kept for bisect',
  )
  assert.deepEqual(
    errs.map(e => JSON.parse(e.replace('SHADOW_CI_ALERT ', ''))).map(a => `${a.lane}:${a.kind}`),
    ['cassettes:flake', 'layer1:regression'],
    'flakes are alerted, never hidden',
  )
  const state = JSON.parse(readFileSync(join(box.stateDir, 'state.json'), 'utf8'))
  assert.equal(state.lanes.cassettes.flakes, 1)
  assert.equal(state.lanes.layer1.status, 'red')
  assert.equal(state.lanes.layer1.lastGreenSha, TIP)

  // Still red on the next tip: no retry, no new alert. A pure flake cycle exits 2.
  Object.assign(lanes, { cassettes: [1, 0], layer1: [1], layer2: [0] })
  const s3 = fakeExec({ tip: 'd'.repeat(40), lanes })
  const r3 = await S.runCycle(opts(box), { exec: s3.exec, env: {} })
  assert.equal(r3.code, S.EXIT.FLAKE)
  const l1 = r3.record.lanes?.find(l => l.lane === 'layer1')
  assert.equal(l1?.verdict, 'still_red')
  assert.equal(l1?.attempts.length, 1)
  assert.deepEqual(
    r3.record.alerts?.map(a => a.kind),
    ['flake'],
  )
})

test('fail-closed preconditions, read-only dry-run, deferred deps, and no push / red-lock side effects', async t => {
  const box = sandbox(t)
  const f = fakeExec({ tip: TIP })
  const rec = await S.runCycle(opts(box), {
    exec: f.exec,
    env: { KOVO_LLM_CASSETTE_RECORD: '/tmp/x.jsonl' },
  })
  assert.equal(rec.code, S.EXIT.INFRA)
  assert.equal(rec.record.reason, 'cassette_record_env_set')
  assert.equal(f.calls.length, 0, 'nothing runs while recording is enabled')

  const dry = await S.runCycle(opts(box, ['--dry-run']), { exec: f.exec, env: {} })
  assert.equal(dry.record.outcome, 'planned')
  assert.deepEqual(
    dry.record.plan?.map(p => p.lane),
    ['cassettes', 'layer1', 'layer2'],
  )
  assert.equal(existsSync(box.stateDir), false, 'dry-run writes no state')
  assert.ok(!f.calls.some(c => c.cmd === 'bash' || c.args.includes('worktree')))

  const drift = fakeExec({ tip: TIP, lockHash: 'NEW', installed: 'OLD' })
  mkdirSync(box.stateDir, { recursive: true })
  const deferred = await S.runCycle(opts(box), { exec: drift.exec, env: {} })
  assert.equal(deferred.record.outcome, 'deferred')
  assert.equal(deferred.record.reason, 'deps_drift:package-lock.json')
  assert.ok(!drift.calls.some(c => c.cmd === 'bash'), 'stale deps never run lanes')

  for (const c of [...f.calls, ...drift.calls])
    assert.ok(
      !c.args.includes('push') && !c.args.some(a => /main-red\.lock/.test(a)),
      c.args.join(' '),
    )
  assert.throws(() => S.assertSafe('git', ['-C', '.', 'push', 'origin', 'main']), /refuses/)
  assert.throws(
    () => S.assertSafe('bash', ['scripts/merge-stream.sh', '--clear-red-lock']),
    /refuses/,
  )
})

test('lock: live holder is busy; dead or recycled PID is stale; release only removes own lock', t => {
  const box = sandbox(t)
  const file = join(box.stateDir, 'sentinel.lock')
  const starts: Record<number, string> = { 100: 'T100', 200: 'T200' }
  const deps = (pid: number, alive: number[]) => ({
    pid,
    procStartTime: (p: number) => starts[p] ?? null,
    pidAlive: (p: number) => alive.includes(p),
  })
  const a = S.acquireLock(file, deps(100, [100]))
  assert.equal(a.ok, true)
  const b = S.acquireLock(file, deps(200, [100, 200]))
  assert.equal(b.ok, false)
  assert.equal(b.holder?.pid, 100)
  starts[100] = 'T100-reused'
  assert.equal(S.acquireLock(file, deps(200, [100, 200])).ok, true, 'recycled PID is stale')
  a.release?.()
  assert.equal(existsSync(file), true, 'a stale holder never deletes the new lock')
  writeFileSync(file, '{"pid":300,"startTime":"T"}\n')
  assert.equal(S.acquireLock(file, deps(100, [100])).ok, true, 'dead PID is stale')
})

test('daemon: one cycle per poll, stops on the stop signal and releases the lock', async t => {
  const box = sandbox(t)
  const f = fakeExec({ tip: TIP })
  const outs: string[] = []
  const stop = new AbortController()
  const code = await S.main(
    ['--daemon', '--interval', '1', '--repo', box.repo, '--state-dir', box.stateDir],
    {
      exec: f.exec,
      env: {},
      out: s => outs.push(s),
      err: () => {},
      signals: false,
      stopSignal: stop.signal,
      sleep: async () => stop.abort(),
    },
  )
  assert.equal(code, S.EXIT.OK)
  assert.equal(outs.length, 1)
  assert.match(outs[0], /^shadow-ci green a{40} cassettes=green/)
  assert.equal(existsSync(join(box.stateDir, 'sentinel.lock')), false)
})

test('default exec: a hard timeout kills the whole process group', async t => {
  const box = sandbox(t)
  mkdirSync(box.stateDir, { recursive: true })
  const pidFile = join(box.stateDir, 'grandchild.pid')
  const script = `sleep 30 & echo $! > ${JSON.stringify(pidFile)}; wait`
  const r = await S.defaultExec('bash', ['-c', script], { timeoutMs: 150, killGraceMs: 100 })
  assert.equal(r.timedOut, true)
  const pid = Number(readFileSync(pidFile, 'utf8'))
  const gone = () => {
    try {
      process.kill(pid, 0)
      return false
    } catch {
      return true
    }
  }
  for (let i = 0; i < 40 && !gone(); i += 1) await new Promise(res => setTimeout(res, 10))
  assert.ok(gone(), 'grandchild in the lane process group was killed')
})

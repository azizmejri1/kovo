/**
 * Recall feeder: file-lease-disjoint continuous dispatch, Dynamic AIMD admission (cap 32, per-node
 * health, rate-limit backoff), decoupled merge handoff, reaping, atomic queue store.
 * All pool / process / spawn / PSI / log side effects are injected; queues live in per-test dirs
 * under the Kovo scratch root (`resolveKovoTmpDir`, never `/tmp`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FEEDER = join(REPO_ROOT, 'scripts/recall-feeder.mjs')
const rf: Mod = await import(pathToFileURL(FEEDER).href)
const aimd: Mod = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/recall-aimd-controller.mjs')).href
)
const { resolveKovoTmpDir }: Mod = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-tmpdir.mjs')).href
)

const node = (name: string, pct: number, online = true) => ({
  name,
  online,
  headroom: { effectiveFreeRatio: pct / 100 },
})
const POOL3 = { nodes: [node('local', 60), node('kovo-worker-1', 70), node('kovo-worker-2', 80)] }

function tmpQueue(t: TestContext): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'recall-feeder-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'recall-queue.json')
}

let clock = Date.parse('2026-12-01T00:00:00Z')
const tick = () => new Date((clock += 1000))

function seed(queuePath: string, items: Array<Record<string, unknown>>) {
  const q = { version: 1, items: [] as unknown[] }
  for (const it of items) rf.addItem(q, { promptFile: '/p.md', mode: 'implement', ...it }, tick())
  rf.writeQueueAtomic(queuePath, q)
}

function harness(queuePath: string, over: Record<string, unknown> = {}) {
  const spawned: string[] = []
  const exits = new Map<string, { exitCode: number }>()
  const logs = new Map<string, string>()
  let pid = 1000
  const run = (extra: Record<string, unknown> = {}) =>
    rf.runTick({
      queuePath,
      getPoolStatus: () => POOL3,
      readLocalSignals: () => ({}),
      readLogTail: (log: string) => logs.get(log) ?? '',
      isAlive: () => true,
      readExit: (log: string) => exits.get(log) ?? null,
      spawnJob: (item: Mod) => {
        spawned.push(item.stream)
        return { pid: ++pid, log: `log-${item.stream}` }
      },
      redLockExists: () => false,
      now: tick,
      ...over,
      ...extra,
    })
  return { run, spawned, exits, logs }
}

describe('recall-feeder lease conflicts', () => {
  test('exact and directory-prefix overlap; disjoint and sibling-prefix paths do not conflict', () => {
    assert.equal(rf.hasLeaseConflict(['./src/a.ts'], [' src/a.ts ']), true)
    assert.equal(rf.hasLeaseConflict(['src/a/'], ['src/a/b.ts']), true)
    assert.equal(rf.hasLeaseConflict(['src/a/b/c.ts'], ['src/a/']), true)
    assert.equal(rf.hasLeaseConflict(['src/a/'], ['src/ab.ts']), false)
    assert.equal(rf.hasLeaseConflict(['src/a.ts'], ['src/b.ts']), false)
    assert.equal(rf.hasLeaseConflict([], ['src/b.ts']), false)
  })

  test('overlapping 2nd job blocks while disjoint 3rd job dispatches in the same tick', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'one', files: ['src/server/verify/compiler/'] },
      { stream: 'two', files: ['src/server/verify/compiler/foo.ts'] },
      { stream: 'three', files: ['scripts/other.mjs'] },
    ])
    const h = harness(q)
    const r = h.run()
    assert.deepEqual(h.spawned, ['one', 'three'])
    assert.deepEqual(
      r.blocked.map((b: Mod) => [b.stream, b.reason]),
      [['two', 'lease_conflict']],
    )
    assert.equal(rf.readQueue(q).items.find((i: Mod) => i.stream === 'two').status, 'queued')
  })

  test('research items ignore write leases and dispatch freely', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'impl', files: ['src/x.ts'] },
      { stream: 'res', mode: 'research', files: ['src/x.ts'] },
    ])
    const h = harness(q)
    h.run()
    assert.deepEqual(h.spawned.sort(), ['impl', 'res'])
  })

  test('higher priority wins a same-file conflict regardless of insertion order', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'low', files: ['src/x.ts'], priority: 10 },
      { stream: 'high', files: ['src/x.ts'], priority: 90 },
    ])
    const h = harness(q)
    h.run()
    assert.deepEqual(h.spawned, ['high'])
  })
})

describe('recall-feeder admission backpressure', () => {
  test('offline nodes provide no spawn burst; online nodes give SPAWN_BURST_PER_NODE each', t => {
    const q = tmpQueue(t)
    seed(
      q,
      ['a', 'b', 'c', 'd'].map(s => ({ stream: s, files: [`src/${s}.ts`] })),
    )
    const pool = {
      nodes: [
        node('local', 20),
        node('kovo-worker-1', 30, false),
        node('kovo-worker-2', 90, false),
      ],
    }
    const h = harness(q, { getPoolStatus: () => pool })
    const r = h.run()
    assert.equal(r.slots, rf.SPAWN_BURST_PER_NODE)
    assert.equal(h.spawned.length, rf.SPAWN_BURST_PER_NODE)
    assert.deepEqual(r.aimd.blockedNodes.map((b: Mod) => b.name).sort(), [
      'kovo-worker-1',
      'kovo-worker-2',
    ])
    assert.equal(r.blocked.filter((b: Mod) => b.reason === 'no_slot').length, 2)
  })

  test('hardCap caps total running jobs', t => {
    const q = tmpQueue(t)
    seed(
      q,
      ['a', 'b', 'c'].map(s => ({ stream: s, files: [`src/${s}.ts`] })),
    )
    const h = harness(q)
    h.run({ hardCap: 2 })
    assert.equal(h.spawned.length, 2)
    h.run({ hardCap: 2 })
    assert.equal(h.spawned.length, 2, 'still saturated while both run')
  })

  test('main-red.lock holds implement items but lets research through', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'impl', files: ['src/x.ts'] },
      { stream: 'res', mode: 'research', files: [] },
    ])
    const h = harness(q, { redLockExists: () => true })
    const r = h.run()
    assert.deepEqual(h.spawned, ['res'])
    assert.equal(r.yieldRedMain, true)
  })

  test('unavailable pool degrades to zero slots instead of throwing', t => {
    const q = tmpQueue(t)
    seed(q, [{ stream: 'a', files: ['src/a.ts'] }])
    const h = harness(q, { getPoolStatus: () => ({ nodes: [], error: 'offline' }) })
    const r = h.run()
    assert.equal(r.slots, 0)
    assert.equal(r.poolError, 'offline')
    assert.deepEqual(h.spawned, [])
  })
})

describe('recall-feeder reaping', () => {
  test('reaping a finished job releases its lease so the blocked job dispatches on the next tick', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'first', files: ['src/shared.ts'], priority: 90 },
      { stream: 'second', files: ['src/shared.ts'] },
    ])
    const h = harness(q)
    h.run()
    assert.deepEqual(h.spawned, ['first'])
    h.run()
    assert.deepEqual(h.spawned, ['first'], 'still leased while first runs')
    h.exits.set('log-first', { exitCode: 0 })
    const r = h.run()
    assert.deepEqual(h.spawned, ['first', 'second'])
    assert.equal(r.events[0].event, 'REAP')
    const items = rf.readQueue(q).items
    assert.equal(items.find((i: Mod) => i.stream === 'first').status, 'done')
    assert.equal(items.find((i: Mod) => i.stream === 'second').status, 'running')
  })

  test('exit 42 maps to handoff, other non-zero to failed, dead pid without sidecar to failed/process_lost', t => {
    const q = tmpQueue(t)
    seed(
      q,
      ['h', 'f', 'l'].map(s => ({ stream: s, files: [`src/${s}.ts`] })),
    )
    const h = harness(q, { isAlive: () => false })
    h.run()
    h.exits.set('log-h', { exitCode: 42 })
    h.exits.set('log-f', { exitCode: 3 })
    h.run()
    const by = Object.fromEntries(rf.readQueue(q).items.map((i: Mod) => [i.stream, i]))
    assert.equal(by.h.status, 'handoff')
    assert.equal(by.f.status, 'failed')
    assert.equal(by.l.status, 'failed')
    assert.equal(by.l.note, 'process_lost')
  })

  test('wrapper records the child exit code in the <log>.exit.json sidecar', t => {
    const log = join(dirname(tmpQueue(t)), 'job.log')
    const r = spawnSync(
      process.execPath,
      [FEEDER, '__wrap', log, '--', process.execPath, '-e', 'process.exit(42)'],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 0)
    assert.equal(rf.readExitSidecar(log).exitCode, 42)
  })

  test('dry-run neither spawns nor writes the queue', t => {
    const q = tmpQueue(t)
    seed(q, [{ stream: 'a', files: ['src/a.ts'] }])
    const h = harness(q)
    const r = h.run({ dryRun: true })
    assert.equal(r.events.length, 1)
    assert.deepEqual(h.spawned, [])
    assert.equal(rf.readQueue(q).items[0].status, 'queued')
  })
})

describe('recall-feeder queue store + CLI', () => {
  test('atomic write leaves no temp files and round-trips; corrupt queue fails with exit 2', t => {
    const q = tmpQueue(t)
    rf.writeQueueAtomic(q, { version: 1, items: [] })
    assert.deepEqual(readdirSync(dirname(q)), ['recall-queue.json'])
    assert.deepEqual(rf.readQueue(q), { version: 1, items: [] })
    writeFileSync(q, '{nope')
    assert.throws(
      () => rf.readQueue(q),
      (e: Mod) => e.exitCode === 2,
    )
  })

  test('dispatch args carry auto-merge/repair only for implement, kernel-review when flagged', () => {
    const base = { stream: 's', promptFile: '/p.md', model: 'opus', timeoutSec: 1800 }
    const impl = rf.dispatchArgs({ ...base, mode: 'implement', kernelReview: true })
    assert.ok(impl.includes('--auto-merge') && impl.includes('--kernel-review'))
    assert.equal(impl[impl.indexOf('--pool') + 1], 'auto')
    assert.equal(impl[impl.indexOf('--auto-repair') + 1], '2')
    const res = rf.dispatchArgs({ ...base, mode: 'research', kernelReview: false })
    assert.ok(!res.includes('--auto-merge') && !res.includes('--kernel-review'))
    const dec = rf.dispatchArgs({ ...base, mode: 'implement', mergeMode: 'decoupled' })
    assert.ok(!dec.includes('--auto-merge') && !dec.includes('--auto-repair'))
  })

  test('tick flags: --max-concurrent aliases --hard-cap (<= 32); merge modes are exclusive', () => {
    assert.deepEqual(rf.resolveTickFlags(rf.parseArgs(['tick'])), {
      hardCap: 32,
      decoupledMerge: false,
    })
    assert.equal(rf.resolveTickFlags(rf.parseArgs(['tick', '--max-concurrent', '8'])).hardCap, 8)
    assert.equal(rf.resolveTickFlags(rf.parseArgs(['tick', '--hard-cap', '12'])).hardCap, 12)
    assert.throws(
      () => rf.parseArgs(['tick', '--hard-cap', '33']),
      (e: Mod) => e.exitCode === 1,
    )
    assert.throws(
      () => rf.parseArgs(['tick', '--min-headroom', '25']),
      (e: Mod) => e.exitCode === 1,
    )
    const both = rf.parseArgs(['tick', '--hard-cap', '4', '--max-concurrent', '5'])
    assert.throws(
      () => rf.resolveTickFlags(both),
      (e: Mod) => e.exitCode === 1,
    )
    const dec = rf.parseArgs(['run', '--decoupled-merge'])
    assert.equal(rf.resolveTickFlags(dec).decoupledMerge, true)
    const clash = rf.parseArgs(['run', '--decoupled-merge', '--auto-merge'])
    assert.throws(
      () => rf.resolveTickFlags(clash),
      (e: Mod) => e.exitCode === 1,
    )
  })

  test('v1 queue without aimdState defaults to cwnd=32 and persists aimdState after a tick', t => {
    const q = tmpQueue(t)
    seed(q, [{ stream: 'a', files: ['src/a.ts'] }])
    assert.equal(rf.readQueue(q).aimdState, undefined)
    const r = harness(q).run()
    assert.equal(r.aimd.cwnd, aimd.HARD_MAX_CONCURRENT)
    const stored = rf.readQueue(q).aimdState
    assert.equal(stored.cwnd, 32)
    assert.equal(stored.hardCap, 32)
    writeFileSync(q, JSON.stringify({ version: 1, items: [], aimdState: [1] }))
    assert.throws(
      () => rf.readQueue(q),
      (e: Mod) => e.exitCode === 2,
    )
  })

  test('CLI add rejects a duplicate active stream with exit 2; cancel marks it failed/cancelled', t => {
    const q = tmpQueue(t)
    const prompt = join(dirname(q), 'p.md')
    writeFileSync(prompt, 'x')
    const cli = (...args: string[]) =>
      spawnSync(process.execPath, [FEEDER, ...args, '--queue', q], { encoding: 'utf8' })
    assert.equal(
      cli('add', '--stream', 's1', '--prompt-file', prompt, '--files', './src/a.ts,src/b/').status,
      0,
    )
    assert.equal(
      cli('add', '--stream', 's1', '--prompt-file', prompt, '--files', 'src/c.ts').status,
      2,
    )
    assert.equal(
      cli('add', '--stream', 's2', '--prompt-file', prompt, '--files', '').status,
      1,
      'implement needs a lease',
    )
    assert.deepEqual(rf.readQueue(q).items[0].files, ['src/a.ts', 'src/b/'])
    assert.equal(cli('cancel', '--stream', 's1').status, 0)
    const item = rf.readQueue(q).items[0]
    assert.equal(item.status, 'failed')
    assert.equal(item.note, 'cancelled')
    assert.equal(existsSync(`${q}.lock`), false)
  })
})

const GB = 1024 * 1024
const hostNode = (name: string, over: Record<string, unknown> = {}) => ({
  name,
  online: true,
  local: name === 'local',
  memAvailKb: 64 * GB,
  load1: 2,
  nproc: 32,
  headroom: { effectiveFreeRatio: 0.8 },
  ...over,
})
const HOSTS3 = { nodes: ['local', 'kovo-worker-1', 'kovo-worker-2'].map(n => hostNode(n)) }
const seedN = (q: string, n: number) =>
  seed(
    q,
    Array.from({ length: n }, (_, i) => ({ stream: `s${i}`, files: [`src/s${i}.ts`] })),
  )

describe('recall-feeder Dynamic AIMD admission', () => {
  test('saturates to the hard cap of 32 and never above it', t => {
    const q = tmpQueue(t)
    seedN(q, 40)
    const h = harness(q, { getPoolStatus: () => HOSTS3, spawnBurstPerNode: 20 })
    const r = h.run()
    assert.equal(h.spawned.length, 32)
    assert.equal(r.aimd.effectiveLimit, 32)
    assert.equal(r.blocked.filter((b: Mod) => b.reason === 'no_slot').length, 8)
    const again = h.run()
    assert.equal(h.spawned.length, 32, 'no spawn while at capacity')
    assert.equal(again.aimd.reason, 'at_capacity')
    assert.throws(
      () => h.run({ hardCap: 33 }),
      (e: Mod) => e.exitCode === 1,
    )
  })

  test('default burst ramps SPAWN_BURST_PER_NODE per eligible node per tick', t => {
    const q = tmpQueue(t)
    seedN(q, 20)
    const h = harness(q, { getPoolStatus: () => HOSTS3 })
    h.run()
    assert.equal(h.spawned.length, 3 * rf.SPAWN_BURST_PER_NODE)
    h.run()
    assert.equal(h.spawned.length, 6 * rf.SPAWN_BURST_PER_NODE)
  })

  test('low RAM / high load / local PSI / gate shield block ONLY the hot node', t => {
    const cases: Array<[string, Mod, Mod, string, string]> = [
      [
        'low_ram',
        {
          nodes: [
            hostNode('local'),
            hostNode('kovo-worker-1', { memAvailKb: 4 * GB }),
            hostNode('kovo-worker-2'),
          ],
        },
        {},
        'kovo-worker-1',
        'low_ram',
      ],
      [
        'high_load',
        {
          nodes: [
            hostNode('local'),
            hostNode('kovo-worker-1'),
            hostNode('kovo-worker-2', { load1: 60 }),
          ],
        },
        {},
        'kovo-worker-2',
        'high_load',
      ],
      ['mem_psi', HOSTS3, { psiMem: 40 }, 'local', 'mem_psi'],
      ['cpu_psi', HOSTS3, { psiCpu: 90 }, 'local', 'cpu_psi'],
      [
        'remote gate',
        HOSTS3,
        { remoteGateHosts: ['kovo-worker-1'] },
        'kovo-worker-1',
        'gate_shield',
      ],
      ['merge lock', HOSTS3, { mergeLockHeld: true }, 'local', 'gate_shield'],
    ]
    for (const [label, pool, signals, hot, reason] of cases) {
      const q = tmpQueue(t)
      seedN(q, 10)
      const h = harness(q, { getPoolStatus: () => pool, readLocalSignals: () => signals })
      const r = h.run()
      assert.deepEqual(r.aimd.blockedNodes, [{ name: hot, reasons: [reason] }], label)
      assert.equal(r.aimd.eligibleNodes.length, 2, label)
      assert.equal(h.spawned.length, 2 * rf.SPAWN_BURST_PER_NODE, label)
    }
  })

  test('every node hot: zero spawns with reason no_eligible_nodes', t => {
    const q = tmpQueue(t)
    seedN(q, 3)
    const pool = { nodes: HOSTS3.nodes.map(n => ({ ...n, memAvailKb: GB })) }
    const h = harness(q, { getPoolStatus: () => pool })
    const r = h.run()
    assert.equal(r.slots, 0)
    assert.equal(r.aimd.reason, 'no_eligible_nodes')
    assert.deepEqual(h.spawned, [])
  })

  test('429 / <synthetic> reaps halve cwnd with a 60s cooldown, then ramp +2 per clean 60s', t => {
    const q = tmpQueue(t)
    seedN(q, 12)
    let nowMs = Date.parse('2026-12-02T00:00:00Z')
    const now = () => new Date(nowMs)
    const h = harness(q, { getPoolStatus: () => HOSTS3, now, spawnBurstPerNode: 20 })
    h.run()
    assert.equal(h.spawned.length, 12)
    h.exits.set('log-s0', { exitCode: 42 })
    h.logs.set('log-s0', 'handoff reason model-mismatch:assistant:<synthetic>\n')
    h.exits.set('log-s1', { exitCode: 1 })
    h.logs.set('log-s1', 'API Error: 429 rate limited\n')
    nowMs += 1000
    const r = h.run()
    assert.deepEqual(
      r.events.filter((e: Mod) => e.event === 'REAP').map((e: Mod) => e.rateLimit),
      ['model-mismatch:assistant:<synthetic>', '429'],
    )
    const backoff = r.events.find((e: Mod) => e.event === 'AIMD_BACKOFF')
    assert.deepEqual([backoff.from, backoff.cwnd], [32, 16])
    assert.equal(r.aimd.backoffActive, true)
    assert.equal(r.slots, 0)
    assert.equal(rf.readQueue(q).aimdState.cwnd, 16, 'persisted')
    nowMs += 61_000
    assert.equal(h.run().aimd.cwnd, 18)
    nowMs += 61_000
    assert.equal(h.run().aimd.cwnd, 20)
  })

  test('a single 429, or a 429 log on a clean exit, does not back off', t => {
    const q = tmpQueue(t)
    seedN(q, 2)
    const h = harness(q, { getPoolStatus: () => HOSTS3 })
    h.run()
    h.exits.set('log-s0', { exitCode: 0 })
    h.logs.set('log-s0', 'status: 429\n')
    h.exits.set('log-s1', { exitCode: 1 })
    h.logs.set('log-s1', '"statusCode": 529\n')
    const r = h.run()
    assert.equal(r.aimd.cwnd, 32)
    assert.deepEqual(
      r.events.map((e: Mod) => e.rateLimit ?? null),
      [null, '529'],
    )
  })

  test('signal parsers: rate-limit log labels, remote-gate hosts, node metrics', () => {
    assert.equal(rf.detectRateLimitEvent(1, 'HTTP/1.1 529 Overloaded'), '529')
    assert.equal(rf.detectRateLimitEvent(1, '{"type":"overloaded_error"}'), '529')
    assert.equal(rf.detectRateLimitEvent(1, 'rate_limit_error'), '429')
    assert.equal(rf.detectRateLimitEvent(1, 'compiled 429 files'), null)
    assert.equal(rf.detectRateLimitEvent(0, 'API Error: 429'), null)
    const ps = [
      'node scripts/pool-scheduler.mjs remote-gate --host kovo-worker-2 --branch x',
      'node scripts/pool-scheduler.mjs status --json',
      'bash scripts/worker-gate.sh --preflight',
    ].join('\n')
    assert.deepEqual(rf.parseRemoteGateHosts(ps), ['kovo-worker-2'])
    const [local, remote] = rf.buildNodeMetrics(
      { nodes: [hostNode('local', { heavyProcs: { gate: 3 } }), hostNode('kovo-worker-1')] },
      { psiMem: 5, psiCpu: 7, mergeLockHeld: false, remoteGateHosts: [] },
    )
    assert.deepEqual(
      [local.freeRamGB, local.cores, local.psiMemSomeAvg10, local.activeGate],
      [64, 32, 5, false],
      'worker preflight gate processes never shield the node',
    )
    assert.deepEqual(
      [remote.psiMemSomeAvg10, remote.psiCpuSomeAvg10],
      [null, null],
      'PSI is local-only',
    )
    const signals = rf.readLocalSignals({
      readFile: (p: string) => {
        if (p.endsWith('memory')) return 'some avg10=12.50 avg60=1 avg300=1 total=1\n'
        throw Object.assign(new Error('missing'), { code: 'ENOENT' })
      },
      exists: () => true,
      ps: () => '',
      mergeLockPath: 'unused',
    })
    assert.deepEqual(signals, {
      psiMem: 12.5,
      psiCpu: null,
      mergeLockHeld: true,
      remoteGateHosts: [],
    })
  })
})

describe('recall-feeder decoupled merge', () => {
  test('clean implement exit becomes ready_to_merge and KEEPS its lease; research still ends done', t => {
    const q = tmpQueue(t)
    seed(q, [
      { stream: 'impl', files: ['src/shared.ts'], priority: 90 },
      { stream: 'res', mode: 'research', files: [] },
      { stream: 'bad', files: ['src/bad.ts'] },
    ])
    const args: Record<string, string[]> = {}
    const h = harness(q, {
      decoupledMerge: true,
      spawnJob: (item: Mod) => {
        args[item.stream] = rf.dispatchArgs(item)
        h.spawned.push(item.stream)
        return { pid: 1, log: `log-${item.stream}` }
      },
    })
    h.run()
    assert.ok(!args.impl.includes('--auto-merge'), 'worker never waits on the merge lock')
    for (const s of ['impl', 'res', 'bad'])
      h.exits.set(`log-${s}`, { exitCode: s === 'bad' ? 3 : 0 })
    const r = h.run()
    const by = Object.fromEntries(rf.readQueue(q).items.map((i: Mod) => [i.stream, i]))
    assert.equal(by.impl.status, 'ready_to_merge')
    assert.equal(by.impl.mergeMode, 'decoupled')
    assert.equal(by.res.status, 'done')
    assert.equal(by.bad.status, 'failed')
    const reapImpl = r.events.find((e: Mod) => e.event === 'REAP' && e.stream === 'impl')
    assert.deepEqual(reapImpl.released, [])
    assert.equal(r.counts.ready_to_merge, 1)

    const queue = rf.readQueue(q)
    rf.addItem(queue, { stream: 'follow', promptFile: '/p.md', files: ['src/shared.ts'] }, tick())
    assert.throws(
      () => rf.addItem(queue, { stream: 'impl', promptFile: '/p.md', files: ['src/x.ts'] }, tick()),
      (e: Mod) => e.exitCode === 2,
      'stream still active while awaiting merge',
    )
    rf.writeQueueAtomic(q, queue)
    const r2 = h.run()
    assert.deepEqual(
      r2.blocked.map((b: Mod) => [b.stream, b.reason]),
      [['follow', 'lease_conflict']],
    )
  })

  test('inline merge (default) keeps --auto-merge and ends clean implement items done', t => {
    const q = tmpQueue(t)
    seed(q, [{ stream: 'impl', files: ['src/a.ts'] }])
    const h = harness(q)
    h.run()
    h.exits.set('log-impl', { exitCode: 0 })
    h.run()
    const item = rf.readQueue(q).items[0]
    assert.equal(item.mergeMode, 'inline')
    assert.equal(item.status, 'done')
    assert.ok(rf.dispatchArgs(item).includes('--auto-merge'))
  })
})

describe('recall-feeder owner-verified queue lock', () => {
  const OLD_S = (Date.now() - 120_000) / 1000
  const plantLock = (q: string, body: string, old = true) => {
    writeFileSync(`${q}.lock`, body)
    if (old) utimesSync(`${q}.lock`, OLD_S, OLD_S)
  }
  const ownerJson = (pid: number, token: string) =>
    JSON.stringify({ pid, token, acquiredAt: '2026-01-01T00:00:00.000Z' })
  const deadPid = () => spawnSync(process.execPath, ['-e', '']).pid as number

  test('a live pid lock older than 30s is NOT stolen (times out with exit 2, lock intact)', t => {
    const q = tmpQueue(t)
    const live = ownerJson(process.pid, 'live-owner')
    plantLock(q, live)
    let ran = false
    assert.throws(
      () => rf.withQueueLock(q, () => (ran = true), { waitMs: 150 }),
      (e: Mod) => e.exitCode === 2 && /live pid/.test(e.message),
    )
    assert.equal(ran, false)
    assert.equal(readFileSync(`${q}.lock`, 'utf8'), live)
  })

  test('a dead pid lock is reclaimed, and the new lock records { pid, token, acquiredAt }', t => {
    const q = tmpQueue(t)
    plantLock(q, ownerJson(deadPid(), 'dead-owner'), false)
    const seen = rf.withQueueLock(q, () => rf.readQueueLockOwner(`${q}.lock`))
    assert.equal(seen.pid, process.pid)
    assert.match(seen.token, /^[0-9a-f-]{36}$/)
    assert.ok(Number.isFinite(Date.parse(seen.acquiredAt)))
    assert.equal(existsSync(`${q}.lock`), false, 'released after fn')
    assert.deepEqual(
      readdirSync(dirname(q)).filter(f => f.includes('.lock.')),
      [],
      'no temp/tombstone files left behind',
    )
  })

  test('a corrupt lock is reclaimed only once older than 30s', t => {
    const q = tmpQueue(t)
    plantLock(q, '', false)
    assert.throws(
      () => rf.withQueueLock(q, () => 1, { waitMs: 150 }),
      (e: Mod) => e.exitCode === 2,
    )
    plantLock(q, '{not json')
    assert.equal(
      rf.withQueueLock(q, () => 7),
      7,
    )
    assert.equal(existsSync(`${q}.lock`), false)
  })

  test('finally never deletes a lock now owned by another token', t => {
    const q = tmpQueue(t)
    const other = ownerJson(process.pid, 'someone-else')
    rf.withQueueLock(q, () => writeFileSync(`${q}.lock`, other))
    assert.equal(readFileSync(`${q}.lock`, 'utf8'), other)
  })

  test('runTick probes the pool / local signals / red lock without holding the queue lock', t => {
    const q = tmpQueue(t)
    seed(q, [{ stream: 'a', files: ['src/a.ts'] }])
    const lockFree = () => assert.equal(existsSync(`${q}.lock`), false, 'probe ran under lock')
    let probes = 0
    const h = harness(q, {
      getPoolStatus: () => (lockFree(), probes++, POOL3),
      readLocalSignals: () => (lockFree(), probes++, {}),
      redLockExists: () => (lockFree(), probes++, false),
    })
    const r = h.run()
    assert.equal(probes, 3)
    assert.deepEqual(h.spawned, ['a'])
    assert.equal(r.counts.running, 1)
  })
})

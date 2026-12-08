/**
 * SCHEDULER-TURBO real-headroom model (scripts/lib/pool-headroom.mjs + scripts/pool-scheduler.mjs pickWithLeases)
 * and the cross-headless retry ladder (scripts/lib/kovo-dispatch-helpers.mjs):
 *  (a) I/O-bound Claude billing: 5 idle claude rooms + 1 chromium at load1 < 3 keep > 50% CPU headroom on `local`
 *      even with their coding-worker leases live;
 *  (b) a lease's predicted CPU decays linearly to 0 at 45s (no phantom deduction on top of load1);
 *  (c) merge-gate / worker-gate / kvm-cert admit on headless nodes at 20-36% headroom (15% floor);
 *  (d) a failed headless job retries on the sibling headless node before `local`;
 *  (e) pickWithLeases folds container reservations and never places lease-less.
 * Hermetic: injected node state, ps snapshots, memory / temp lease ledgers.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', f)).href
const pool = await import(lib('pool-scheduler.mjs'))
const leases = await import(lib('lib/pool-leases.mjs'))
const helpers = await import(lib('lib/kovo-dispatch-helpers.mjs'))

const GB = 1024 * 1024
type AnyNode = Record<string, unknown>
const node = (name: string, o: AnyNode = {}): AnyNode => {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: local ? 32 : 96,
    memTotalKb: (local ? 92 : 128) * GB,
    memAvailKb: (local ? 80 : 120) * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: !local,
    heavyProcs: { total: 0 },
    ...o,
  }
}
/** A headless node (96 cores unless overridden) whose live load1 leaves exactly `ratio` of its usable cores free. */
const headlessAt = (name: string, ratio: number, o: AnyNode = {}) =>
  node(name, { load1: Number(o.nproc ?? 96) * 0.85 * (1 - ratio), ...o })

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-headroom-turbo-'))
  roots.push(d)
  return d
}

/** 5 `claude` rooms launched 10s ago (fresh census weight) + 1 headless chromium (+ helpers) + an idle dockerd. */
const FRESH_ROOMS_PS = [
  ...[101, 102, 103, 104, 105].map(g => `${g} Sl 10 /home/u/.local/bin/claude --resume`),
  '200 Sl 5400 /usr/lib/chromium/chromium --headless --remote-debugging-port=0',
  '200 Sl 5400 /usr/lib/chromium/chromium --type=renderer',
  '300 Ssl 9000 /usr/bin/dockerd -H fd://',
].join('\n')

const lease = (nodeName: string, jobKind: string, startedAt: number, o: AnyNode = {}) => {
  const prof = pool.JOB_PROFILES[jobKind]
  return {
    id: `pl-${jobKind}-${startedAt}`,
    node: nodeName,
    jobKind,
    cores: prof.cores,
    ramGb: prof.ramGb,
    startedAt,
    ...o,
  }
}

describe('(a) I/O-bound claude billing keeps the desktop placeable', () => {
  it('5 idle claude rooms + 1 chromium at load1 < 3 report > 50% CPU headroom on local', () => {
    const census = pool.countHeavyProcesses(FRESH_ROOMS_PS)
    assert.deepEqual([census.claude, census.chromium, census.total], [5, 1, 6])
    const now = 10_000_000
    // Their coding-worker leases (recorded pre-turbo at the full 4-core profile) are 60s old.
    const live = [101, 102, 103, 104, 105].map(g =>
      lease('local', 'coding-worker', now - 60_000, { id: `pl-${g}` }),
    )
    const local = node('local', { load1: 2.6, heavyProcs: census })
    const turbo = pool.computeHeadroom(local, pool.leaseInflight(live, now).local)
    assert.ok(turbo.freeCpuRatio > 0.5, `turbo cpu headroom ${turbo.freeCpuRatio}`)
    assert.equal(turbo.inflightCores, 0)
    // A fresh claude group never reserves more than the I/O-bound cost, even untracked by any lease.
    const untracked = pool.computeHeadroom(local)
    assert.ok(
      untracked.heavyBurstCores <= 5 * pool.IO_BOUND_JOB_COST.cores + 2,
      `${untracked.heavyBurstCores}`,
    )
    assert.ok(untracked.freeCpuRatio > 0.5, `untracked cpu headroom ${untracked.freeCpuRatio}`)
    // The pre-turbo fold (full profile cost, 50% residual forever) is what read the desktop as saturated.
    const w = pool.inflightWeight(60_000)
    const cw = pool.JOB_PROFILES['coding-worker']
    const legacy = { cores: 5 * cw.cores * w, ramGb: 5 * cw.ramGb * w, jobs: 5 }
    assert.ok(pool.computeHeadroom(local, legacy).freeCpuRatio < 0.5)
    // The ledger fold every placement path uses (pool-daemon, run-batch, warm-farm, pick) IS the turbo fold.
    assert.deepEqual(leases.leasesToInflight(live, now), pool.leaseInflight(live, now))
    assert.deepEqual(
      leases.leasesToInflight(live, now, { weight: () => 1 }),
      pool.leaseInflight(live, now),
    )
  })

  it('claude kinds resolve to the billed 0.5 core / 2 GiB cost; CPU-heavy kinds keep their profile', () => {
    for (const kind of ['coding-worker', 'code-audit']) {
      const p = pool.resolveProfile(kind)
      assert.deepEqual([p.cores, p.ramGb, p.billing], [0.5, 2, 'io-bound'], kind)
    }
    for (const kind of ['tsc', 'merge-gate', 'docker-build', 'kvm-cert']) {
      const p = pool.resolveProfile(kind)
      assert.deepEqual(
        [p.cores, p.ramGb],
        [pool.JOB_PROFILES[kind].cores, pool.JOB_PROFILES[kind].ramGb],
        kind,
      )
    }
  })
})

describe('(b) 45s decay-only launch reservation', () => {
  it('CPU weight decays linearly from 100% at t=0 to 0% at 45s; RAM keeps its ramp residual', () => {
    assert.equal(pool.LAUNCH_CPU_DECAY_MS, 45_000)
    assert.equal(pool.launchCpuWeight(0), 1)
    assert.equal(pool.launchCpuWeight(22_500), 0.5)
    assert.equal(pool.launchCpuWeight(45_000), 0)
    assert.equal(pool.launchCpuWeight(600_000), 0)
    const now = 5_000_000
    const at = (ageMs: number) =>
      pool.leaseInflight([lease('kovo-worker-1', 'merge-gate', now - ageMs)], now)['kovo-worker-1']
    assert.deepEqual(at(0), { cores: 8, ramGb: 10, jobs: 1 })
    assert.equal(at(22_500).cores, 4)
    const settled = at(45_000)
    assert.equal(settled.cores, 0)
    assert.ok(settled.ramGb > 0 && settled.ramGb < 10, `ram ${settled.ramGb}`)
    assert.equal(at(3_600_000).ramGb, 10 * pool.INFLIGHT_RESIDUAL)
  })

  it('pickWithLeases sees no phantom CPU from a 46s-old placement', () => {
    const store = leases.createMemoryLeaseStore()
    const state = [headlessAt('kovo-worker-1', 0.5)]
    const t0 = 7_000_000
    const first = pool.pickWithLeases(
      state,
      { job: 'merge-gate', leasePid: process.pid },
      { store, now: t0 },
    )
    assert.equal(first.decision.action, 'place')
    assert.ok(first.lease, 'first placement recorded a lease')
    const fresh = pool.pickWithLeases(
      state,
      { job: 'merge-gate', dryRun: true },
      { store, now: t0 + 1_000 },
    )
    const later = pool.pickWithLeases(
      state,
      { job: 'merge-gate', dryRun: true },
      { store, now: t0 + 46_000 },
    )
    assert.ok(fresh.decision.headroom.inflightCores > 7, `${fresh.decision.headroom.inflightCores}`)
    assert.equal(later.decision.headroom.inflightCores, 0)
    assert.equal(later.decision.headroom.freeCores, pool.computeHeadroom(state[0]).freeCores)
  })
})

describe('(c) headless gate admission floor (15%)', () => {
  for (const ratio of [0.2, 0.25, 0.3, 0.36]) {
    it(`merge-gate / worker-gate / kvm-cert admit on a headless node at ${ratio * 100}% headroom`, () => {
      for (const kind of ['merge-gate', 'worker-gate', 'kvm-cert']) {
        const d = pool.selectNode([headlessAt('kovo-worker-1', ratio)], kind)
        assert.equal(d.action, 'place', `${kind} at ${ratio}: ${d.reason}`)
        assert.equal(d.node, 'kovo-worker-1')
      }
    })
  }

  it('gates prefer a headless node at the floor over an idle interactive desktop', () => {
    const d = pool.selectNode([node('local'), headlessAt('kovo-worker-1', 0.2)], 'merge-gate')
    assert.equal(d.node, 'kovo-worker-1')
    // Non-gate kinds keep the 30% headless-first bar (the floor is gate-only).
    assert.equal(
      pool.selectNode([node('local'), headlessAt('kovo-worker-1', 0.2)], 'tsc').node,
      'local',
    )
  })

  it('below the floor, or without 8 free cores / the RAM a kind needs, a gate still waits', () => {
    assert.equal(
      pool.selectNode([headlessAt('kovo-worker-1', 0.1)], 'merge-gate').reason,
      'pool_saturated',
    )
    const small = node('kovo-worker-1', { nproc: 16, load1: 8 }) // 5.6 free cores (41%)
    assert.equal(pool.selectNode([small], 'worker-gate').reason, 'insufficient_cores')
    // RAM is not elastic: a 16 GiB KVM cert needs 16 GiB free even at a healthy ratio.
    const lowRam = headlessAt('kovo-worker-1', 0.5, { memTotalKb: 40 * GB, memAvailKb: 20 * GB })
    assert.equal(pool.selectNode([lowRam], 'kvm-cert').reason, 'insufficient_ram')
    // The floor never lets a gate onto the interactive desktop below its normal bar.
    const busyLocal = node('local', { load1: 32 * 0.6 * 0.8 }) // 20% headroom, 3.8 free cores
    assert.equal(pool.selectNode([busyLocal], 'merge-gate').action, 'wait')
  })
})

describe('(d) cross-headless retry ladder', () => {
  const registry = pool.DEFAULT_POOL
  it('a job that failed on a headless node retries on its headless sibling before local', () => {
    assert.deepEqual(
      helpers.retryPlacementLadder({ node: 'kovo-worker-1', pool: 'auto', registry }),
      [
        { pool: 'remote', nodes: ['kovo-worker-2', 'kovo-worker-3'] },
        { pool: 'local', nodes: ['local'] },
      ],
    )
    assert.deepEqual(helpers.retryPlacementLadder({ node: 'kovo-worker-2', registry }), [
      { pool: 'remote', nodes: ['kovo-worker-1', 'kovo-worker-3'] },
      { pool: 'local', nodes: ['local'] },
    ])
  })

  it('a local failure retries on every headless node first; pinned pools stay pinned', () => {
    assert.deepEqual(helpers.retryPlacementLadder({ node: 'local', pool: 'auto', registry }), [
      { pool: 'remote', nodes: ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3'] },
      { pool: 'local', nodes: ['local'] },
    ])
    assert.deepEqual(
      helpers.retryPlacementLadder({ node: 'kovo-worker-1', pool: 'local', registry }),
      [{ pool: 'local', nodes: ['local'] }],
    )
    assert.deepEqual(
      helpers.retryPlacementLadder({ node: 'kovo-worker-1', pool: 'remote', registry }),
      [{ pool: 'remote', nodes: ['kovo-worker-2', 'kovo-worker-3'] }],
    )
  })

  it('a pool with a single headless node retries it before falling back to local', () => {
    const solo = registry.filter((n: AnyNode) => n.local || n.name === 'kovo-worker-1')
    assert.deepEqual(
      helpers.retryPlacementLadder({ node: 'local', pool: 'auto', registry: solo }),
      [
        { pool: 'remote', nodes: ['kovo-worker-1'] },
        { pool: 'local', nodes: ['local'] },
      ],
    )
    assert.deepEqual(
      helpers.retryPlacementLadder({ node: 'kovo-worker-1', pool: 'auto', registry: solo }),
      [{ pool: 'local', nodes: ['local'] }],
    )
  })
})

describe('post-job cooldown lease', () => {
  it('holds a short, billed, container-free lease on the node a job just left', () => {
    const store = leases.createMemoryLeaseStore()
    const l = helpers.recordCooldownLease({
      node: 'kovo-worker-2',
      jobKind: 'coding-worker',
      registry: pool.DEFAULT_POOL,
      store,
    })
    assert.equal(helpers.POST_JOB_COOLDOWN_MS, 30_000)
    assert.deepEqual(
      [l.node, l.host, l.caller, l.ttlMs, l.containers, l.cores],
      ['kovo-worker-2', 'kovo-worker-2', 'kovo-dispatch:cooldown', 30_000, 0, 0.125],
    )
  })
})

describe('(e) pickWithLeases shares the pool-leases transaction', () => {
  it('folds pending container reservations into Docker admission', () => {
    const store = leases.createMemoryLeaseStore()
    const state = [headlessAt('kovo-worker-1', 0.6, { nproc: 32, activeContainers: 45 })] // ceiling 48
    const now = 9_000_000
    const first = pool.pickWithLeases(
      state,
      { job: 'bench-scan', leasePid: process.pid },
      { store, now },
    )
    assert.equal(first.decision.action, 'place')
    assert.equal(first.lease.containers, pool.JOB_PROFILES['bench-scan'].containers)
    const second = pool.pickWithLeases(
      state,
      { job: 'bench-scan', leasePid: process.pid },
      { store, now: now + 1_000 },
    )
    assert.equal(second.decision.action, 'wait')
    assert.deepEqual(second.decision.rejected, [
      { node: 'kovo-worker-1', reason: 'containers_saturated' },
    ])
    assert.equal(second.lease, null)
  })

  it('container reservations also count against activeEphemeralContainers (what dockerAdmission reads)', () => {
    const store = leases.createMemoryLeaseStore()
    // 60 running, 45 of them ephemeral (15 resting warm-farm): the ephemeral ceiling (48) is what binds.
    const busy = { nproc: 32, activeContainers: 60, activeEphemeralContainers: 45 }
    const state = [headlessAt('kovo-worker-1', 0.6, busy)]
    const now = 9_000_000
    const pick = (t: number) =>
      pool.pickWithLeases(state, { job: 'bench-scan', leasePid: process.pid }, { store, now: t })
    assert.equal(pick(now).decision.action, 'place')
    const second = pick(now + 1_000)
    assert.equal(second.decision.action, 'wait', 'the pending reservation is not dropped')
    assert.deepEqual(second.decision.rejected, [
      { node: 'kovo-worker-1', reason: 'containers_saturated' },
    ])
    const [view] = leases.withContainerReservations(state, store.ledger.leases, now + 1_000)
    const added = pool.JOB_PROFILES['bench-scan'].containers
    assert.deepEqual(
      [view.activeContainers, view.activeEphemeralContainers, view.reservedContainers],
      [60 + added, 45 + added, added],
    )
  })

  it('--node-name pins and --exclude-node skips candidates (by name, ssh host, or the local keyword)', () => {
    const state = [
      node('local', { nproc: 32, load1: 0 }),
      headlessAt('kovo-worker-1', 0.9, { host: 'w1.internal' }),
      headlessAt('kovo-worker-2', 0.6),
    ]
    const pick = (o: AnyNode) =>
      pool.pickWithLeases(
        state,
        { job: 'merge-gate', noLease: true, ...o },
        { store: leases.createMemoryLeaseStore() },
      )
    assert.equal(pick({}).decision.node, 'kovo-worker-1')
    assert.equal(pick({ nodeName: 'kovo-worker-2' }).decision.node, 'kovo-worker-2')
    assert.equal(pick({ excludeNode: 'w1.internal' }).decision.node, 'kovo-worker-2')
    assert.equal(pick({ nodeName: 'local' }).decision.node, 'local')
    assert.equal(pick({ nodeName: 'kovo-worker-9' }).decision.action, 'wait')
    assert.throws(
      () => pool.parseCliArgs(['pick', '--job', 'merge-gate', '--exclude-node', 'a b']),
      /invalid node name/,
    )
    const cli = pool.parseCliArgs([
      'pick',
      '--job',
      'merge-gate',
      '--exclude-node',
      'kovo-worker-1',
    ])
    assert.equal(cli.excludeNode, 'kovo-worker-1')
  })

  it('records the billed cost and the container weight on the lease', () => {
    const store = leases.createMemoryLeaseStore()
    const r = pool.pickWithLeases(
      [headlessAt('kovo-worker-1', 0.6)],
      { job: 'coding-worker', leasePid: process.pid },
      { store },
    )
    assert.deepEqual([r.lease.cores, r.lease.ramGb, r.lease.containers], [0.5, 2, 0])
  })

  it('a ledger error is a lease_ledger_unavailable wait, never a lease-less placement', () => {
    const blocker = join(tmp(), 'not-a-dir')
    writeFileSync(blocker, '')
    const r = pool.pickWithLeases(
      [headlessAt('kovo-worker-1', 0.6)],
      { job: 'merge-gate' },
      { path: join(blocker, 'leases.json') },
    )
    assert.equal(r.decision.action, 'wait')
    assert.equal(r.decision.reason, 'lease_ledger_unavailable')
    assert.equal(r.lease, null)
  })

  it('a disabled file ledger falls back to a process-local store (still leased)', () => {
    const env = { ...process.env, KOVO_POOL_LEASES_OFF: '1' }
    const r = pool.pickWithLeases(
      [headlessAt('kovo-worker-2', 0.6)],
      { job: 'tsc', leasePid: process.pid },
      { env },
    )
    assert.equal(r.decision.action, 'place')
    assert.ok(r.lease?.id, 'placed with a lease')
  })

  it('a file ledger round-trips pick -> renew -> release', () => {
    const path = join(tmp(), 'pool-leases.json')
    const r = pool.pickWithLeases(
      [headlessAt('kovo-worker-1', 0.6)],
      { job: 'merge-gate', leasePid: process.pid },
      { path },
    )
    assert.ok(r.lease?.id)
    const renewed = leases.renewPlacementLease(r.lease.id, { path, now: Date.now() + 60_000 })
    assert.ok(renewed && renewed.expiresAt > r.lease.expiresAt)
    assert.equal(leases.releasePlacementLease(r.lease.id, { path }), true)
  })
})

describe('merge-gate placement: bounded wait + lease heartbeat', async () => {
  const mgp = await import(lib('lib/merge-gate-placement.mjs'))
  it('re-polls transient capacity waits up to the bound, then gives up; non-transient waits return at once', async () => {
    let clock = 0
    const seen: string[] = []
    const deps = {
      maxSec: 60,
      pollSec: 15,
      now: () => clock,
      sleep: async (ms: number) => void (clock += ms),
      log: (m: string) => seen.push(m),
    }
    const waits = [
      { action: 'wait', reason: 'pool_saturated' },
      { action: 'wait', reason: 'insufficient_cores' },
    ]
    const placed = await mgp.pickWithBoundedWait(
      async () => waits.shift() ?? { action: 'place', host: 'kovo-worker-2' },
      deps,
    )
    assert.deepEqual([placed.action, placed.host, seen.length], ['place', 'kovo-worker-2', 2])
    clock = 0
    const timedOut = await mgp.pickWithBoundedWait(
      async () => ({ action: 'wait', reason: 'pool_saturated' }),
      deps,
    )
    assert.equal(timedOut.action, 'wait')
    assert.ok(clock <= 60_000, `waited ${clock}ms`)
    clock = 0
    const hard = await mgp.pickWithBoundedWait(
      async () => ({ action: 'wait', reason: 'no_eligible_node' }),
      deps,
    )
    assert.deepEqual([hard.reason, clock], ['no_eligible_node', 0])
  })

  it('the heartbeat renews until the lease is gone, then stops', async () => {
    let calls = 0
    const logs: string[] = []
    const stop = mgp.startLeaseHeartbeat('pl-x', {
      intervalMs: 5,
      renew: () => (++calls < 3 ? { id: 'pl-x' } : null),
      log: (m: string) => logs.push(m),
    })
    // Poll for the stop instead of a fixed sleep: timers lag under a loaded gate (5ms ticks can slip past 60ms).
    const deadline = Date.now() + 5_000
    while (logs.length === 0 && Date.now() < deadline) await new Promise(r => setTimeout(r, 5))
    await new Promise(r => setTimeout(r, 30)) // a few more intervals: a stopped heartbeat must not renew again
    stop()
    assert.equal(calls, 3)
    assert.equal(logs.length, 1)
    assert.match(logs[0], /not_found/)
  })
})

describe('node-role slice caps + low-priority background sync', async () => {
  const memcap = await import(lib('lib/worker-memcap.mjs'))
  const sync = await import(lib('sync-remote-main.mjs'))
  const daemon = await import(lib('merge-queue-daemon.mjs'))
  it('headless pool nodes get the wider worker / gate slice caps; local and unknown nodes the interactive ones', () => {
    assert.equal(memcap.nodeRole({ KOVO_POOL_NODE: 'kovo-worker-2' }), 'headless')
    assert.equal(memcap.nodeRole({ KOVO_POOL_NODE: 'local' }), 'local')
    assert.equal(memcap.nodeRole({}), 'local')
    assert.deepEqual(memcap.systemdSliceArgs('workers', 'local'), [
      '--slice=kovo-workers.slice',
      '-p',
      'MemoryMax=48G',
      '-p',
      'CPUQuota=1800%',
    ])
    assert.deepEqual(memcap.systemdSliceArgs('workers', 'headless'), [
      '--slice=kovo-workers.slice',
      '-p',
      'MemoryMax=56G',
      '-p',
      'CPUQuota=2600%',
    ])
    assert.equal(memcap.sliceCaps('gates', 'headless').slice, 'kovo-gates.slice')
  })

  it('the remote gate script exports the pool node env, so worker-gate on a headless node gets the headless role', () => {
    const sha = 'a'.repeat(40)
    const script = pool.buildRemoteGateScript({
      remoteTmp: '/tmp/kovo-rg-1',
      runId: 'r1',
      sha,
      nodeName: 'kovo-worker-3',
    })
    const line = script.split('\n').find((l: string) => l.includes('KOVO_POOL_NODE='))
    assert.equal(
      line,
      "export KOVO_POOL_NODE='kovo-worker-3' KOVO_POOL_REMOTE=1 KOVO_POOL_JOB_KIND=merge-gate",
    )
    assert.ok(
      script.indexOf(line) < script.indexOf('bash -c'),
      'exported before the gate command runs',
    )
    assert.equal(memcap.nodeRole({ KOVO_POOL_NODE: 'kovo-worker-3' }), 'headless')
    assert.throws(
      () => pool.buildRemoteGateScript({ remoteTmp: '/tmp/x', runId: 'r', sha }),
      /invalid nodeName/,
    )
  })

  it('sync git work runs under nice + ionice on Linux only when both are available', () => {
    const has = () => true
    assert.deepEqual(sync.lowPriorityArgv('git', ['fetch'], { platform: 'linux', has }), {
      cmd: 'nice',
      args: ['-n', '10', 'ionice', '-c', '2', '-n', '7', 'git', 'fetch'],
    })
    assert.deepEqual(sync.lowPriorityArgv('git', ['fetch'], { platform: 'darwin', has }), {
      cmd: 'git',
      args: ['fetch'],
    })
    assert.deepEqual(
      sync.lowPriorityArgv('git', ['fetch'], { platform: 'linux', has: () => false }),
      { cmd: 'git', args: ['fetch'] },
    )
  })

  it('merge-queue-daemon passes an explicit --remote-gate auto by default', () => {
    const opts = daemon.parseArgs(['--once'])
    assert.deepEqual(daemon.remoteGateArgs(opts), [
      '--remote-gate',
      process.env.KOVO_MERGE_REMOTE_GATE || 'auto',
    ])
  })
})

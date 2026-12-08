/**
 * Exit Gate CLUSTER-LB: class-level seam suite LB-E1..LB-E7 (one fast, hermetic file over the real modules).
 *
 *  LB-E1 one pool-leases.json v2 ledger shared by pool-scheduler `pickWithLeases`, run-batch-leases, the
 *        pool-daemon HTTP front end, and warm-farm `reserveSlot`: a cross-process 8-job mixed burst places every
 *        job leased, never double-books a slot, renews cleanly, and lands at headlessSkew < 0.25.
 *  LB-E2 headroom tiers + SCHEDULER-TURBO: idle claude rooms keep the desktop > 50% free, headlessOnly kinds never
 *        land on `local`, a lease's CPU decays to 0 at 45s, headless gates fit down to the 15% floor.
 *  LB-E3 standing (resting warm-farm) vs ephemeral containers, maxStandingContainers, 2 + 2 Flash split, verify cap 4.
 *  LB-E4 pool-kvm-run: kvm-cert is headlessOnly, leased, renewed, released; `local` is never a candidate.
 *  LB-E5 retry ladder prefers a headless sibling before `local`; merge-batch bisect + remote-gate defaults.
 *  LB-E6 node-role slice caps (48G / 1800% local, 56G / 2600% headless) through the real systemctl argv.
 *  LB-E7 pool-events.jsonl allowlist, pulse-cluster JSON (jobsByNode / headlessSkew), remote-only liveness.
 *
 * Hermetic: injected node state, temp ledgers / journals / state dirs, an in-process daemon on port 0, and
 * short-lived child processes for real cross-process contention. No SSH, no systemd, no Docker.
 */
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', f)).href
const pool = await import(lib('pool-scheduler.mjs'))
const leases = await import(lib('lib/pool-leases.mjs'))
const events = await import(lib('lib/pool-events.mjs'))
const daemonMod = await import(lib('pool-daemon.mjs'))
const quota = await import(lib('lib/pool-disk-quota.mjs'))
const topo = await import(lib('lib/warm-farm-topology.mjs'))
const farm = await import(lib('lib/warm-farm-placement.mjs'))
const kvm = await import(lib('pool-kvm-run.mjs'))
const helpers = await import(lib('lib/kovo-dispatch-helpers.mjs'))
const mergeBatch = await import(lib('merge-batch.mjs'))
const mqd = await import(lib('merge-queue-daemon.mjs'))
const memcap = await import(lib('lib/worker-memcap.mjs'))
const pulse = await import(lib('lib/pulse-cluster.mjs'))

type AnyNode = Record<string, any>
type Lease = Record<string, any>
const GB = 1024 * 1024
const HEADLESS = ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3']
const HEADLESS_ONLY_KINDS = [
  'bench-scan',
  'docker-build',
  'flash-scan',
  'kvm-cert',
  'lab-witness',
  'warm-farm',
]

/** Probed node: 32-core pool box; the Claude CLI lives on the desktop only, KVM on headless only. */
const node = (name: string, o: AnyNode = {}): AnyNode => {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: local ? 2.5 : 1,
    load5: 0,
    nproc: 32,
    memTotalKb: (local ? 92 : 256) * GB,
    memAvailKb: (local ? 70 : 240) * GB,
    hasClaude: local,
    hasDocker: true,
    hasKvm: !local,
    diskAvailGb: 200,
    activeContainers: 0,
    standingWarmContainers: 0,
    activeEphemeralContainers: 0,
    heavyProcs: { total: 0 },
    ...o,
  }
}
const POOL_NODES = ['local', ...HEADLESS].map(n => node(n))
/** A headless node whose live load1 leaves exactly `ratio` of its usable cores free. */
const headlessAt = (name: string, ratio: number, nproc = 32) =>
  node(name, { nproc, load1: nproc * 0.85 * (1 - ratio) })

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-cluster-lb-'))
  roots.push(d)
  return d
}
const seedLease = (o: AnyNode, nodeName: string, s: AnyNode) =>
  leases.transactPlacement({
    ...o,
    select: () => ({ action: 'place', node: nodeName }),
    lease: () => s,
  }).lease

// ---------------------------------------------------------------------------------------------
// Cross-process burst harness (LB-E1 + LB-E7): every child places, reports, then holds its leases
// (live owner PID) until the parent closes its stdin.
// ---------------------------------------------------------------------------------------------

const CHILD = `
const mode = process.env.LB_MODE
const kinds = process.env.LB_KINDS.split(',')
const nodes = JSON.parse(process.env.LB_NODES)
const path = process.env.KOVO_POOL_LEASES_PATH
const url = (f) => process.env.LB_SCRIPTS + '/' + f
const out = []
if (mode === 'pick') {
  const pool = await import(url('pool-scheduler.mjs'))
  for (const job of kinds) {
    const r = pool.pickWithLeases(nodes, { job, leasePid: process.pid }, { path })
    out.push({ via: mode, kind: job, action: r.decision.action, node: r.decision.node ?? null, leaseId: r.lease?.id ?? null })
  }
} else if (mode === 'runbatch') {
  const rbl = await import(url('lib/run-batch-leases.mjs'))
  const handle = rbl.createInflightLedger({ path })
  for (const kind of kinds) {
    const r = handle.place({ name: 'lb-' + kind, kind }, { nodes })
    out.push({ via: mode, kind, action: r.decision.action, node: r.decision.node ?? null, leaseId: r.lease?.id ?? null })
  }
} else if (mode === 'daemon') {
  const d = await import(url('pool-daemon.mjs'))
  for (const jobKind of kinds) {
    const r = await d.acquireLease({ jobKind, port: Number(process.env.LB_PORT), autoStart: false, pid: process.pid, caller: 'lb-suite' })
    out.push({ via: mode + ':' + r.via, kind: jobKind, action: r.action, node: r.node ?? null, leaseId: r.leaseId ?? null })
  }
} else if (mode === 'kvm') {
  const farm = await import(url('lib/warm-farm-placement.mjs'))
  const topo = await import(url('lib/warm-farm-topology.mjs'))
  const r = farm.reserveSlot({ nodes: nodes.filter((n) => !n.interactive).map((n) => n.name), jobKind: 'kvm-cert',
    perNodeCap: farm.KVM_SLOTS_PER_NODE, state: { nodes }, topology: topo.DEFAULT_TOPOLOGY, leaseOpts: { path } })
  out.push({ via: mode, kind: 'kvm-cert', action: r.decision.action, node: r.decision.node ?? null,
    reason: r.decision.reason ?? null, leaseId: r.lease?.id ?? null })
}
process.stdout.write(JSON.stringify(out) + '\\n')
process.stdin.resume()
process.stdin.on('end', () => process.exit(0))
`

type Placement = {
  via: string
  kind: string
  action: string
  node: string | null
  leaseId: string | null
  reason?: string | null
}
type Holder = { child: ChildProcess; result: Promise<Placement[]>; exited: Promise<void> }

function spawnHolder(mode: string, kinds: string[], env: Record<string, string>): Holder {
  const child = spawn(process.execPath, ['--input-type=module', '-e', CHILD], {
    env: {
      ...process.env,
      ...env,
      LB_MODE: mode,
      LB_KINDS: kinds.join(','),
      LB_NODES: JSON.stringify(POOL_NODES),
      LB_SCRIPTS: join(REPO_ROOT, 'scripts'),
    },
    stdio: ['pipe', 'pipe', 'inherit'],
  })
  const exited = new Promise<void>(r => child.on('close', () => r()))
  const result = new Promise<Placement[]>((res, rej) => {
    let buf = ''
    child.stdout!.on('data', d => {
      buf += d
      const nl = buf.indexOf('\n')
      if (nl !== -1) res(JSON.parse(buf.slice(0, nl)))
    })
    child.on('error', rej)
    child.on('close', code => rej(new Error(`holder ${mode} exited ${code} before reporting`)))
  })
  return { child, result, exited }
}
async function releaseHolders(holders: Holder[]) {
  for (const h of holders) h.child.stdin!.end()
  await Promise.all(holders.map(h => h.exited))
}

/** Job mix of the burst: 4 headlessOnly Docker scans, 2 gates, 2 Claude workers (I/O-bound, desktop only). */
const BURST: Array<[string, string[]]> = [
  ['pick', ['flash-scan', 'coding-worker']],
  ['runbatch', ['bench-scan', 'worker-gate']],
  ['daemon', ['flash-scan', 'merge-gate']],
  ['pick', ['bench-scan', 'coding-worker']],
]

describe('LB-E1 unified pool-leases v2 ledger under cross-process contention', () => {
  const dir = tmp()
  const ledgerPath = join(dir, 'pool-leases.json')
  const eventsPath = join(dir, 'pool-events.jsonl')
  const env = { KOVO_POOL_LEASES_PATH: ledgerPath, KOVO_POOL_EVENTS_PATH: eventsPath }
  let daemon: { start: () => Promise<{ port: number }>; stop: () => Promise<void> }
  let holders: Holder[] = []
  let placed: Placement[] = []
  let live: Lease[] = []

  before(async () => {
    daemon = daemonMod.createPoolDaemonServer({
      port: 0,
      probeCacheMs: 0,
      ledger: { path: ledgerPath, env: { ...process.env, ...env } },
      loadConfig: () => POOL_NODES,
      probe: async () => ({ probedAt: Date.now(), nodes: POOL_NODES }),
    })
    const info = await daemon.start()
    holders = BURST.map(([mode, kinds]) =>
      spawnHolder(mode, kinds, { ...env, LB_PORT: String(info.port) }),
    )
    placed = (await Promise.all(holders.map(h => h.result))).flat()
    live = leases.readLeaseSnapshot({ path: ledgerPath }).leases
  })
  after(async () => {
    await releaseHolders(holders)
    await daemon?.stop()
  })

  it('8-job mixed burst over pick / run-batch / daemon: every job placed AND leased, zero double-booking', () => {
    assert.equal(placed.length, 8)
    for (const p of placed) {
      assert.equal(p.action, 'place', JSON.stringify(p))
      assert.match(String(p.leaseId), /^pl-/, `lease-less placement: ${JSON.stringify(p)}`)
    }
    assert.ok(
      placed.some(p => p.via === 'daemon:daemon'),
      'daemon path exercised over HTTP',
    )
    const ids = placed.map(p => p.leaseId)
    assert.equal(new Set(ids).size, 8, 'no lease id reused')
    assert.deepEqual(
      live.map(l => l.id).sort(),
      [...ids].sort(),
      'ledger holds exactly the 8 leases',
    )
    for (const p of placed)
      assert.equal(live.find(l => l.id === p.leaseId)?.node, p.node, 'decision node == leased node')
    // No node is booked past its usable capacity by the burst (every reservation is visible to the next pick).
    const inflight = pool.leaseInflight(live, Date.now())
    for (const n of POOL_NODES) {
      const h = pool.computeHeadroom(n, inflight[n.name])
      assert.ok(h.freeCores >= 0 && h.freeRamGb >= 0, `${n.name} over-booked: ${JSON.stringify(h)}`)
    }
  })

  it('headlessOnly kinds land on headless nodes and the burst balances to headlessSkew < 0.25', () => {
    for (const p of placed)
      if (HEADLESS_ONLY_KINDS.includes(p.kind)) assert.notEqual(p.node, 'local', p.kind)
    assert.deepEqual(
      placed.filter(p => p.kind === 'coding-worker').map(p => p.node),
      ['local', 'local'],
    )
    const skew = events.computeClusterSkew({ nodes: POOL_NODES, leases: live })
    assert.ok(skew.headlessSkew < 0.25, JSON.stringify(skew.jobsByNode))
    assert.equal(skew.headlessJobs, 6)
  })

  it('renewPlacementLease heartbeats every burst lease in place (same id, startedAt, node)', () => {
    const later = Date.now() + 60_000
    for (const l of live) {
      const r = leases.renewPlacementLease(l.id, { path: ledgerPath, now: later })
      assert.ok(r, `lease ${l.jobKind} lost`)
      assert.deepEqual([r.id, r.node, r.startedAt], [l.id, l.node, l.startedAt])
      assert.equal(r.expiresAt, later + l.ttlMs)
    }
  })

  it('LB-E7: every decision is journaled leased, allowlisted, and pulse-cluster reports the burst', () => {
    const { events: evs, malformed } = events.readPoolEvents({ path: eventsPath })
    assert.equal(malformed, 0)
    const places = evs.filter((e: AnyNode) => e.type === 'place')
    assert.equal(places.length, 8)
    assert.ok(places.every((e: AnyNode) => e.leased === true))
    assert.deepEqual(
      places.map((e: AnyNode) => e.leaseId).sort(),
      placed.map(p => p.leaseId).sort(),
    )
    const allow = ['v', 'ts', 'type', 'node', 'jobKind', 'leaseId', 'leased', 'queueWaitMs']
    for (const e of evs)
      for (const k of Object.keys(e)) assert.ok(allow.includes(k), `non-allowlisted key ${k}`)
    const skew = events.computeClusterSkew({ nodes: POOL_NODES, leases: live, events: evs })
    assert.equal(skew.unleasedPlacements, 0)

    const state = tmp()
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts/lib/pulse-cluster.mjs'),
        'pulse',
        '--state-dir',
        state,
        '--now-epoch',
        String(Math.floor(Date.now() / 1000)),
        '--skip-proc-scan',
      ],
      { env: { ...process.env, ...env, KOVO_COMPUTE_POOL: '' }, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
    const { cluster } = JSON.parse(r.stdout)
    assert.equal(cluster.liveLeases, 8)
    assert.deepEqual(cluster.jobsByNode, {
      local: 2,
      'kovo-worker-1': 2,
      'kovo-worker-2': 2,
      'kovo-worker-3': 2,
    })
    assert.equal(cluster.headlessSkew, 0)
    assert.equal(cluster.unleasedPlacements, 0)
    assert.deepEqual(cluster.errors, [])
  })

  it('once the owners exit, their leases are pruned (no leaked slots)', async () => {
    await releaseHolders(holders)
    assert.deepEqual(leases.readLeaseSnapshot({ path: ledgerPath }).leases, [])
  })
})

describe('LB-E1/LB-E4 one VM gauntlet per headless node across processes', () => {
  it('5 concurrent kvm-cert reserves on 3 headless nodes: 3 distinct nodes, 2 node_slots_full, 0 on local', async () => {
    const dir = tmp()
    const env = { KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'), KOVO_POOL_EVENTS_OFF: '1' }
    const holders = [1, 2, 3, 4, 5].map(() => spawnHolder('kvm', ['kvm-cert'], env))
    try {
      const got = (await Promise.all(holders.map(h => h.result))).flat()
      const ok = got.filter(p => p.action === 'place')
      assert.deepEqual(ok.map(p => p.node).sort(), HEADLESS)
      assert.ok(ok.every(p => /^pl-/.test(String(p.leaseId))))
      assert.deepEqual(
        got.filter(p => p.action !== 'place').map(p => p.reason),
        ['node_slots_full', 'node_slots_full'],
      )
    } finally {
      await releaseHolders(holders)
    }
  })
})

// ---------------------------------------------------------------------------------------------
// LB-E2 headroom tiers + SCHEDULER-TURBO
// ---------------------------------------------------------------------------------------------

describe('LB-E2 headroom tiers and SCHEDULER-TURBO', () => {
  const FIVE_ROOMS_ONE_CHROMIUM = [
    ...[101, 102, 103, 104, 105].map(g => `${g} Sl 30 /home/u/.local/bin/claude --resume`),
    '200 Sl 5400 /usr/lib/chromium/chromium --headless --remote-debugging-port=0',
    '200 Sl 5400 /usr/lib/chromium/chromium --type=renderer',
  ].join('\n')

  it('local with 5 idle claude rooms + 1 chromium at load1 < 3 keeps > 50% CPU headroom and takes a worker', () => {
    const census = pool.countHeavyProcesses(FIVE_ROOMS_ONE_CHROMIUM)
    assert.deepEqual([census.claude, census.chromium], [5, 1])
    const local = node('local', { load1: 2.9, heavyProcs: census })
    assert.ok(pool.computeHeadroom(local).freeCpuRatio > 0.5)
    const store = leases.createMemoryLeaseStore()
    const now = 50_000_000
    // The 5 rooms' own coding-worker leases (60s old) are billed I/O-bound and decayed: still > 50%.
    for (let i = 0; i < 5; i++)
      seedLease({ store, now: now - 60_000 }, 'local', {
        jobKind: 'coding-worker',
        pid: process.pid,
        ttlMs: 900_000,
        cores: 4,
        ramGb: 5,
      })
    const live = leases.readLeaseSnapshot({ store, now }).leases
    const h = pool.computeHeadroom(local, pool.leaseInflight(live, now).local)
    assert.ok(h.freeCpuRatio > 0.5, `cpu ${h.freeCpuRatio}`)
    const r = pool.pickWithLeases([local], { job: 'coding-worker' }, { store, now })
    assert.equal(r.decision.action, 'place')
    assert.ok(r.decision.headroom.freeCpuRatio > 0.5)
  })

  it('the headlessOnly tier is exactly the 6 Docker/KVM kinds and none of them ever lands on local', () => {
    const tier = Object.entries(pool.JOB_PROFILES)
      .filter(([, p]: [string, any]) => p.headlessOnly)
      .map(([k]) => k)
      .sort()
    assert.deepEqual(tier, HEADLESS_ONLY_KINDS)
    const idleLocal = node('local', { load1: 0, hasKvm: true })
    for (const kind of tier) {
      const alone = pool.selectNode([idleLocal], kind)
      assert.equal(alone.action, 'wait', kind)
      assert.equal(alone.reason, 'no_eligible_node', kind)
      assert.deepEqual(alone.rejected, [{ node: 'local', reason: 'headless_only' }])
      // Desktop idle, every headless node busy at 35%: the job still goes headless.
      const d = pool.selectNode([idleLocal, ...HEADLESS.map(n => headlessAt(n, 0.95))], kind)
      assert.equal(d.action, 'place', kind)
      assert.notEqual(d.node, 'local', kind)
    }
  })

  it('a placement lease deducts its CPU at t=0 and 0 phantom cores from 45s on (pickWithLeases)', () => {
    const w = node('kovo-worker-1', { load1: 0 })
    const baseline = pool.computeHeadroom(w).freeCores
    const now = 70_000_000
    const at = (ageMs: number) => {
      const store = leases.createMemoryLeaseStore()
      seedLease({ store, now: now - ageMs }, 'kovo-worker-1', {
        jobKind: 'merge-gate',
        pid: process.pid,
        ttlMs: 300_000,
        cores: 8,
        ramGb: 10,
      })
      return pool.pickWithLeases([w], { job: 'generic', dryRun: true }, { store, now }).decision
        .headroom
    }
    assert.equal(at(0).freeCores, baseline - 8)
    assert.equal(at(45_000).freeCores, baseline)
    assert.equal(at(46_000).inflightCores, 0)
  })

  it('every ledger fold (daemon / run-batch / warm-farm) applies the same 45s CPU decay as pick', () => {
    const now = 80_000_000
    const l = [{ node: 'w', jobKind: 'merge-gate', cores: 8, ramGb: 10, startedAt: now - 46_000 }]
    const ramp = leases.leasesToInflight(l, now, { weight: pool.inflightWeight }).w
    assert.equal(ramp.cores, pool.leaseInflight(l, now).w.cores)
  })

  it('headless merge-gate / worker-gate fit down to the 15% floor without a pool_saturated label (>= 64 cores)', () => {
    for (const nproc of [64, 96])
      for (const kind of ['merge-gate', 'worker-gate'])
        for (const ratio of [0.16, 0.2, 0.29]) {
          const d = pool.selectNode([headlessAt('kovo-worker-2', ratio, nproc)], kind)
          assert.equal(d.action, 'place', `${kind}@${ratio}/${nproc}c: ${d.reason}`)
          assert.equal(d.node, 'kovo-worker-2')
        }
    // Below the floor it is genuine saturation; a non-gate kind at 14% is saturation too.
    assert.equal(
      pool.selectNode([headlessAt('kovo-worker-2', 0.1, 96)], 'merge-gate').reason,
      'pool_saturated',
    )
    assert.equal(
      pool.selectNode([headlessAt('kovo-worker-2', 0.14, 96)], 'tsc').reason,
      'pool_saturated',
    )
  })

  it('the 15% gate floor also holds on the 32-core pool workers', () => {
    const d = pool.selectNode([headlessAt('kovo-worker-2', 0.2)], 'merge-gate')
    assert.equal(d.action, 'place', d.reason)
  })
})

// ---------------------------------------------------------------------------------------------
// LB-E3 standing vs ephemeral containers + warm-farm topology
// ---------------------------------------------------------------------------------------------

describe('LB-E3 standing warm-farm containers, topology caps, 2 + 2 Flash split', () => {
  const FARM = ['kovo-worker-1', 'kovo-worker-2']
  const topology = (cap1: number, cap2: number) =>
    topo.parseTopology({
      schema: topo.TOPOLOGY_SCHEMA,
      nodes: {
        'kovo-worker-1': { apps: ['formbricks', 'documenso'], maxStandingContainers: cap1 },
        'kovo-worker-2': { apps: ['chatwoot', 'grafana'], maxStandingContainers: cap2 },
      },
    })
  const resting = (name: string, o: AnyNode = {}) =>
    node(name, {
      activeContainers: 22,
      standingWarmContainers: 22,
      activeEphemeralContainers: 0,
      ...o,
    })

  it('22 resting standing containers never read as containers_saturated (only active ephemerals count)', () => {
    const small = resting('kovo-worker-1', { nproc: 12 }) // ceiling max(8, 1.5 x 12) = 18 < 22
    assert.equal(quota.maxActiveContainersFor(small), 18)
    assert.equal(quota.dockerAdmission(small), null)
    const { standingWarmContainers: _s, activeEphemeralContainers: _a, ...noSplit } = small
    assert.equal(
      quota.dockerAdmission(noSplit),
      'containers_saturated',
      'without the split all 22 count',
    )
    assert.equal(
      quota.dockerAdmission({ ...small, activeEphemeralContainers: 18 }),
      'containers_saturated',
    )
  })

  it('4 parallel Flash scans split 2 + 2 across the owning nodes at KOVO_DOCKER_VERIFY_CONCURRENCY=4', () => {
    assert.equal(farm.perNodeScanSlots(FARM.length), 2)
    assert.equal(farm.verifyConcurrency({ KOVO_DOCKER_VERIFY_CONCURRENCY: '4' }), 4)
    assert.equal(
      farm.verifyConcurrency({ KOVO_DOCKER_VERIFY_CONCURRENCY: '16' }),
      4,
      'clamped, never raised',
    )
    assert.deepEqual(farm.scanEnvPairs({}), ['KOVO_DOCKER_VERIFY_CONCURRENCY=4'])
    const t = topology(24, 24)
    const lanes = farm.planTopologyLanes(
      ['formbricks', 'chatwoot', 'documenso-twin', 'grafana'],
      FARM,
      t,
    )
    assert.deepEqual(
      lanes.map((l: AnyNode) => [l.worker, l.targets.length]),
      [
        ['kovo-worker-1', 2],
        ['kovo-worker-2', 2],
      ],
    )
    const store = leases.createMemoryLeaseStore()
    const state = { nodes: FARM.map(n => resting(n)) }
    const got = [1, 2, 3, 4, 5].map(
      () =>
        farm.reserveSlot({
          nodes: FARM,
          jobKind: 'flash-scan',
          perNodeCap: 2,
          state,
          topology: t,
          leaseOpts: { store, env: { KOVO_POOL_EVENTS_OFF: '1' } },
        }).decision,
    )
    const byNode: Record<string, number> = {}
    for (const d of got.slice(0, 4)) {
      assert.equal(d.action, 'place', d.reason)
      byNode[d.node] = (byNode[d.node] ?? 0) + 1
    }
    assert.deepEqual(byNode, { 'kovo-worker-1': 2, 'kovo-worker-2': 2 })
    assert.equal(got[4].reason, 'node_slots_full')
    assert.ok(
      store.ledger.leases.every((l: Lease) => l.containers === 3),
      'container weight recorded',
    )
  })

  it('maxStandingContainers refuses an over-cap node and routes to its sibling', () => {
    const store = leases.createMemoryLeaseStore()
    const d = farm.reserveSlot({
      nodes: FARM,
      jobKind: 'flash-scan',
      perNodeCap: 2,
      state: { nodes: FARM.map(n => resting(n)) },
      topology: topology(20, 24),
      leaseOpts: { store, env: { KOVO_POOL_EVENTS_OFF: '1' } },
    }).decision
    assert.equal(d.node, 'kovo-worker-2')
    assert.deepEqual(d.rejected[0], {
      node: 'kovo-worker-1',
      reason: 'standing_containers_over_cap',
      standing: 22,
      cap: 20,
    })
    const none = farm.reserveSlot({
      nodes: FARM,
      jobKind: 'flash-scan',
      perNodeCap: 2,
      state: { nodes: FARM.map(n => resting(n)) },
      topology: topology(20, 20),
      leaseOpts: { store, env: { KOVO_POOL_EVENTS_OFF: '1' } },
    }).decision
    assert.deepEqual([none.action, none.reason], ['wait', 'standing_containers_over_cap'])
    assert.deepEqual(topo.standingContainerCaps(topology(20, 24)), {
      'kovo-worker-1': 20,
      'kovo-worker-2': 24,
    })
  })

  it('pending container reservations gate Docker admission when the standing/ephemeral split is probed', () => {
    const now = 90_000_000
    const n = resting('kovo-worker-1', {
      nproc: 12,
      activeContainers: 27,
      activeEphemeralContainers: 5,
    })
    const [view] = leases.withContainerReservations(
      [n],
      [{ node: n.name, containers: 13, startedAt: now - 1000 }],
      now,
    )
    assert.equal(quota.dockerAdmission(view), 'containers_saturated')
  })
})

// ---------------------------------------------------------------------------------------------
// LB-E4 pool-kvm-run
// ---------------------------------------------------------------------------------------------

describe('LB-E4 pool-kvm-run routes kvm-cert headless-only under a renewable lease', () => {
  const opts = {
    kind: 'release-smoke',
    node: 'auto',
    waitMin: 0,
    repo: REPO_ROOT,
    dryRun: false,
    json: true,
    scriptArgs: [],
  }

  it('plans the 3 headless nodes only, 45m lease renewed every 15m; local is refused even when pinned', () => {
    const plan = kvm.planKvmRun(opts, { loadPool: () => pool.DEFAULT_POOL, env: {} })
    assert.deepEqual(plan.candidates, HEADLESS)
    assert.equal(plan.jobKind, 'kvm-cert')
    assert.equal(pool.JOB_PROFILES['kvm-cert'].headlessOnly, true)
    assert.deepEqual([plan.leaseTtlMs, plan.renewEveryMs], [45 * 60_000, 15 * 60_000])
    assert.throws(() => kvm.headlessCandidates(pool.DEFAULT_POOL, 'local'), kvm.KvmUsageError)
  })

  it('places through the real acquireSlot, holds the lease while the VM runs, releases it after (even on throw)', async () => {
    const store = leases.createMemoryLeaseStore()
    const leaseOpts = { store, env: { KOVO_POOL_EVENTS_OFF: '1' } }
    // The probe sees the desktop as the freest KVM-capable node: it still must never be chosen.
    const probe = async () => ({
      probedAt: 0,
      nodes: [node('local', { load1: 0, hasKvm: true }), ...HEADLESS.map(n => headlessAt(n, 0.6))],
    })
    const seen: AnyNode[] = []
    for (const outcome of ['ok', 'throw']) {
      const run = kvm.runKvm(opts, {
        loadPool: () => pool.DEFAULT_POOL,
        env: {},
        probe,
        leaseOpts,
        runRemote: async (a: AnyNode) => {
          const held = leases.readLeaseSnapshot({ store }).leases
          seen.push({
            node: a.nodeName,
            jobKind: a.jobKind,
            held: held.map((l: Lease) => [l.node, l.jobKind, l.ttlMs]),
          })
          if (outcome === 'throw') throw new Error('ssh dropped')
          return { exitCode: 0 }
        },
      })
      if (outcome === 'throw') await assert.rejects(run, /ssh dropped/)
      else assert.equal((await run).exitCode, 0)
      assert.deepEqual(
        leases.readLeaseSnapshot({ store }).leases,
        [],
        `lease released (${outcome})`,
      )
    }
    for (const s of seen) {
      assert.ok(HEADLESS.includes(s.node), s.node)
      assert.deepEqual(s.held, [[s.node, 'kvm-cert', 45 * 60_000]])
    }
  })
})

// ---------------------------------------------------------------------------------------------
// LB-E5 dispatch retry + merge gates
// ---------------------------------------------------------------------------------------------

describe('LB-E5 cross-headless retry and gate placement defaults', () => {
  it('a failure on any headless node retries its headless siblings before local', () => {
    for (const failed of HEADLESS) {
      const ladder = helpers.retryPlacementLadder({
        node: failed,
        pool: 'auto',
        registry: pool.DEFAULT_POOL,
      })
      assert.deepEqual(ladder, [
        { pool: 'remote', nodes: HEADLESS.filter(n => n !== failed) },
        { pool: 'local', nodes: ['local'] },
      ])
    }
  })

  it('merge-batch bisects onto the top-2 headless nodes by headroom (no hardcoded kovo-worker-1)', () => {
    const state = [
      node('local', { load1: 0 }),
      headlessAt('kovo-worker-1', 0.4),
      headlessAt('kovo-worker-2', 0.9),
      headlessAt('kovo-worker-3', 0.7),
    ]
    assert.deepEqual(mergeBatch.pickBisectNodes(state), ['kovo-worker-2', 'kovo-worker-3'])
    const w1Down = state.map(n => (n.name === 'kovo-worker-1' ? { ...n, online: false } : n))
    assert.deepEqual(mergeBatch.pickBisectNodes(w1Down), ['kovo-worker-2', 'kovo-worker-3'])
    const onlyW3 = state.map(n =>
      n.local || n.name === 'kovo-worker-3' ? n : { ...n, online: false },
    )
    assert.deepEqual(mergeBatch.pickBisectNodes(onlyW3), ['kovo-worker-3', 'local'])
    assert.deepEqual(mergeBatch.resolveBisectHosts(['kovo-worker-3', 'local'], pool.DEFAULT_POOL), [
      'kovo-worker-3',
      'local',
    ])
  })

  it('merge-batch and merge-queue-daemon default to --remote-gate auto', () => {
    assert.equal(mergeBatch.parseArgs(['agents/x']).remoteGate, 'auto')
    assert.deepEqual(mqd.remoteGateArgs({}), ['--remote-gate', 'auto'])
  })
})

// ---------------------------------------------------------------------------------------------
// LB-E6 node-role cgroup slices
// ---------------------------------------------------------------------------------------------

describe('LB-E6 node-role kovo-workers.slice caps', () => {
  it('local -> 48G / 1800%, every headless node -> 56G / 2600%, through the systemctl set-property argv', () => {
    const cases: Array<[string, string, string]> = [
      ['local', '48G', '1800%'],
      ...HEADLESS.map(n => [n, '56G', '2600%'] as [string, string, string]),
    ]
    for (const [poolNode, mem, cpu] of cases) {
      const env = { KOVO_POOL_NODE: poolNode }
      const role = memcap.nodeRole(env)
      const cfg = memcap.resolveMemCapConfig({}, env)
      assert.deepEqual(
        [cfg.slice, cfg.sliceMax, cfg.sliceCpuQuota],
        ['kovo-workers.slice', mem, cpu],
        poolNode,
      )
      const calls: string[][] = []
      const r = memcap.applySliceCaps('workers', role, {
        run: (cmd: string, args: string[]) => (calls.push([cmd, ...args]), { status: 0 }),
        log: () => {},
      })
      assert.equal(r.ok, true)
      assert.deepEqual(calls, [
        [
          'systemctl',
          '--user',
          'set-property',
          '--runtime',
          'kovo-workers.slice',
          `MemoryMax=${mem}`,
          `CPUQuota=${cpu}`,
        ],
      ])
    }
  })
})

// ---------------------------------------------------------------------------------------------
// LB-E7 observability + pulse liveness
// ---------------------------------------------------------------------------------------------

describe('LB-E7 pool-events allowlist and remote-only liveness', () => {
  it('appendPoolEvent drops non-allowlisted keys and invalid names before they reach pool-events.jsonl', () => {
    const path = join(tmp(), 'pool-events.jsonl')
    const ev = events.appendPoolEvent(
      {
        type: 'place',
        node: 'kovo-worker-2',
        jobKind: 'flash-scan',
        leased: true,
        cmd: 'bash x.sh',
        host: '10.0.0.7',
        target: 'https://app.example.test/',
        psi: { cpu: 12, io: 3 },
      },
      { path, now: 1_000 },
    )
    assert.deepEqual(ev, {
      v: 1,
      ts: 1_000,
      type: 'place',
      node: 'kovo-worker-2',
      jobKind: 'flash-scan',
      leased: true,
      psi: { cpu: 12 },
    })
    assert.equal(events.appendPoolEvent({ type: 'exec', node: 'local' }, { path }), null)
    assert.equal(
      events.sanitizePoolEvent({ type: 'probe', node: '/etc/passwd' }, 1).node,
      undefined,
    )
  })

  it('a live remote-only placement lease is liveness: no false LEASE_IDLE_VIOLATION', () => {
    const state = tmp()
    const ledgerPath = join(state, 'pool-leases.json')
    const env = {
      ...process.env,
      KOVO_POOL_LEASES_PATH: ledgerPath,
      KOVO_POOL_EVENTS_PATH: join(state, 'pool-events.jsonl'),
      KOVO_COMPUTE_POOL: '',
    }
    const nowMs = Date.now()
    writeFileSync(
      join(state, 'autonomous-lease.json'),
      JSON.stringify({
        untilIso: new Date(nowMs + 3_600_000).toISOString(),
        goal: 'lb',
        nextQueue: ['next'],
      }),
    )
    mkdirSync(join(state, 'active-jobs'))
    const run = () => {
      const r = spawnSync(
        process.execPath,
        [
          join(REPO_ROOT, 'scripts/lib/pulse-cluster.mjs'),
          'pulse',
          '--state-dir',
          state,
          '--now-epoch',
          String(Math.floor(nowMs / 1000)),
          '--skip-proc-scan',
        ],
        { env, encoding: 'utf8' },
      )
      assert.equal(r.status, 0, r.stderr)
      const j = JSON.parse(r.stdout)
      return { ...j, text: pulse.renderPulseText(j).join('\n') }
    }
    const idle = run()
    assert.equal(idle.lease.idleViolation, true)
    assert.match(idle.text, /LEASE_IDLE_VIOLATION/)
    const l = seedLease({ path: ledgerPath, env }, 'kovo-worker-3', {
      jobKind: 'flash-scan',
      pid: process.pid,
      ttlMs: 600_000,
      cores: 6,
      ramGb: 10,
    })
    const busy = run()
    assert.equal(busy.lease.idleViolation, false)
    assert.equal(busy.lease.activePoolLeases, 1)
    assert.doesNotMatch(busy.text, /LEASE_IDLE_VIOLATION/)
    assert.equal(busy.cluster.jobsByNode['kovo-worker-3'], 1)
    assert.equal(typeof busy.cluster.headlessSkew, 'number')
    assert.ok(busy.cluster.containersByNode && typeof busy.cluster.containersByNode === 'object')
    leases.releasePlacementLease(l.id, { path: ledgerPath, env })
  })

  it('pulse-cluster emits containersByApp (standing warm containers per topology app)', () => {
    const report = pulse.buildClusterReport({
      stateDir: tmp(),
      nowMs: Date.now(),
      env: { KOVO_POOL_LEASES_OFF: '1', KOVO_POOL_EVENTS_OFF: '1' },
    })
    assert.ok('containersByApp' in report)
  })
})

describe('CLUSTER_UNDERUTILIZED pulse alert (4-track saturation practice)', () => {
  const row = (name: string, o: Record<string, unknown> = {}) => ({
    name,
    online: true,
    interactive: false,
    effectiveHeadroom: 70,
    cpuHeadroom: 80,
    hasDocker: true,
    activeEphemeralContainers: 0,
    ...o,
  })
  const idleRows = [
    row('local', { interactive: true, effectiveHeadroom: 5 }),
    ...HEADLESS.map(n => row(n)),
  ]
  const skew = (headlessJobs: number) => ({ headlessJobs, containersByNode: {} })
  const fire = (rows: unknown, jobs: number) => pulse.computeUnderutilizedAlert(rows, skew(jobs))

  it('fires when every headless node is >= 60% free with < 6 jobs and idle Docker stacks', () => {
    const a = fire(idleRows, 3)
    assert.equal(a?.code, 'CLUSTER_UNDERUTILIZED')
    assert.match(
      a.line,
      /^ACTION CLUSTER_UNDERUTILIZED: all headless nodes >=60% free \(3 jobs, dockerIdle=true\) — /,
    )
    assert.match(a.line, /next-council-gate\.mjs --json/)
    const cpuOnly = HEADLESS.map(n => row(n, { effectiveHeadroom: null, cpuHeadroom: 60 }))
    assert.equal(fire(cpuOnly, 0)?.code, 'CLUSTER_UNDERUTILIZED')
    const busyDocker = HEADLESS.map(n => row(n, { activeEphemeralContainers: 2 }))
    assert.match(fire(busyDocker, 0).line, /\(0 jobs, dockerIdle=false\)/)
  })

  it('stays silent at >= 6 jobs, any headless node < 60% free, busy Docker with jobs, or < 2 nodes', () => {
    assert.equal(fire(idleRows, 6), null)
    const oneHot = HEADLESS.map((n, i) => row(n, i === 0 ? { effectiveHeadroom: 59.9 } : {}))
    assert.equal(fire(oneHot, 0), null)
    assert.equal(
      fire(
        HEADLESS.map(n => row(n, { effectiveHeadroom: null, cpuHeadroom: null })),
        0,
      ),
      null,
    )
    assert.equal(
      fire(
        HEADLESS.map(n => row(n, { activeEphemeralContainers: 1 })),
        2,
      ),
      null,
    )
    assert.equal(fire([row(HEADLESS[0])], 0), null)
    assert.equal(fire(null, 0), null)
  })

  it('reads headroom from pool-scheduler status --json and surfaces the alert in the report', () => {
    const status = {
      nodes: [
        { name: 'local', online: true, interactive: true, headroom: { effectiveFreeRatio: 0.1 } },
        ...HEADLESS.map(name => ({
          name,
          online: true,
          hasDocker: true,
          activeEphemeralContainers: 0,
          headroom: { effectiveFreeRatio: 0.75, freeCpuRatio: 0.8 },
        })),
      ],
    }
    assert.equal(pulse.utilizationFromPoolStatus(status)[1].effectiveHeadroom, 75)
    const report = pulse.buildClusterReport({
      stateDir: tmp(),
      nowMs: Date.now(),
      env: { KOVO_POOL_LEASES_OFF: '1', KOVO_POOL_EVENTS_OFF: '1' },
      poolStatus: status,
    })
    assert.ok(report.alerts.some((a: { code: string }) => a.code === 'CLUSTER_UNDERUTILIZED'))
    assert.match(
      pulse.renderPulseText({ cluster: report }).join('\n'),
      /ACTION CLUSTER_UNDERUTILIZED/,
    )
  })
})

/**
 * pool-leases.json v2: ONE canonical placement ledger shared by pool-scheduler pick, pool-daemon
 * (stateless HTTP front end), pool-exec, and run-batch (scripts/lib/run-batch-leases.mjs).
 * Covers v1 upgrade, heartbeat renewal, owner-checked lock reclaim, PID-reuse + process-group
 * liveness, complete per-kind TTLs, container reservations, daemon LRP + fresh-probe dedupe, and
 * cross-process run-batch placement (global POOL_FLOOR, zero double-booked slots).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const url = (...p: string[]) => pathToFileURL(join(REPO_ROOT, 'scripts', ...p)).href
const leases = await import(url('lib', 'pool-leases.mjs'))
const profiles = await import(url('lib', 'pool-profiles.mjs'))
const rbl = await import(url('lib', 'run-batch-leases.mjs'))
const rb = await import(url('run-batch.mjs'))
const daemonMod = await import(url('pool-daemon.mjs'))

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-pool-leases-v2-'))
  roots.push(d)
  return d
}
const ledgerPath = () => join(tmp(), 'pool-leases.json')

const GB = 1024 * 1024
function node(name: string, o: Record<string, unknown> = {}) {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: 32,
    memTotalKb: 92 * GB,
    memAvailKb: 80 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    heavyProcs: null,
    ...o,
  }
}
const spec = (o: Record<string, unknown> = {}) => ({
  jobKind: 'generic',
  pid: process.pid,
  ttlMs: 60_000,
  cores: 1,
  ramGb: 1,
  ...o,
})
function seed(o: Record<string, unknown>, nodeName: string, s = spec()) {
  return leases.transactPlacement({
    ...o,
    select: () => ({ action: 'place', node: nodeName }),
    lease: () => s,
  }).lease
}
function deadPid(): number {
  return spawnSync(process.execPath, ['-e', '']).pid as number
}

describe('pool-leases v2 ledger', () => {
  it('upgrades a v1 file on read and persists v2 records', () => {
    const path = ledgerPath()
    const now = 5_000_000
    const v1 = {
      id: 'pl-old',
      pid: process.pid,
      node: 'local',
      jobKind: 'tsc',
      cores: 2,
      ramGb: 8,
      startedAt: now,
      expiresAt: now + 60_000,
    }
    writeFileSync(path, JSON.stringify({ version: 1, leases: [v1], lastPlacedAt: { local: now } }))
    const [l] = leases.readLeaseSnapshot({ path, now: now + 1 }).leases
    assert.equal(l.ttlMs, 60_000)
    assert.equal(l.containers, 0)
    assert.equal(l.renewedAt, now)
    seed({ path, now: now + 2 }, 'kovo-worker-1')
    const disk = JSON.parse(readFileSync(path, 'utf8'))
    assert.equal(disk.version, 2)
    assert.equal(disk.leases.length, 2)
    assert.equal(disk.leases[1].containers, 0)
  })

  it('renewPlacementLease keeps a job alive past its TTL and binds a pgid; gone leases renew to null', () => {
    const path = ledgerPath()
    const now = 6_000_000
    const lease = seed({ path, now }, 'local', spec({ ttlMs: 1_000 }))
    for (let t = 900; t <= 5_000; t += 900) {
      const r = leases.renewPlacementLease(lease.id, { path, now: now + t })
      assert.equal(r.expiresAt, now + t + 1_000)
    }
    const r = leases.renewPlacementLease(lease.id, {
      path,
      now: now + 5_100,
      ttlMs: 30_000,
      pgid: 4242,
    })
    assert.equal(r.ttlMs, 30_000)
    assert.equal(r.pgid, 4242)
    assert.equal(leases.readLeaseSnapshot({ path, now: now + 30_000 }).leases.length, 1)
    assert.equal(leases.renewPlacementLease(lease.id, { path, now: now + 40_000 }), null, 'expired')
    assert.equal(leases.renewPlacementLease('pl-missing', { path }), null)
  })

  it('prunes PID-reused owners and keeps leases whose detached process group is still alive', async () => {
    const path = ledgerPath()
    const reused = seed({ path }, 'local')
    // Same PID, different recorded start time: the original owner is gone (PID recycled).
    const ledger = JSON.parse(readFileSync(path, 'utf8'))
    if (existsSync(`/proc/${process.pid}/stat`)) {
      ledger.leases[0].pidStart = 'not-the-real-start'
      writeFileSync(path, JSON.stringify(ledger))
      assert.deepEqual(
        leases.readLeaseSnapshot({ path }).leases,
        [],
        'reused PID does not resurrect a lease',
      )
    } else {
      leases.releasePlacementLease(reused.id, { path })
    }
    const child = spawn('sleep', ['30'], { detached: true, stdio: 'ignore' })
    try {
      const l = seed({ path }, 'local', spec({ pid: deadPid(), pgid: child.pid }))
      assert.deepEqual(
        leases.readLeaseSnapshot({ path }).leases.map((x: { id: string }) => x.id),
        [l.id],
      )
    } finally {
      process.kill(-(child.pid as number), 'SIGKILL')
    }
    await new Promise(r => child.once('exit', r))
    assert.deepEqual(leases.readLeaseSnapshot({ path }).leases, [], 'group gone -> pruned')
  })

  it('owner-checked lock: a dead holder is reclaimed at once, a token-less one only when stale', () => {
    const path = ledgerPath()
    writeFileSync(`${path}.lock`, `${deadPid()}:0:abc`)
    const t0 = Date.now()
    assert.deepEqual(leases.readLeaseSnapshot({ path }).leases, [])
    assert.ok(Date.now() - t0 < 2_000, 'no stale-mtime wait for a dead holder')
    assert.ok(!existsSync(`${path}.lock`))
    // A token-less lock (holder between O_EXCL create and token write) is only broken once stale by mtime.
    writeFileSync(`${path}.lock`, '')
    const old = new Date(Date.now() - 60_000)
    utimesSync(`${path}.lock`, old, old)
    assert.deepEqual(leases.readLeaseSnapshot({ path }).leases, [])
    assert.ok(!existsSync(`${path}.lock`))
  })

  it('every job kind has an explicit TTL and container reservations gate Docker admission', () => {
    for (const kind of Object.keys(profiles.JOB_PROFILES)) {
      assert.ok(profiles.LEASE_TTL_MS[kind] > 0, `TTL for ${kind}`)
      assert.ok(Number.isInteger(profiles.JOB_PROFILES[kind].containers), `containers for ${kind}`)
    }
    assert.ok(profiles.LEASE_TTL_MS['warm-farm'] > 0 && profiles.LEASE_TTL_MS['kvm-cert'] > 0)
    const store = leases.createMemoryLeaseStore()
    const now = 7_000_000
    const lease = seed(
      { store, now },
      'kovo-worker-1',
      spec({ jobKind: 'warm-farm', cores: 4, ramGb: 12 }),
    )
    assert.equal(lease.containers, profiles.JOB_PROFILES['warm-farm'].containers)
    const nodes = [node('kovo-worker-1', { nproc: 4, activeContainers: 2 })]
    const snap = leases.readLeaseSnapshot({ store, now: now + 1 })
    const [reserved] = leases.withContainerReservations(nodes, snap.leases, now + 1)
    assert.equal(reserved.activeContainers, 2 + lease.containers)
    const [settled] = leases.withContainerReservations(nodes, snap.leases, now + 120_000)
    assert.equal(settled.activeContainers, 2, 'after the ramp the cgroup probe sees the containers')
  })
})

describe('run-batch placement journal', () => {
  it('run-batch wait decisions carry the jobKind in pool-events.jsonl', () => {
    const dir = tmp()
    const events = join(dir, 'pool-events.jsonl')
    const ledger = rbl.createInflightLedger({
      path: join(dir, 'pool-leases.json'),
      env: { KOVO_POOL_EVENTS_PATH: events },
    })
    const res = ledger.place({ name: 'gate', kind: 'merge-gate' }, { nodes: [] })
    assert.equal(res.decision.action, 'wait')
    const journal = readFileSync(events, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.deepEqual(
      journal.map(e => [e.type, e.jobKind]),
      [['wait', 'merge-gate']],
    )
  })
})

describe('pool-daemon over the shared ledger', () => {
  const daemons: Array<{ stop: () => Promise<void> }> = []
  after(async () => {
    for (const d of daemons) await d.stop()
  })
  async function start(
    path: string,
    nodes: ReturnType<typeof node>[],
    probe?: () => Promise<unknown>,
  ) {
    const d = daemonMod.createPoolDaemonServer({
      port: 0,
      probeCacheMs: 0,
      ledger: { path },
      loadConfig: () => nodes,
      probe: probe ?? (async () => ({ probedAt: Date.now(), nodes })),
    })
    daemons.push(d)
    return { d, info: await d.start() }
  }

  it('records daemon placements in pool-leases.json, alternates idle workers (LRP), and releases', async () => {
    const path = ledgerPath()
    const { info } = await start(path, [node('kovo-worker-1'), node('kovo-worker-2')])
    const got: string[] = []
    const ids: string[] = []
    for (let i = 0; i < 2; i++) {
      const r = await daemonMod.acquireLease({
        jobKind: 'generic',
        port: info.port,
        autoStart: false,
      })
      assert.equal(r.via, 'daemon')
      got.push(r.node)
      ids.push(r.leaseId)
    }
    assert.deepEqual(
      [...got].sort(),
      ['kovo-worker-1', 'kovo-worker-2'],
      'LRP alternates near-tied workers',
    )
    const disk = leases.readLeaseSnapshot({ path }).leases
    assert.deepEqual(disk.map((l: { id: string }) => l.id).sort(), [...ids].sort())
    assert.equal(disk[0].pid, process.pid, 'the caller PID owns the lease (crash -> pruned)')
    for (const id of ids)
      assert.equal((await daemonMod.releaseLease(id, { port: info.port })).released, true)
    assert.deepEqual(leases.readLeaseSnapshot({ path }).leases, [])
  })

  it('concurrent fresh probes share one in-flight probe', async () => {
    let probes = 0
    const nodes = [node('local')]
    const { info } = await start(ledgerPath(), nodes, async () => {
      probes++
      await new Promise(r => setTimeout(r, 50))
      return { probedAt: Date.now(), nodes }
    })
    await Promise.all(
      [1, 2, 3].map(() => fetch(`${info.baseUrl}/status?fresh=1`).then(r => r.json())),
    )
    assert.equal(probes, 1)
  })

  it('a daemon lease blocks the run-batch floor: one ledger, no split brain', () => {
    const path = ledgerPath()
    const saturated = [node('local', { load1: 32 })]
    seed({ path }, 'local', spec({ caller: 'daemon-client' }))
    const handle = rbl.createInflightLedger({ path })
    const job = { name: 'j', kind: 'generic' }
    const blocked = handle.place(job, { nodes: saturated })
    assert.equal(blocked.decision.action, 'wait')
    assert.equal(blocked.lease, null)
    assert.equal(blocked.activeLeases, 1)
    for (const l of leases.readLeaseSnapshot({ path }).leases)
      leases.releasePlacementLease(l.id, { path })
    const floor = handle.place(job, { nodes: saturated })
    assert.equal(floor.decision.floor, true)
    assert.match(floor.lease.id, /^pl-/)
    handle.remove(job)
    assert.deepEqual(leases.readLeaseSnapshot({ path }).leases, [])
  })
})

describe('run-batch across processes on one ledger', () => {
  const childScript = `
    const rb = await import(process.env.RB_URL)
    const saturated = { online: true, load1: 32, load5: 32, nproc: 32, memTotalKb: 96 * 1048576, memAvailKb: 80 * 1048576,
      hasClaude: true, hasDocker: true, hasKvm: false, heavyProcs: null }
    const sink = { write: () => true }
    let err = ''
    const r = await rb.runBatch(
      { jobs: [{ name: process.env.JOB, cmd: 'sleep 0.4' }], maxParallel: Infinity, failFast: false, keepRunning: false,
        logDir: process.env.LOG_DIR, pool: 'local' },
      { env: process.env, stdout: sink, stderr: { write: (c) => { err += c; return true } }, poolPollMs: 40,
        poolNodes: [{ name: 'local', local: true, interactive: true }],
        probePool: async (nodes) => ({ probedAt: Date.now(), nodes: nodes.map((n) => ({ ...n, ...saturated })) }) })
    const j = r.jobs[0]
    process.stdout.write(JSON.stringify({ exit: j.exit, startedAt: j.startedAt, endedAt: j.endedAt, floors: (err.match(/POOL_FLOOR/g) ?? []).length }))
  `
  function runChild(
    job: string,
    env: Record<string, string>,
  ): Promise<{ exit: number; startedAt: number; endedAt: number; floors: number }> {
    return new Promise((res, rej) => {
      const c = spawn(process.execPath, ['--input-type=module', '-e', childScript], {
        env: { ...process.env, ...env, JOB: job, RB_URL: url('run-batch.mjs') },
        stdio: ['ignore', 'pipe', 'inherit'],
      })
      let out = ''
      c.stdout.on('data', d => (out += d))
      c.on('error', rej)
      c.on('close', code =>
        code === 0 ? res(JSON.parse(out)) : rej(new Error(`child exit ${code}: ${out}`)),
      )
    })
  }

  it('two processes on a saturated pool take the floor token one at a time (zero double-booked slots)', async () => {
    const path = ledgerPath()
    const env = { KOVO_POOL_LEASES_PATH: path, LOG_DIR: tmp(), CI: '' }
    const [a, b] = await Promise.all([runChild('a', env), runChild('b', env)])
    assert.equal(a.exit, 0)
    assert.equal(b.exit, 0)
    assert.equal(a.floors + b.floors, 2, 'each process floors only once the shared ledger is idle')
    const [first, second] = a.startedAt <= b.startedAt ? [a, b] : [b, a]
    assert.ok(second.startedAt >= first.endedAt, `no overlap: ${JSON.stringify({ a, b })}`)
    assert.deepEqual(leases.readLeaseSnapshot({ path }).leases, [], 'every lease released')
  })

  it('runBatch leases every pool placement and releases it on exit', async () => {
    const path = ledgerPath()
    const handle = rb.createInflightLedger({ path })
    const seen: number[] = []
    const r = await rb.runBatch(
      {
        jobs: [{ name: 'x', cmd: 'sleep 0.2' }],
        maxParallel: Infinity,
        failFast: false,
        keepRunning: false,
        logDir: tmp(),
        pool: 'local',
      },
      {
        stdout: { write: () => true },
        stderr: { write: () => true },
        inflightLedger: handle,
        poolNodes: [{ name: 'local', local: true, interactive: true }],
        probePool: async (nodes: Array<Record<string, unknown>>) => {
          setTimeout(() => seen.push(leases.readLeaseSnapshot({ path }).leases.length), 100)
          return { probedAt: Date.now(), nodes: nodes.map(n => ({ ...node('local'), ...n })) }
        },
      },
    )
    assert.equal(r.exitCode, 0)
    assert.deepEqual(seen, [1], 'the running job held exactly one lease')
    assert.equal(handle.size, 0)
    assert.deepEqual(leases.readLeaseSnapshot({ path }).leases, [])
  })
})

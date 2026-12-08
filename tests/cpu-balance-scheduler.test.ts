/**
 * CPU balance across the compute pool: cross-process placement lease ledger (scripts/lib/pool-leases.mjs),
 * headless-first + least-recently-placed selection and heavy-process matchers (scripts/pool-scheduler.mjs),
 * and load-aware default test concurrency (scripts/run-fast-tests.mjs).
 * Deterministic: injected pool state, temp ledger files, no SSH.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHED_URL = pathToFileURL(join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')).href
const pool = await import(SCHED_URL)
const leases = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-leases.mjs')).href
)
const fastTests = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'run-fast-tests.mjs')).href)

const GB = 1024 * 1024
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function ledgerPath(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-pool-leases-'))
  roots.push(d)
  return join(d, 'pool-leases.json')
}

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
    hasKvm: false,
    ...o,
  }
}
const idlePool = () => [node('local'), node('kovo-worker-1'), node('kovo-worker-2')]

type LeaseSpec = { jobKind: string; pid: number; ttlMs: number; cores: number; ramGb: number }
/** Record one lease on `node` through the production read+select+record transaction. */
function seedLease(
  o: { path?: string; env?: Record<string, string>; now?: number },
  node: string,
  spec: LeaseSpec,
) {
  return leases.transactPlacement({
    ...o,
    select: () => ({ action: 'place', node }),
    lease: () => spec,
  }).lease
}

function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''])
  return r.pid as number
}

describe('pool-leases: cross-process ledger', () => {
  it('records, reads, folds into inflightByNode, and releases leases', () => {
    const path = ledgerPath()
    const now = 1_000_000
    const lease = seedLease({ path, now }, 'kovo-worker-1', {
      jobKind: 'merge-gate',
      pid: process.pid,
      ttlMs: 60_000,
      cores: 14,
      ramGb: 10,
    })
    assert.match(lease.id, /^pl-/)
    const disk = JSON.parse(readFileSync(path, 'utf8'))
    assert.equal(disk.version, 2)
    assert.deepEqual(Object.keys(disk.leases[0]).sort(), [
      'caller',
      'containers',
      'cores',
      'expiresAt',
      'id',
      'jobKind',
      'node',
      'pgid',
      'pid',
      'pidStart',
      'ramGb',
      'renewedAt',
      'startedAt',
      'ttlMs',
    ])
    assert.deepEqual(disk.lastPlacedAt, { 'kovo-worker-1': now })
    const snap = leases.readLeaseSnapshot({ path, now: now + 1 })
    assert.deepEqual(snap.lastPlacedAt, { 'kovo-worker-1': now })
    const active = snap.leases
    assert.equal(active.length, 1)
    assert.deepEqual(leases.leasesToInflight(active, now), {
      'kovo-worker-1': { cores: 14, ramGb: 10, jobs: 1 },
    })
    // Shared turbo fold: the CPU launch reservation decays to 0 (load1 carries it), RAM keeps the ramp residual.
    const faded = leases.leasesToInflight(active, now + 10 * pool.INFLIGHT_RAMP_MS)
    assert.deepEqual(faded['kovo-worker-1'], { cores: 0, ramGb: 5, jobs: 1 })
    assert.equal(leases.releasePlacementLease(lease.id, { path, now: now + 2 }), true)
    assert.equal(leases.releasePlacementLease(lease.id, { path, now: now + 3 }), false)
    assert.deepEqual(leases.readLeaseSnapshot({ path, now: now + 4 }).leases, [])
    assert.ok(!existsSync(`${path}.lock`))
  })

  it('prunes expired and dead-PID leases on read and persists the pruned ledger', () => {
    const path = ledgerPath()
    const now = 2_000_000
    const base = { jobKind: 'coding-worker', cores: 4, ramGb: 5 }
    seedLease({ path, now }, 'kovo-worker-1', { ...base, pid: process.pid, ttlMs: 1_000 })
    seedLease({ path, now }, 'kovo-worker-2', { ...base, pid: deadPid(), ttlMs: 60_000 })
    const live = seedLease({ path, now }, 'local', { ...base, pid: process.pid, ttlMs: 60_000 })
    const active = leases.readLeaseSnapshot({ path, now: now + 1_000 }).leases
    assert.deepEqual(
      active.map((l: { id: string }) => l.id),
      [live.id],
    )
    assert.equal(JSON.parse(readFileSync(path, 'utf8')).leases.length, 1)
  })

  it('a corrupt ledger resets, KOVO_POOL_LEASES_OFF disables, and a stale lock is broken', () => {
    const path = ledgerPath()
    writeFileSync(path, '{not json')
    const origWrite = process.stderr.write
    const warned: string[] = []
    process.stderr.write = ((chunk: string | Uint8Array) => {
      warned.push(String(chunk))
      return true
    }) as typeof process.stderr.write
    try {
      assert.deepEqual(leases.readLeaseSnapshot({ path }), { leases: [], lastPlacedAt: {} })
    } finally {
      process.stderr.write = origWrite
    }
    // The reset is never silent: a structured, content-free warning names the corrupt ledger.
    assert.equal(warned.length, 1)
    assert.match(warned[0], /^\[pool-leases\] corrupt ledger \(SyntaxError, 9 bytes\)/)
    assert.doesNotMatch(warned[0], /not json/)
    // Non-numeric lastPlacedAt entries are dropped (they would poison least-recently-placed ordering).
    writeFileSync(path, JSON.stringify({ leases: [], lastPlacedAt: { a: 5, b: 'x', c: null } }))
    assert.deepEqual(leases.readLeaseSnapshot({ path }).lastPlacedAt, { a: 5 })
    const env = { KOVO_POOL_LEASES_OFF: '1', KOVO_POOL_LEASES_PATH: path }
    const spec = { jobKind: 'generic', pid: process.pid, ttlMs: 60_000, cores: 1, ramGb: 1 }
    assert.equal(seedLease({ env }, 'local', spec), null)
    assert.deepEqual(leases.readLeaseSnapshot({ env }), { leases: [], lastPlacedAt: {} })
    // Under the node --test runner the operator's default ledger is never touched.
    assert.equal(leases.leasesDisabled({ NODE_TEST_CONTEXT: 'child-v8' }), true)
    assert.equal(
      leases.leasesDisabled({ NODE_TEST_CONTEXT: 'child-v8', KOVO_POOL_LEASES_PATH: path }),
      false,
    )
    assert.equal(leases.leasesDisabled({}), false)
    // --test-isolation=none batches carry no NODE_TEST_CONTEXT: the `--test` execArgv still disables.
    assert.equal(leases.leasesDisabled({}, ['--test', '--test-isolation=none']), true)
    assert.equal(leases.leasesDisabled({ KOVO_POOL_LEASES_PATH: path }, ['--test']), false)
    // KOVO_STATE_DIR places the default ledger; KOVO_POOL_LEASES_PATH overrides it.
    const stateDir = dirname(path)
    seedLease({ env: { KOVO_STATE_DIR: stateDir }, now: Date.now() }, 'local', spec)
    assert.equal(
      JSON.parse(readFileSync(join(stateDir, 'pool-leases.json'), 'utf8')).leases.length,
      1,
    )
    // A lock left behind by a crashed holder (older than LOCK_STALE_MS) is broken, not waited on.
    writeFileSync(`${path}.lock`, '1')
    const old = new Date(Date.now() - 60_000)
    utimesSync(`${path}.lock`, old, old)
    assert.equal(leases.readLeaseSnapshot({ path }).leases.length, 1)
    assert.ok(!existsSync(`${path}.lock`))
  })

  it('pick folds live leases into placement so sequential picks do not stack on one worker', () => {
    const path = ledgerPath()
    const state = { nodes: idlePool() }
    const picks: string[] = []
    for (let i = 0; i < 4; i++) {
      const r = pool.pickWithLeases(
        state,
        { job: 'coding-worker', leasePid: process.pid },
        { path },
      )
      assert.equal(r.decision.action, 'place')
      assert.ok(r.lease?.id)
      picks.push(r.decision.node)
    }
    assert.deepEqual(picks, ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-1', 'kovo-worker-2'])
    const disk = JSON.parse(readFileSync(path, 'utf8'))
    assert.equal(disk.leases.length, 4)
    assert.equal(disk.leases[0].expiresAt - disk.leases[0].startedAt, 15 * 60_000)
    assert.equal(pool.leaseTtlMs('merge-gate'), 5 * 60_000)
    assert.equal(pool.leaseTtlMs('worker-gate'), 5 * 60_000)
    assert.equal(pool.leaseTtlMs('bench-scan'), 30 * 60_000)
    // --dry-run / --no-lease see the leases but never record one.
    const dry = pool.pickWithLeases(state, { job: 'coding-worker', dryRun: true }, { path })
    assert.equal(dry.lease, null)
    assert.equal(dry.activeLeases, 4)
    pool.pickWithLeases(state, { job: 'coding-worker', noLease: true }, { path })
    assert.equal(JSON.parse(readFileSync(path, 'utf8')).leases.length, 4)
  })

  it('concurrent picks from separate processes never stampede the same worker', async () => {
    const path = ledgerPath()
    const script = `
      const pool = await import(${JSON.stringify(SCHED_URL)})
      const n = (name) => ({ name, host: name, local: false, interactive: false, online: true, load1: 0, load5: 0, nproc: 32,
        memTotalKb: 92 * 1048576, memAvailKb: 80 * 1048576, hasClaude: true, hasDocker: true, hasKvm: false })
      const r = pool.pickWithLeases({ nodes: [n('kovo-worker-1'), n('kovo-worker-2')] },
        { job: 'coding-worker', leasePid: Number(process.env.LEASE_PID) }, { path: process.env.LEDGER })
      process.stdout.write(JSON.stringify({ node: r.decision.node, leaseId: r.lease?.id ?? null }))
    `
    const run = () =>
      new Promise<{ node: string; leaseId: string }>((ok, fail) => {
        const c = spawn(process.execPath, ['--input-type=module', '-e', script], {
          env: { ...process.env, LEDGER: path, LEASE_PID: String(process.pid) },
        })
        let out = ''
        c.stdout.on('data', b => (out += b))
        c.on('error', fail)
        c.on('close', code =>
          code === 0 ? ok(JSON.parse(out)) : fail(new Error(`child exit ${code}`)),
        )
      })
    const res = await Promise.all([run(), run(), run(), run()])
    const per: Record<string, number> = {}
    for (const r of res) per[r.node] = (per[r.node] ?? 0) + 1
    assert.deepEqual(per, { 'kovo-worker-1': 2, 'kovo-worker-2': 2 }, JSON.stringify(res))
    assert.equal(new Set(res.map(r => r.leaseId)).size, 4)
    assert.equal(JSON.parse(readFileSync(path, 'utf8')).leases.length, 4)
  })
})

describe('pool-scheduler: headless-first and least-recently-placed', () => {
  it('LRP tie-break alternates kovo-worker-1 and kovo-worker-2 evenly', () => {
    const state = [node('kovo-worker-1'), node('kovo-worker-2')]
    const lastPlacedAt: Record<string, number> = {}
    const picks: string[] = []
    for (let t = 1; t <= 6; t++) {
      const d = pool.selectNode(state, 'generic', {}, { lastPlacedAt })
      picks.push(d.node)
      lastPlacedAt[d.node] = t
    }
    assert.deepEqual(picks, [
      'kovo-worker-1',
      'kovo-worker-2',
      'kovo-worker-1',
      'kovo-worker-2',
      'kovo-worker-1',
      'kovo-worker-2',
    ])
    // Near-ties (within 5% headroom) still go to the least-recently-placed node.
    const near = [node('kovo-worker-1'), node('kovo-worker-2', { load1: 1 })]
    assert.equal(
      pool.selectNode(
        near,
        'generic',
        {},
        { lastPlacedAt: { 'kovo-worker-1': 5, 'kovo-worker-2': 1 } },
      ).node,
      'kovo-worker-2',
    )
    // Beyond the near-tie window the higher headroom wins regardless of recency.
    const far = [node('kovo-worker-1'), node('kovo-worker-2', { load1: 8 })]
    assert.equal(
      pool.selectNode(
        far,
        'generic',
        {},
        { lastPlacedAt: { 'kovo-worker-1': 5, 'kovo-worker-2': 1 } },
      ).node,
      'kovo-worker-1',
    )
  })

  it('routes to headless workers ahead of an idle local desktop, and falls back to local when they saturate', () => {
    assert.equal(pool.RESERVES.interactive.coresRatio, 0.4)
    // Workers at ~50% headroom, local fully idle: headless still wins.
    const busyish = [
      node('local'),
      node('kovo-worker-1', { load1: 13.6 }),
      node('kovo-worker-2', { load1: 13.6 }),
    ]
    const d = pool.selectNode(busyish, 'coding-worker')
    assert.ok(['kovo-worker-1', 'kovo-worker-2'].includes(d.node), d.node)
    // Below the 30% headless-first bar, the idle desktop takes it.
    const low = [
      node('local'),
      node('kovo-worker-1', { load1: 20 }),
      node('kovo-worker-2', { load1: 20 }),
    ]
    assert.equal(pool.selectNode(low, 'coding-worker').node, 'local')
    // Saturated workers -> local.
    const sat = [
      node('local'),
      node('kovo-worker-1', { load1: 30 }),
      node('kovo-worker-2', { load1: 30 }),
    ]
    assert.equal(pool.selectNode(sat, 'merge-gate').node, 'local')
    assert.deepEqual(
      ['merge-gate', 'worker-gate', 'coding-worker'].map(k => {
        const p = pool.JOB_PROFILES[k]
        return [p.cores, p.burstCores, p.ramGb]
      }),
      [
        [8, 20, 10],
        [8, 20, 10],
        [4, 8, 5],
      ],
    )
  })
})

describe('pool-scheduler: heavy-process matchers', () => {
  const PS = [
    'npx tsx scripts/foo.ts',
    'bash scripts/worker-gate.sh --preflight',
    'node scripts/run-fast-tests.mjs --report r.json',
    '/home/u/.local/bin/oxfmt --check src',
    'node_modules/@esbuild/linux-x64/bin/esbuild --service=0.25.0 --ping',
    'bash scripts/run-static-checks.sh',
    'vim notes.txt',
    'sh -c KOVO_POOL_PROBE=1 worker-gate',
  ].join('\n')

  it('remote awk counts tsx, oxfmt, worker-gate, run-fast-tests, run-static-checks (not the probe or esbuild --service)', () => {
    const r = spawnSync('awk', [pool.REMOTE_HEAVY_PROC_AWK], { input: PS, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), '5')
  })

  it('local countHeavyProcesses matches the same tools', () => {
    const c = pool.countHeavyProcesses(PS.split('\n').slice(0, 7).join('\n'))
    assert.equal(c.tooling, 2)
    assert.equal(c.gate, 3)
    assert.equal(c.total, 5)
  })
})

describe('run-fast-tests: load-aware default concurrency', () => {
  const f = fastTests.computeAdaptiveConcurrency
  it('caps the base default at 55% of cores within [4, 16]', () => {
    assert.equal(f({ nproc: 32, load1: 0 }), 16)
    assert.equal(f({ nproc: 16, load1: 0 }), 8)
    assert.equal(f({ nproc: 4, load1: 0 }), 4)
    assert.equal(f({ nproc: 64, load1: 0 }), 16)
  })

  it('scales down under high load1 and never below 4', () => {
    assert.equal(f({ nproc: 32, load1: 16 }), 16)
    assert.equal(f({ nproc: 32, load1: 20 }), 7)
    assert.equal(f({ nproc: 32, load1: 55 }), 4)
    assert.equal(f({ nproc: 32, load1: 55, isCi: true }), 16)
  })

  it('caps jobs at ~1.5 GiB RAM each (floor 4)', () => {
    const GiB = 1024 ** 3
    assert.equal(f({ nproc: 32, load1: 0, totalMemBytes: 64 * GiB }), 16)
    assert.equal(f({ nproc: 32, load1: 0, totalMemBytes: 12 * GiB }), 8)
    assert.equal(f({ nproc: 32, load1: 0, totalMemBytes: 2 * GiB }), 4)
    assert.equal(f({ nproc: 32, load1: 0, totalMemBytes: 12 * GiB, envConcurrency: '24' }), 24)
  })

  it('run-fast-tests.sh takes its default jobs from --print-adaptive-concurrency', () => {
    const sh = readFileSync(join(REPO_ROOT, 'scripts', 'run-fast-tests.sh'), 'utf8')
    assert.match(
      sh,
      /DEFAULT_JOBS="\$\(node "\$\{ROOT\}\/scripts\/run-fast-tests\.mjs" --print-adaptive-concurrency/,
    )
    const r = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'run-fast-tests.mjs'), '--print-adaptive-concurrency'],
      { encoding: 'utf8', env: { ...process.env, KOVO_TEST_CONCURRENCY: '7' } },
    )
    assert.equal(r.status, 0)
    assert.equal(r.stdout.trim(), '7')
  })

  it('honors an explicit KOVO_TEST_CONCURRENCY unchanged', () => {
    assert.equal(f({ nproc: 32, load1: 55, envConcurrency: '24' }), 24)
    assert.equal(f({ nproc: 4, load1: 0, envConcurrency: 2 }), 2)
    assert.equal(f({ nproc: 32, load1: 0, envConcurrency: '' }), 16)
  })
})

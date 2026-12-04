/**
 * pool-scheduler.mjs: load-aware placement across {local, kovo-worker-1, ...} (interactive vs headless
 * reserves, live + predicted in-flight headroom, capability filtering, <15% admission backpressure),
 * plus the run-batch.mjs `--pool` wiring. Deterministic: injected pool state, no SSH, no real load.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pool = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')).href)
const batch = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'run-batch.mjs')).href)

interface NodeState {
  name: string
  local: boolean
  interactive: boolean
  host?: string
  online: boolean
  load1: number
  load5: number
  nproc: number
  memTotalKb: number
  memAvailKb: number
  hasClaude: boolean
  hasDocker: boolean
  hasKvm: boolean
  offlineReason?: string
}

const GB = 1024 * 1024
function node(name: string, o: Partial<NodeState> = {}): NodeState {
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
    hasClaude: local,
    hasDocker: true,
    hasKvm: true,
    ...o,
  }
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-pool-sched-'))
  roots.push(d)
  return d
}

describe('pool-scheduler: profiles and reserves', () => {
  it('exports the predicted job cost profiles and the default pool', () => {
    assert.deepEqual(
      Object.fromEntries(['coding-worker', 'merge-gate', 'docker-build', 'bench-scan', 'kvm-cert'].map((k) => {
        const p = pool.JOB_PROFILES[k]
        return [k, [p.cores, p.burstCores, p.ramGb, p.requiresClaude]]
      })),
      {
        'coding-worker': [2, 4, 4, true],
        'merge-gate': [8, 12, 8, false],
        'docker-build': [6, 8, 8, false],
        'bench-scan': [6, 8, 10, false],
        'kvm-cert': [12, 16, 16, false],
      },
    )
    assert.deepEqual(pool.DEFAULT_POOL.map((n: NodeState) => [n.name, n.local, n.interactive]), [['local', true, true], ['kovo-worker-1', false, false]])
    assert.equal(pool.MIN_HEADROOM, 0.15)
  })

  it('interactive local reserves 25% cores + 16 GiB; headless workers reserve 15% + 6 GiB', () => {
    const local = pool.computeHeadroom(node('local', { memAvailKb: 92 * GB }))
    const worker = pool.computeHeadroom(node('kovo-worker-1', { memAvailKb: 92 * GB }))
    assert.equal(local.usableCores, 24)
    assert.equal(local.usableRamGb, 76)
    assert.equal(worker.usableCores, 27.2)
    assert.equal(worker.usableRamGb, 86)
    // Same hardware, same live load: the headless node always has more room for batch work.
    const busyLocal = pool.computeHeadroom(node('local', { load1: 12 }))
    const busyWorker = pool.computeHeadroom(node('kovo-worker-1', { load1: 12 }))
    assert.equal(busyLocal.freeCpuRatio, 0.5)
    assert.ok(busyWorker.freeCpuRatio > busyLocal.freeCpuRatio)
    // effectiveFreeRatio = min(cpu, ram)
    const ramBound = pool.computeHeadroom(node('local', { memAvailKb: 30 * GB }))
    assert.equal(ramBound.effectiveFreeRatio, ramBound.freeRamRatio)
    assert.ok(ramBound.freeRamRatio < ramBound.freeCpuRatio)
  })

  it('per-node reserve overrides apply', () => {
    const h = pool.computeHeadroom({ ...node('kovo-worker-1'), reserveCoresRatio: 0.5, reserveRamGb: 2 })
    assert.equal(h.usableCores, 16)
    assert.equal(h.usableRamGb, 90)
  })
})

describe('pool-scheduler: selectNode', () => {
  it('least-loaded headroom wins: busy local -> kovo-worker-1; busy kovo-worker-1 -> local', () => {
    const a = pool.selectNode([node('local', { load1: 20 }), node('kovo-worker-1', { load1: 2 })], 'merge-gate')
    assert.equal(a.action, 'place')
    assert.equal(a.node, 'kovo-worker-1')
    assert.equal(a.host, 'kovo-worker-1')
    const b = pool.selectNode({ nodes: [node('local', { load1: 1 }), node('kovo-worker-1', { load1: 26 })] }, 'merge-gate')
    assert.equal(b.node, 'local')
    assert.equal(b.local, true)
  })

  it('filters by capability: requiresClaude ignores a freer node without claude', () => {
    const state = [node('local', { load1: 14 }), node('kovo-worker-1', { hasClaude: false })]
    const d = pool.selectNode(state, 'coding-worker')
    assert.equal(d.node, 'local')
    assert.deepEqual(d.rejected, [{ node: 'kovo-worker-1', reason: 'requires_claude' }])
    const none = pool.selectNode([node('local', { hasClaude: false }), node('kovo-worker-1')], 'coding-worker')
    assert.deepEqual([none.action, none.reason, none.bestHeadroom], ['wait', 'no_eligible_node', null])
    assert.equal(pool.selectNode([node('local', { hasKvm: false }), node('kovo-worker-1', { load1: 8 })], 'kvm-cert').node, 'kovo-worker-1')
  })

  it('skips offline nodes', () => {
    const d = pool.selectNode([node('local', { load1: 10 }), node('kovo-worker-1', { online: false, offlineReason: 'timeout' })], 'bench-scan')
    assert.equal(d.node, 'local')
    assert.deepEqual(d.rejected, [{ node: 'kovo-worker-1', reason: 'offline' }])
  })

  it('subtracts in-flight predicted load on top of live load1', () => {
    const state = [node('local'), node('kovo-worker-1')]
    assert.equal(pool.selectNode(state, 'merge-gate').node, 'kovo-worker-1')
    // Two gates already scheduled on the worker (load1 has not caught up yet) -> local wins.
    const inflight = pool.inflightLoad([
      { node: 'kovo-worker-1', kind: 'merge-gate' },
      { node: 'kovo-worker-1', kind: 'merge-gate' },
    ])
    assert.deepEqual(inflight['kovo-worker-1'], { cores: 16, ramGb: 16, jobs: 2 })
    const d = pool.selectNode(state, 'merge-gate', inflight)
    assert.equal(d.node, 'local')
    const worker = pool.computeHeadroom(state[1], inflight['kovo-worker-1'])
    assert.equal(worker.freeCores, 27.2 - 16)
    assert.equal(worker.freeRamGb, 80 - 6 - 16)
  })

  it('in-flight cost counts in full at launch, then fades to the residual burst reserve', () => {
    assert.equal(pool.inflightWeight(0), 1)
    assert.equal(pool.inflightWeight(pool.INFLIGHT_RAMP_MS / 2), 0.75)
    assert.equal(pool.inflightWeight(pool.INFLIGHT_RAMP_MS), pool.INFLIGHT_RESIDUAL)
    assert.equal(pool.inflightWeight(10 * pool.INFLIGHT_RAMP_MS), pool.INFLIGHT_RESIDUAL)
    const now = 1_000_000
    const load = pool.inflightLoad([{ node: 'local', kind: 'tsc', startedAt: now - pool.INFLIGHT_RAMP_MS }], { now })
    assert.deepEqual(load.local, { cores: 1, ramGb: 4, jobs: 1 })
  })

  it('backpressure: every eligible node below 15% headroom -> wait (pool_saturated)', () => {
    const state = [node('local', { load1: 22 }), node('kovo-worker-1', { load1: 24 })]
    const d = pool.selectNode(state, 'generic')
    assert.equal(d.action, 'wait')
    assert.equal(d.reason, 'pool_saturated')
    assert.equal(d.bestNode, 'kovo-worker-1')
    assert.ok(d.bestHeadroom > 0 && d.bestHeadroom < 0.15, String(d.bestHeadroom))
    // RAM saturation alone also blocks.
    const ram = pool.selectNode([node('local', { memAvailKb: 20 * GB })], 'generic')
    assert.deepEqual([ram.action, ram.reason], ['wait', 'pool_saturated'])
    // Just above the threshold places.
    assert.equal(pool.selectNode([node('kovo-worker-1', { load1: 22 })], 'generic').action, 'place')
  })

  it('a job must fit in the free cores/RAM (clamped to node capacity for oversized jobs)', () => {
    // 30% headroom on local = 7.2 free cores: a merge gate (8 cores) waits, a generic job places.
    const busy = [node('local', { load1: 16.8 })]
    assert.equal(pool.selectNode(busy, 'merge-gate').action, 'wait')
    assert.equal(pool.selectNode(busy, 'generic').action, 'place')
    // An 8-core box can never free 12 cores: an idle one still takes the kvm-cert job.
    assert.equal(pool.selectNode([node('kovo-worker-1', { nproc: 8 })], 'kvm-cert').action, 'place')
  })

  it('rejects unknown job kinds', () => {
    assert.throws(() => pool.selectNode([node('local')], 'bogus'), pool.PoolConfigError)
  })
})

describe('pool-scheduler: probes and config', () => {
  it('parses the remote probe line and marks failed probes offline without throwing', async () => {
    assert.deepEqual(pool.parseRemoteProbe('0.50 0.40 32 96000000 70000000 0 1 1 3\n'), {
      load1: 0.5, load5: 0.4, nproc: 32, memTotalKb: 96000000, memAvailKb: 70000000,
      hasClaude: false, hasDocker: true, hasKvm: true, heavyProcs: { total: 3 },
    })
    assert.equal(pool.parseRemoteProbe('0.1 0.1 8 1000 500 1 0').hasKvm, false)
    for (const bad of ['', 'garbage', '1 2 3', '0.1 0.1 0 1000 500 1 1', 'x 0.1 8 1000 500 1 1']) assert.equal(pool.parseRemoteProbe(bad), null, bad)
    const n = { name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, interactive: false }
    const off = await pool.probeRemote(n, { exec: async () => ({ code: null, stdout: '', error: 'timeout' }) })
    assert.deepEqual([off.online, off.offlineReason], [false, 'timeout'])
    const junk = await pool.probeRemote(n, { exec: async () => ({ code: 0, stdout: 'nope' }) })
    assert.deepEqual([junk.online, junk.offlineReason], [false, 'unparseable_probe'])
    let seen: unknown[] = []
    const on = await pool.probeRemote(n, {
      sshTimeoutMs: 1500,
      exec: async (...args: unknown[]) => {
        seen = args
        return { code: 0, stdout: '1 1 16 32000000 20000000 1 1 0 0\n' }
      },
    })
    assert.deepEqual([on.online, on.nproc, on.hasClaude], [true, 16, true])
    assert.equal(seen[0], 'kovo-worker-1')
    assert.deepEqual(seen[2], { sshTimeoutMs: 1500 })
    assert.equal((await pool.sshExec('-oProxyCommand=x', 'true')).error, 'invalid_host')
  })

  it('probes the local node from injected os / meminfo / ps telemetry', async () => {
    const s = await pool.probeLocal(pool.DEFAULT_POOL[0], {
      env: { PATH: '' },
      loadavg: () => [3.5, 2.5, 1],
      cpuCount: 16,
      readFile: () => 'MemTotal:       33554432 kB\nMemFree: 1 kB\nMemAvailable:   16777216 kB\n',
      exists: () => true,
      ps: async () => [
        'node /x/typescript/bin/tsc --noEmit',
        'node --test tests/a.test.ts',
        '/usr/bin/docker build .',
        '/usr/lib/chromium/chromium --headless',
        '/usr/lib/chromium/chromium --type=renderer',
        'claude -p hi',
        'bash',
      ].join('\n'),
    })
    assert.deepEqual([s.online, s.load1, s.load5, s.nproc, s.memTotalKb, s.memAvailKb, s.hasClaude, s.hasKvm], [true, 3.5, 2.5, 16, 33554432, 16777216, false, true])
    assert.deepEqual(s.heavyProcs, { tsc: 1, nodeTest: 1, docker: 1, chromium: 1, claude: 1, total: 5 })
  })

  it('probePool probes every node and keeps pool order', async () => {
    const state = await pool.probePool({
      nodes: [{ name: 'local', local: true, interactive: true }, { name: 'w2', host: 'w2', local: false, interactive: false }],
      deps: { local: { env: { PATH: '' }, loadavg: () => [0, 0, 0], cpuCount: 4, readFile: () => '', exists: () => false, ps: async () => null }, exec: async () => ({ code: 255, stdout: '' }) },
    })
    assert.deepEqual(state.nodes.map((n: NodeState) => [n.name, n.online]), [['local', true], ['w2', false]])
    assert.equal(state.nodes[0].heavyProcs, null)
  })

  it('loads the pool from KOVO_COMPUTE_POOL, then compute-pool.json, then the default', () => {
    assert.deepEqual(pool.loadPoolConfig({ env: { KOVO_COMPUTE_POOL: 'local, kovo-worker-2' } }), [
      { name: 'local', local: true, interactive: true },
      { name: 'kovo-worker-2', local: false, host: 'kovo-worker-2', interactive: false },
    ])
    const json = pool.loadPoolConfig({ env: { KOVO_COMPUTE_POOL: '{"nodes":[{"name":"big","host":"lab-big","reserveRamGb":4},{"name":"off","disabled":true}]}' } })
    assert.deepEqual(json, [{ name: 'big', local: false, host: 'lab-big', interactive: false, reserveRamGb: 4 }])
    const dir = tmp()
    writeFileSync(join(dir, 'compute-pool.json'), JSON.stringify(['kovo-worker-1']))
    assert.deepEqual(pool.loadPoolConfig({ env: { KOVO_STATE_DIR: dir } }).map((n: NodeState) => n.name), ['kovo-worker-1'])
    assert.deepEqual(pool.loadPoolConfig({ env: { KOVO_STATE_DIR: tmp() } }).map((n: NodeState) => n.name), ['local', 'kovo-worker-1'])
    for (const bad of ['[', '[]', '-oProxyCommand=x', 'a,a', '[{"name":"w","host":"-x"}]', '[{"name":"w","reserveCoresRatio":1}]', '{"x":1}']) {
      assert.throws(() => pool.loadPoolConfig({ env: { KOVO_COMPUTE_POOL: bad } }), pool.PoolConfigError, bad)
    }
  })

  it('CLI args: status/pick validation', () => {
    assert.deepEqual(pool.parseCliArgs(['status', '--json']).json, true)
    assert.equal(pool.parseCliArgs(['pick', '--job=kvm-cert']).job, 'kvm-cert')
    for (const bad of [[], ['pick'], ['pick', '--job', 'nope'], ['status', '--bogus'], ['status', '--ssh-timeout-ms', '5']]) {
      assert.throws(() => pool.parseCliArgs(bad), pool.PoolConfigError, JSON.stringify(bad))
    }
    const text = pool.formatStatus({ nodes: [node('local', { load1: 2 }), node('kovo-worker-1', { online: false, offlineReason: 'timeout' })] })
    assert.match(text, /^NODE\s+STATE\s+LOAD1\/5/)
    assert.match(text, /kovo-worker-1\s+offline\(timeout\)/)
    assert.match(text, / {2}merge-gate\s+local \(headroom \d+%\)/)
  })
})

describe('run-batch --pool wiring', () => {
  it('defaults to --pool auto unless --max-parallel is given; validates kinds and remote jobs', () => {
    assert.equal(batch.parseArgs(['--job', 'a=x']).pool, 'auto')
    assert.equal(batch.parseArgs(['--job', 'a=x', '--max-parallel', '3']).pool, 'off')
    const both = batch.parseArgs(['--job', 'a=x', '--max-parallel', '3', '--pool', 'auto', '--job-kind', 'merge-gate', '--pool-poll-sec', '2'])
    assert.deepEqual([both.pool, both.maxParallel, both.jobKind, both.poolPollSec], ['auto', 3, 'merge-gate', 2])
    const files: Record<string, string> = { '/j.json': JSON.stringify([{ name: 'r', cmd: 'echo l', remoteCmd: 'echo r', kind: 'bench-scan' }]) }
    const o = batch.parseArgs(['--pool', 'remote', '--jobs-file', '/j.json'], { readFile: (p: string) => files[p] })
    assert.deepEqual(o.jobs, [{ name: 'r', cmd: 'echo l', kind: 'bench-scan', remoteCmd: 'echo r' }])
    for (const bad of [
      ['--pool', 'nope', '--job', 'a=x'], ['--job-kind', 'nope', '--job', 'a=x'], ['--pool-poll-sec', '0', '--job', 'a=x'],
      ['--pool', 'remote', '--job', 'a=x'],
    ]) {
      assert.throws(() => batch.parseArgs(bad), batch.BatchUsageError, JSON.stringify(bad))
    }
    files['/bad.json'] = JSON.stringify([{ name: 'k', cmd: 'x', kind: 'nope' }])
    assert.throws(() => batch.parseArgs(['--jobs-file', '/bad.json'], { readFile: (p: string) => files[p] }), batch.BatchUsageError)
  })

  const sink = () => {
    const chunks: string[] = []
    return { chunks, write: (s: string | Buffer) => chunks.push(String(s)) }
  }
  const registry = [
    { name: 'local', local: true, interactive: true },
    { name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, interactive: false },
  ]

  it('places a remote-capable heavy job on the freer worker via remoteCmd + pool env; local-only jobs stay local', async () => {
    const out = sink()
    const err = sink()
    const probed: string[][] = []
    const r = await batch.runBatch(
      {
        jobs: [
          { name: 'gate', cmd: 'echo ran-local', remoteCmd: 'echo "ran-remote $KOVO_POOL_HOST $KOVO_POOL_REMOTE $KOVO_POOL_JOB_KIND"', kind: 'merge-gate' },
          { name: 'plain', cmd: 'echo "plain $KOVO_POOL_NODE $KOVO_POOL_REMOTE"' },
        ],
        maxParallel: Infinity, failFast: false, keepRunning: false, logDir: tmp(), pool: 'auto',
      },
      {
        stdout: out, stderr: err, poolNodes: registry, poolPollMs: 20,
        probePool: async (nodes: NodeState[]) => {
          probed.push(nodes.map((n) => n.name))
          return { probedAt: Date.now(), nodes: [node('local', { load1: 14 }), node('kovo-worker-1', { load1: 1 })].filter((n) => nodes.some((x) => x.name === n.name)) }
        },
      },
    )
    assert.equal(r.exitCode, 0, out.chunks.join('') + err.chunks.join(''))
    const byName = Object.fromEntries(r.jobs.map((j: { name: string }) => [j.name, j]))
    assert.equal(byName.gate.node, 'kovo-worker-1')
    assert.equal(byName.gate.last, 'ran-remote kovo-worker-1 1 merge-gate')
    assert.equal(byName.plain.node, 'local')
    assert.equal(byName.plain.last, 'plain local 0')
    assert.deepEqual(probed[0], ['local', 'kovo-worker-1'])
    assert.match(r.table, /^\[run-batch\] DONE jobs=2 ok=2 .* pool=auto nodes=kovo-worker-1:1,local:1\n/)
  })

  it('saturated pool: backpressure serializes the batch (progress floor keeps one job running)', async () => {
    const out = sink()
    const err = sink()
    const r = await batch.runBatch(
      {
        jobs: [{ name: 'a', cmd: 'sleep 0.25' }, { name: 'b', cmd: 'sleep 0.25' }],
        maxParallel: Infinity, failFast: false, keepRunning: false, logDir: tmp(), pool: 'auto',
      },
      { stdout: out, stderr: err, poolNodes: registry, poolPollMs: 20, probePool: async () => ({ probedAt: Date.now(), nodes: [node('local', { load1: 23 })] }) },
    )
    assert.equal(r.exitCode, 0)
    const [a, b] = r.jobs as Array<{ startedAt: number; endedAt: number; node: string }>
    assert.ok(b.startedAt >= a.endedAt, 'b waited for a (no thrash on a saturated pool)')
    assert.deepEqual([a.node, b.node], ['local', 'local'])
    const log = err.chunks.join('')
    assert.equal(log.match(/POOL_FLOOR/g)?.length, 2, log)
    assert.equal(log.match(/POOL_WAIT reason=pool_saturated best=local:\d+%/g)?.length, 1, `one wait line per streak: ${log}`)
  })

  it('a job no node can run fails fast with the pool-unavailable exit code', async () => {
    const out = sink()
    const r = await batch.runBatch(
      { jobs: [{ name: 'cw', cmd: 'true', kind: 'coding-worker' }], maxParallel: Infinity, failFast: false, keepRunning: false, logDir: tmp(), pool: 'local' },
      { stdout: out, stderr: sink(), poolNodes: registry, probePool: async () => ({ probedAt: Date.now(), nodes: [node('local', { hasClaude: false })] }) },
    )
    assert.equal(r.exitCode, batch.POOL_UNAVAILABLE_EXIT_CODE)
    assert.match(r.table, /cw\s+69\s+0s\s+\[run-batch\] POOL no eligible node for kind=coding-worker \(local=requires_claude\)/)
  })

  it('--max-parallel stays a hard ceiling under --pool auto', async () => {
    const r = await batch.runBatch(
      {
        jobs: [{ name: 'a', cmd: 'sleep 0.2' }, { name: 'b', cmd: 'sleep 0.2' }, { name: 'c', cmd: 'sleep 0.2' }],
        maxParallel: 1, failFast: false, keepRunning: false, logDir: tmp(), pool: 'auto',
      },
      { stdout: sink(), stderr: sink(), poolNodes: registry, probePool: async () => ({ probedAt: Date.now(), nodes: [node('local')] }) },
    )
    assert.equal(r.exitCode, 0)
    const [a, b, c] = r.jobs as Array<{ startedAt: number; endedAt: number }>
    assert.ok(b.startedAt >= a.endedAt && c.startedAt >= b.endedAt)
  })
})

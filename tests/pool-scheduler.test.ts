/**
 * pool-scheduler.mjs: load-aware placement across {local, kovo-worker-1, ...} (interactive vs headless
 * reserves, live + predicted in-flight headroom, capability filtering, <15% admission backpressure),
 * plus the run-batch.mjs `--pool` wiring. Deterministic: injected pool state, no SSH, no real load.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts', 'merge-stream.sh')
const pool = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')).href)
const batch = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'run-batch.mjs')).href)
const { resolveRemoteRepoDir } = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-remote-repo-dir.mjs')).href)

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
        'coding-worker': [4, 8, 5, true],
        'merge-gate': [8, 20, 10, false],
        'docker-build': [6, 8, 8, false],
        'bench-scan': [6, 8, 10, false],
        'kvm-cert': [12, 16, 16, false],
      },
    )
    assert.deepEqual(pool.DEFAULT_POOL.map((n: NodeState) => [n.name, n.local, n.interactive]), [
      ['local', true, true],
      ['kovo-worker-1', false, false],
      ['kovo-worker-2', false, false],
      ['kovo-worker-3', false, false],
    ])
    assert.equal(pool.MIN_HEADROOM, 0.15)
  })

  it('interactive local reserves 40% cores + 16 GiB; headless workers reserve 15% + 6 GiB', () => {
    const local = pool.computeHeadroom(node('local', { memAvailKb: 92 * GB }))
    const worker = pool.computeHeadroom(node('kovo-worker-1', { memAvailKb: 92 * GB }))
    assert.equal(local.usableCores, 19.2)
    assert.equal(local.usableRamGb, 76)
    assert.equal(worker.usableCores, 27.2)
    assert.equal(worker.usableRamGb, 86)
    // Same hardware, same live load: the headless node always has more room for batch work.
    const busyLocal = pool.computeHeadroom(node('local', { load1: 12 }))
    const busyWorker = pool.computeHeadroom(node('kovo-worker-1', { load1: 12 }))
    assert.equal(busyLocal.freeCpuRatio, 0.375)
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
    const d = pool.selectNode([node('local', { load1: 10 }), node('kovo-worker-1', { online: false, offlineReason: 'timeout' })], 'generic')
    assert.equal(d.node, 'local')
    assert.deepEqual(d.rejected, [{ node: 'kovo-worker-1', reason: 'offline' }])
  })

  it('subtracts in-flight predicted load on top of live load1', () => {
    const state = [node('local'), node('kovo-worker-1')]
    assert.equal(pool.selectNode(state, 'merge-gate').node, 'kovo-worker-1')
    // Three gates already scheduled on the worker (load1 has not caught up yet) -> local wins.
    const inflight = pool.inflightLoad([
      { node: 'kovo-worker-1', kind: 'merge-gate' },
      { node: 'kovo-worker-1', kind: 'merge-gate' },
      { node: 'kovo-worker-1', kind: 'merge-gate' },
    ])
    assert.deepEqual(inflight['kovo-worker-1'], { cores: 24, ramGb: 30, jobs: 3 })
    const d = pool.selectNode(state, 'merge-gate', inflight)
    assert.equal(d.node, 'local')
    const worker = pool.computeHeadroom(state[1], inflight['kovo-worker-1'])
    assert.equal(worker.freeCores, Math.round((27.2 - 24) * 100) / 100)
    assert.equal(worker.freeRamGb, 80 - 6 - 30)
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
    // 30% headroom on local = 5.76 free cores: a merge gate (8 cores) waits on cores (not saturation).
    const busy = [node('local', { load1: 13.44 })]
    assert.deepEqual(
      [pool.selectNode(busy, 'merge-gate').action, pool.selectNode(busy, 'merge-gate').reason],
      ['wait', 'insufficient_cores'],
    )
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
    assert.deepEqual(s.heavyProcs, {
      tsc: 1, nodeTest: 1, docker: 1, chromium: 1, claude: 1, tooling: 0, gate: 0, total: 5,
      kindCores: { tsc: 2, nodeTest: 2, docker: 1, chromium: 1, claude: 0.5, tooling: 0, gate: 0 },
    })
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
    const defaults = pool.loadPoolConfig({ env: { KOVO_STATE_DIR: tmp() } }).map((n: NodeState) => n.name)
    assert.deepEqual(defaults, ['local', 'kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3'])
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

/** Create a fake ssh + scp pair that executes locally with HOME=<remoteHome> (zero network). */
function createFakeSshShims(remoteHome: string, opts: { sshMode?: 'ok' | 'unreachable'; probeLine?: string; traceFile?: string } = {}) {
  const binDir = tmp()
  const sshPath = join(binDir, 'fake-ssh')
  const scpPath = join(binDir, 'fake-scp')
  const sshMode = opts.sshMode ?? 'ok'
  const trace = opts.traceFile ?? ''
  const probeLine = opts.probeLine ?? ''

  const sshScript = `#!/usr/bin/env bash
set -euo pipefail
TRACE=${JSON.stringify(trace)}
MODE=${JSON.stringify(sshMode)}
PROBE_LINE=${JSON.stringify(probeLine)}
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
if [[ -n "$TRACE" ]]; then printf 'ssh:%s\\n' "$HOST" >> "$TRACE"; fi
if [[ "$MODE" == "unreachable" ]]; then
  echo "ssh: connect to host $HOST: Connection refused" >&2
  exit 255
fi
if [[ -n "$PROBE_LINE" && "$SCRIPT" == *"KOVO_POOL_PROBE=1"* ]]; then
  printf '%s\\n' "$PROBE_LINE"
  exit 0
fi
HOME="$REMOTE_HOME" /bin/sh -c "$SCRIPT"
`
  const scpScript = `#!/usr/bin/env bash
set -euo pipefail
TRACE=${JSON.stringify(trace)}
MODE=${JSON.stringify(sshMode)}
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) shift 2 ;;
    -q) shift ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
SRC="$1"
DST="$2"
if [[ -n "$TRACE" ]]; then printf 'scp:%s->%s\\n' "$SRC" "$DST" >> "$TRACE"; fi
if [[ "$MODE" == "unreachable" ]]; then exit 255; fi
SRC_PATH="\${SRC#*:}"
DST_PATH="\${DST#*:}"
cp "$SRC_PATH" "$DST_PATH"
`
  writeFileSync(sshPath, sshScript)
  writeFileSync(scpPath, scpScript)
  chmodSync(sshPath, 0o755)
  chmodSync(scpPath, 0o755)
  return { sshPath, scpPath }
}

function initLocalAndRemoteRepo() {
  const localRepo = tmp()
  const remoteHome = tmp()
  const remoteRepo = join(remoteHome, 'guardian-lab', 'repo')
  mkdirSync(dirname(remoteRepo), { recursive: true })
  git(localRepo, 'init', '-b', 'main')
  git(localRepo, 'config', 'user.email', 'test@example.com')
  git(localRepo, 'config', 'user.name', 'Test')
  git(localRepo, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(localRepo, 'README.md'), 'hello\n')
  git(localRepo, 'add', 'README.md')
  git(localRepo, 'commit', '-m', 'init')
  const mainSha = git(localRepo, 'rev-parse', 'HEAD')
  execFileSync('git', ['clone', '--quiet', localRepo, remoteRepo], { encoding: 'utf8' })
  git(remoteRepo, 'config', 'user.email', 'test@example.com')
  git(remoteRepo, 'config', 'user.name', 'Test')
  return { localRepo, remoteHome, remoteRepo, mainSha }
}

describe('pool-scheduler: remote PATH probe and remote-gate execution', () => {
  it('REMOTE_PROBE_SCRIPT prepends ~/.local/bin and mise shims to PATH and detects ~/.local/bin/claude', () => {
    assert.ok(pool.REMOTE_PROBE_SCRIPT.includes('$HOME/.local/bin:$HOME/.local/share/mise/shims:$PATH'))
    const fakeHomeWith = tmp()
    mkdirSync(join(fakeHomeWith, '.local', 'bin'), { recursive: true })
    const fakeClaude = join(fakeHomeWith, '.local', 'bin', 'claude')
    writeFileSync(fakeClaude, '#!/bin/sh\nexit 0\n')
    chmodSync(fakeClaude, 0o755)
    const rWith = spawnSync('/bin/sh', ['-c', pool.REMOTE_PROBE_SCRIPT], {
      encoding: 'utf8',
      env: { HOME: fakeHomeWith, PATH: '/usr/bin:/bin' },
    })
    assert.equal(rWith.status, 0, rWith.stderr)
    const parsedWith = pool.parseRemoteProbe(rWith.stdout)
    assert.ok(parsedWith, `unparseable: ${rWith.stdout}`)
    assert.equal(parsedWith.hasClaude, true)

    const fakeHomeWithout = tmp()
    const rWithout = spawnSync('/bin/sh', ['-c', pool.REMOTE_PROBE_SCRIPT], {
      encoding: 'utf8',
      env: { HOME: fakeHomeWithout, PATH: '/usr/bin:/bin' },
    })
    assert.equal(rWithout.status, 0, rWithout.stderr)
    const parsedWithout = pool.parseRemoteProbe(rWithout.stdout)
    assert.ok(parsedWithout)
    assert.equal(parsedWithout.hasClaude, false)
  })

  it('validates remote repo dir, branch names, SHAs, and remote-gate/remote-exec CLI args', () => {
    assert.equal(pool.remotePathExpr('~/guardian-lab/repo'), '"$HOME"/\'guardian-lab/repo\'')
    assert.equal(pool.remotePathExpr('/srv/kovo/repo'), "'/srv/kovo/repo'")
    for (const bad of ['relative/dir', '~/../etc', '/tmp/a;rm', '']) {
      assert.throws(() => pool.validateRemoteRepoDir(bad), pool.PoolConfigError, bad)
    }
    for (const bad of ['-bad', 'a..b', 'a//b', 'a/', 'a.lock', 'bad name']) {
      assert.throws(() => pool.validateBranchName(bad), pool.PoolConfigError, bad)
    }
    const rg = pool.parseCliArgs(['remote-gate', '--host', 'kovo-worker-1', '--branch', 'agents/foo', '--full'])
    assert.deepEqual([rg.cmd, rg.host, rg.branch, rg.forceFullGate], ['remote-gate', 'kovo-worker-1', 'agents/foo', true])
    const re = pool.parseCliArgs(['remote-exec', '--host', 'kovo-worker-1', '--cmd', 'echo hi', '--job-kind', 'coding-worker'])
    assert.deepEqual([re.cmd, re.host, re.execCmd, re.jobKind], ['remote-exec', 'kovo-worker-1', 'echo hi', 'coding-worker'])
    for (const bad of [['remote-gate'], ['remote-gate', '--host', '-bad'], ['remote-exec', '--host', 'kovo-worker-1']]) {
      assert.throws(() => pool.parseCliArgs(bad), pool.PoolConfigError, JSON.stringify(bad))
    }
  })

  it('runRemoteGate ships incremental bundle via scp, runs gate in isolated remote worktree, and cleans up', async () => {
    const { localRepo, remoteHome, remoteRepo, mainSha } = initLocalAndRemoteRepo()
    git(localRepo, 'checkout', '-q', '-b', 'agents/feat-1')
    writeFileSync(join(localRepo, 'feat.txt'), 'ok-from-branch\n')
    git(localRepo, 'add', 'feat.txt')
    git(localRepo, 'commit', '-m', 'add feat')
    const featSha = git(localRepo, 'rev-parse', 'HEAD')
    git(localRepo, 'checkout', '-q', 'main')

    const traceFile = join(tmp(), 'trace.log')
    const { sshPath, scpPath } = createFakeSshShims(remoteHome, { traceFile })
    const out: string[] = []
    const res = await pool.runRemoteGate({
      host: 'kovo-worker-1',
      repoDir: localRepo,
      remoteRepoDir: '~/guardian-lab/repo',
      branch: 'agents/feat-1',
      sha: featSha,
      baseSha: mainSha,
      gateCmd: 'test "$(cat feat.txt)" = "ok-from-branch" && test "$KOVO_GATE_BASE_REF" = "' + mainSha + '" && echo REMOTE_GATE_PASS',
      stdout: { write: (c: string | Buffer) => out.push(String(c)) },
      stderr: { write: () => true },
      deps: { sshBin: sshPath, scpBin: scpPath },
    })
    assert.equal(res.ok, true, JSON.stringify(res))
    assert.equal(res.exitCode, 0)
    assert.equal(res.fallbackLocal, false)
    assert.equal(res.bundleMode, 'incremental')
    assert.match(out.join(''), /REMOTE_GATE_PASS/)
    // Remote repo stays clean: no leftover worktrees and no leftover transfer refs.
    const wtList = git(remoteRepo, 'worktree', 'list', '--porcelain').split('\n').filter((l) => l.startsWith('worktree '))
    assert.equal(wtList.length, 1, 'isolated remote worktree was cleaned up')
    assert.equal(git(remoteRepo, 'for-each-ref', 'refs/kovo-transfer/'), '')
    assert.equal(git(localRepo, 'for-each-ref', 'refs/kovo-transfer/'), '')
    const trace = readFileSync(traceFile, 'utf8')
    assert.match(trace, /scp:.*in\.bundle/)
    assert.match(trace, /ssh:kovo-worker-1/)
  })

  it('runRemoteGate fails closed on non-zero gate exit (including exit 75) and signals fallbackLocal on SSH unreachable', async () => {
    const { localRepo, remoteHome, mainSha } = initLocalAndRemoteRepo()
    const { sshPath, scpPath } = createFakeSshShims(remoteHome)
    const fail7 = await pool.runRemoteGate({
      host: 'kovo-worker-1',
      repoDir: localRepo,
      remoteRepoDir: '~/guardian-lab/repo',
      sha: mainSha,
      gateCmd: 'exit 7',
      stdout: { write: () => true },
      stderr: { write: () => true },
      deps: { sshBin: sshPath, scpBin: scpPath },
    })
    assert.deepEqual([fail7.ok, fail7.exitCode, fail7.fallbackLocal, fail7.reason], [false, 7, false, 'gate_failed'])

    const fail75 = await pool.runRemoteGate({
      host: 'kovo-worker-1',
      repoDir: localRepo,
      remoteRepoDir: '~/guardian-lab/repo',
      sha: mainSha,
      gateCmd: 'exit 75',
      stdout: { write: () => true },
      stderr: { write: () => true },
      deps: { sshBin: sshPath, scpBin: scpPath },
    })
    assert.equal(fail75.ok, false)
    assert.equal(fail75.fallbackLocal, false)
    assert.notEqual(fail75.exitCode, pool.REMOTE_UNREACHABLE_EXIT_CODE)

    const down = createFakeSshShims(remoteHome, { sshMode: 'unreachable' })
    const unreach = await pool.runRemoteGate({
      host: 'kovo-worker-1',
      repoDir: localRepo,
      remoteRepoDir: '~/guardian-lab/repo',
      sha: mainSha,
      deps: { sshBin: down.sshPath, scpBin: down.scpPath },
    })
    assert.deepEqual([unreach.ok, unreach.exitCode, unreach.fallbackLocal, unreach.reason], [false, pool.REMOTE_UNREACHABLE_EXIT_CODE, true, 'ssh_unreachable'])

    const missingRepo = await pool.runRemoteGate({
      host: 'kovo-worker-1',
      repoDir: localRepo,
      remoteRepoDir: '~/no-such-repo',
      sha: mainSha,
      deps: { sshBin: sshPath, scpBin: scpPath },
    })
    assert.deepEqual([missingRepo.ok, missingRepo.exitCode, missingRepo.fallbackLocal, missingRepo.reason], [false, pool.REMOTE_UNREACHABLE_EXIT_CODE, true, 'remote_repo_missing'])
  })

  it('runRemoteGate resolves --host to its pool node repoDir before $KOVO_REMOTE_REPO_DIR (sync-remote-main parity)', async () => {
    const { localRepo, remoteHome, mainSha } = initLocalAndRemoteRepo()
    const { sshPath, scpPath } = createFakeSshShims(remoteHome, {})
    const poolNodes = [{ name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, repoDir: '~/guardian-lab/repo' }]
    const res = await pool.runRemoteGate({
      host: 'kovo-worker-1',
      repoDir: localRepo,
      sha: mainSha,
      gateCmd: 'echo POOL_REPO_DIR_OK',
      env: { ...process.env, KOVO_REMOTE_REPO_DIR: '~/no-such-repo' },
      stdout: { write: () => true },
      stderr: { write: () => true },
      deps: { sshBin: sshPath, scpBin: scpPath, loadPool: () => poolNodes },
    })
    assert.equal(res.ok, true, JSON.stringify(res))
  })

  it('resolveRemoteRepoDir precedence: explicit > pool node (name|host) > env > default', () => {
    const nodes = [
      { name: 'local', local: true, repoDir: '~/never-local' },
      { name: 'big', host: 'lab-big', local: false, repoDir: '~/big-repo' },
      { name: 'plain', local: false },
    ]
    const r = (host: string, remoteRepoDir?: string, env: Record<string, string> = {}) =>
      resolveRemoteRepoDir({ host, remoteRepoDir, env, loadPool: () => nodes, defaultDir: '~/default-repo' })
    assert.equal(r('big', '~/explicit'), '~/explicit')
    assert.equal(r('big', undefined, { KOVO_REMOTE_REPO_DIR: '~/env-repo' }), '~/big-repo')
    assert.equal(r('lab-big'), '~/big-repo')
    assert.equal(r('plain', undefined, { KOVO_REMOTE_REPO_DIR: '~/env-repo' }), '~/env-repo')
    assert.equal(r('local'), '~/default-repo')
    assert.equal(r('unknown-host'), '~/default-repo')
  })

  it('merge-stream.sh --remote-gate auto|local|<host>: remote PASS fast-forwards main, FAIL is fail-closed, unreachable falls back to local', () => {
    const { localRepo, remoteHome, mainSha } = initLocalAndRemoteRepo()
    git(localRepo, 'checkout', '-q', '-b', 'agents/remote-ok')
    writeFileSync(join(localRepo, 'ok.txt'), 'remote-pass\n')
    git(localRepo, 'add', 'ok.txt')
    git(localRepo, 'commit', '-m', 'remote pass branch')
    const okSha = git(localRepo, 'rev-parse', 'HEAD')
    git(localRepo, 'checkout', '-q', 'main')

    const stateDir = tmp()
    const traceFile = join(tmp(), 'merge-trace.log')
    // Remote probe reports a 100%-idle 64-core box so pool-scheduler pick --job merge-gate selects kovo-worker-1.
    const { sshPath, scpPath } = createFakeSshShims(remoteHome, {
      traceFile,
      probeLine: '0.00 0.00 64 268435456 268435456 1 1 1 0',
    })
    const baseEnv = {
      ...process.env,
      CI: 'true',
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_MERGE_LOG_DIR: tmp(),
      KOVO_MERGE_SKIP_CI_CHECK: '1',
      KOVO_MERGE_SKIP_KERNEL_REVIEW: '1',
      KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
      KOVO_SSH_BIN: sshPath,
      KOVO_SCP_BIN: scpPath,
      KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
    }

    // 1. --remote-gate auto: picks kovo-worker-1, ships bundle, passes gate remotely, fast-forwards local main!
    const rPass = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'agents/remote-ok', '--remote-gate', 'auto', '--verbose', '--gate-cmd', 'test "$(cat ok.txt)" = "remote-pass"'],
      { cwd: localRepo, encoding: 'utf8', env: baseEnv },
    )
    assert.equal(rPass.status, 0, rPass.stdout + rPass.stderr)
    assert.match(rPass.stdout, /running fast gate on remote host kovo-worker-1/)
    assert.equal(git(localRepo, 'rev-parse', 'refs/heads/main'), okSha)

    // 2. --remote-gate kovo-worker-1 FAIL-CLOSED: non-zero gate exit does NOT fall back or fast-forward main.
    git(localRepo, 'checkout', '-q', '-b', 'agents/remote-fail')
    writeFileSync(join(localRepo, 'bad.txt'), 'fail\n')
    git(localRepo, 'add', 'bad.txt')
    git(localRepo, 'commit', '-m', 'remote fail branch')
    git(localRepo, 'checkout', '-q', 'main')
    const localMarker = join(tmp(), 'should-not-run-locally')
    const rFail = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'agents/remote-fail', '--remote-gate', 'kovo-worker-1', '--verbose', '--gate-cmd', `echo ran >> ${localMarker}; exit 3`],
      { cwd: localRepo, encoding: 'utf8', env: baseEnv },
    )
    assert.equal(rFail.status, 3, rFail.stdout + rFail.stderr)
    assert.match(rFail.stderr, /merge-stream: GATE_FAILED — remote merged-tree gate on 'kovo-worker-1' exited 3/)
    assert.equal(git(localRepo, 'rev-parse', 'refs/heads/main'), okSha, 'main untouched on remote gate failure')
    assert.equal(readFileSync(localMarker, 'utf8').trim().split('\n').length, 1, 'gate ran once remotely, never retried locally')

    // 3. SSH unreachable -> auto-fallback to local gate -> PASS fast-forwards main.
    const down = createFakeSshShims(remoteHome, { sshMode: 'unreachable' })
    const rFallback = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'agents/remote-fail', '--remote-gate', 'kovo-worker-1', '--verbose', '--gate-cmd', 'test -f bad.txt'],
      { cwd: localRepo, encoding: 'utf8', env: { ...baseEnv, KOVO_SSH_BIN: down.sshPath, KOVO_SCP_BIN: down.scpPath } },
    )
    assert.equal(rFallback.status, 0, rFallback.stdout + rFallback.stderr)
    assert.match(rFallback.stderr, /remote gate on 'kovo-worker-1' unreachable; falling back to local gate/)
    assert.notEqual(git(localRepo, 'rev-parse', 'refs/heads/main'), okSha, 'local fallback passed and fast-forwarded main')

    // 4. --remote-gate local override never invokes SSH/SCP.
    git(localRepo, 'checkout', '-q', '-b', 'agents/local-only')
    writeFileSync(join(localRepo, 'local.txt'), 'local-ok\n')
    git(localRepo, 'add', 'local.txt')
    git(localRepo, 'commit', '-m', 'local only')
    git(localRepo, 'checkout', '-q', 'main')
    const localTrace = join(tmp(), 'local-trace.log')
    const shims2 = createFakeSshShims(remoteHome, { traceFile: localTrace })
    const rLocal = spawnSync(
      'bash',
      [MERGE_STREAM_SH, 'agents/local-only', '--remote-gate', 'local', '--verbose', '--gate-cmd', 'test -f local.txt'],
      { cwd: localRepo, encoding: 'utf8', env: { ...baseEnv, KOVO_SSH_BIN: shims2.sshPath, KOVO_SCP_BIN: shims2.scpPath } },
    )
    assert.equal(rLocal.status, 0, rLocal.stdout + rLocal.stderr)
    assert.equal(existsSync(localTrace), false, '--remote-gate local never touches ssh/scp')

    // 5. Invalid --remote-gate value exits 2.
    const rBad = spawnSync('bash', [MERGE_STREAM_SH, 'agents/local-only', '--remote-gate', '-oProxyCommand=x'], {
      cwd: localRepo,
      encoding: 'utf8',
      env: baseEnv,
    })
    assert.equal(rBad.status, 2)
    assert.notEqual(mainSha, okSha)
  })

  it('merge-gate pick from a short-lived $(...) subshell binds its lease to the live parent via --lease-pid', () => {
    const ledger = join(tmp(), 'pool-leases.json')
    const { sshPath } = createFakeSshShims(tmp(), { probeLine: '0.00 0.00 64 268435456 268435456 1 1 1 0' })
    // Mirrors merge-stream.sh: `gate_target="$(resolve_remote_gate_host)"` where the function itself runs
    // `$(node pool-scheduler.mjs pick ...)`, so node's process.ppid is the transient function subshell.
    const script = `
      set -euo pipefail
      pick() { local out; out="$(node "$SCHED" pick --job merge-gate $1 --json)"; echo "$out"; }
      live() { node --input-type=module -e "
        const l = await import(process.env.LEASES_URL)
        process.stdout.write(String(l.readLeaseSnapshot({ path: process.env.KOVO_POOL_LEASES_PATH }).leases.length))"; }
      bound="$(pick "--lease-pid $$")"
      echo "bound=$(live)"
      rm -f "$KOVO_POOL_LEASES_PATH"
      unbound="$(pick "")"
      echo "unbound=$(live)"
      echo "ids=$(printf '%s\\n%s' "$bound" "$unbound" | grep -c '"leaseId"')"
    `
    const r = spawnSync('bash', ['-c', script], {
      encoding: 'utf8',
      env: {
        ...process.env,
        SCHED: join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'),
        LEASES_URL: pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-leases.mjs')).href,
        KOVO_POOL_LEASES_PATH: ledger,
        KOVO_STATE_DIR: tmp(),
        KOVO_COMPUTE_POOL: 'kovo-worker-1',
        KOVO_SSH_BIN: sshPath,
      },
    })
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.match(r.stdout, /^ids=2$/m, 'both picks recorded a lease')
    assert.match(r.stdout, /^bound=1$/m, '--lease-pid $$ keeps the lease alive after the subshell exits')
    assert.match(r.stdout, /^unbound=0$/m, 'default process.ppid (dead subshell) lease is pruned immediately')
    // merge-stream.sh must pass the live parent PID and release the recorded lease after the gate.
    const src = readFileSync(MERGE_STREAM_SH, 'utf8')
    assert.match(src, /pick --job merge-gate --lease-pid "\$\$" --json/)
    assert.match(src, /release --lease-id "\$id"/)
    assert.match(src, /trap 'early_layer1_abort; cleanup; release_merge_gate_lease; release_merge_lock' EXIT/)
  })
})

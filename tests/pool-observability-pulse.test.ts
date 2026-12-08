/**
 * Cluster observability for `scripts/parallel-pulse.sh` (CLUSTER-LB S5):
 *  - `pool-events.jsonl` append (allowlist sanitizer, rotation-safe) + bounded tail read (malformed lines counted);
 *  - `computeClusterSkew` math (jobsByNode, headlessSkew, queueWaitMs percentiles, containersByApp, PSI);
 *  - `pulse-cluster` alerts (skew, queue wait, PSI, uncapped / over-cap / misplaced containers, unleased placements);
 *  - widened liveness regex: remote-only jobs (`kovo-dispatch`, `recall-feeder`, `pool-scheduler remote-exec`)
 *    and live pool placement leases never yield a false `LEASE_IDLE_VIOLATION`.
 *
 * Hermetic: temp state dirs, explicit journal/ledger paths, pinned clocks, host process scan disabled for pulse runs.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const ev = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-events.mjs')).href)
const pc = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/pulse-cluster.mjs')).href)
const PULSE_SH = join(REPO_ROOT, 'scripts', 'parallel-pulse.sh')
const NOW_EPOCH = 1_800_000_000
const NOW = NOW_EPOCH * 1000
const NODES = [
  { name: 'local', interactive: true },
  { name: 'kovo-worker-1', interactive: false },
  { name: 'kovo-worker-2', interactive: false },
]
const VIOLATION = 'ACTION LEASE_IDLE_VIOLATION'

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const lease = (node: string, i: number) => ({
  id: `pl-${i}`,
  pid: process.pid,
  node,
  jobKind: 'coding-worker',
  startedAt: NOW - 60_000,
  expiresAt: NOW + 600_000,
})

test('appendPoolEvent sanitizes to the allowlist and readPoolEvents tails oldest-first', t => {
  const path = join(tmp(t, 'pool-events-'), 'pool-events.jsonl')
  const written = ev.appendPoolEvent(
    {
      type: 'place',
      node: 'kovo-worker-1',
      jobKind: 'flash-scan',
      queueWaitMs: 1200,
      leased: true,
      cmd: 'secret',
      host: '10.0.0.1',
    },
    { path, now: NOW - 1000 },
  )
  assert.deepEqual(Object.keys(written).sort(), [
    'jobKind',
    'leased',
    'node',
    'queueWaitMs',
    'ts',
    'type',
    'v',
  ])
  assert.equal(
    ev.appendPoolEvent({ type: 'exfil', node: 'local' }, { path, now: NOW }),
    null,
    'unknown type is dropped',
  )
  ev.appendPoolEvent(
    {
      type: 'probe',
      node: 'bad host/../x',
      psi: { cpu: 250, mem: 3 },
      byApp: { formbricks: 2, '../etc': 9 },
    },
    { path, now: NOW },
  )
  appendFileSync(path, '{"type":"place"\nnot-json\n{"type":"wait","node":"local"}\n')
  const { events, malformed } = ev.readPoolEvents({ path })
  assert.equal(events.length, 2)
  assert.equal(malformed, 3, 'torn, non-JSON, and ts-less lines are counted, not parsed')
  assert.equal(events[1].node, undefined, 'invalid node names never enter the journal')
  assert.deepEqual(events[1].psi, { cpu: 100, mem: 3 })
  assert.deepEqual(events[1].byApp, { formbricks: 2 })
  assert.equal(ev.readPoolEvents({ path, sinceMs: NOW - 10 }).events.length, 1)
})

test('readPoolEvents bounded tail skips the partial first line; disabled under node --test without a path', t => {
  const path = join(tmp(t, 'pool-events-tail-'), 'pool-events.jsonl')
  for (let i = 0; i < 50; i++)
    ev.appendPoolEvent({ type: 'release', node: 'local' }, { path, now: NOW + i })
  const r = ev.readPoolEvents({ path, tailBytes: 300 })
  assert.equal(r.truncated, true)
  assert.equal(r.malformed, 0)
  assert.ok(r.events.length > 0 && r.events.length < 50)
  assert.equal(r.events.at(-1).ts, NOW + 49)
  assert.equal(ev.readPoolEvents({ path: `${path}.missing` }).events.length, 0)
  assert.equal(ev.poolEventsDisabled({ NODE_TEST_CONTEXT: 'child' }), true)
  assert.equal(
    ev.appendPoolEvent(
      { type: 'wait' },
      { env: { NODE_TEST_CONTEXT: 'child', KOVO_STATE_DIR: path } },
    ),
    null,
  )
})

test('computeClusterSkew: jobsByNode, headlessSkew, queue-wait percentiles, containers and PSI from latest probes', () => {
  const leases = [
    lease('kovo-worker-1', 1),
    lease('kovo-worker-1', 2),
    lease('kovo-worker-1', 3),
    lease('kovo-worker-1', 4),
    lease('kovo-worker-2', 5),
    lease('local', 6),
  ]
  const waits = [100, 200, 300, 400, 500, 600, 700, 800, 900, 60_000]
  const events = [
    ...waits.map((w, i) => ({
      v: 1,
      ts: NOW - 1000 + i,
      type: 'place',
      node: 'kovo-worker-1',
      queueWaitMs: w,
    })),
    { v: 1, ts: NOW - 50 * 60_000, type: 'place', queueWaitMs: 9e9 },
    {
      v: 1,
      ts: NOW - 5000,
      type: 'probe',
      node: 'kovo-worker-1',
      byApp: { formbricks: 9 },
      psi: { cpu: 1 },
    },
    {
      v: 1,
      ts: NOW - 100,
      type: 'probe',
      node: 'kovo-worker-1',
      byApp: { formbricks: 3, twenty: 2 },
      psi: { cpu: 12, mem: 0 },
    },
    { v: 1, ts: NOW - 100, type: 'probe', node: 'kovo-worker-2', byApp: { formbricks: 1 } },
    { v: 1, ts: NOW - 10, type: 'place', node: 'local', leased: false },
  ]
  const s = ev.computeClusterSkew({ nodes: NODES, leases, events, now: NOW })
  assert.deepEqual(s.jobsByNode, { local: 1, 'kovo-worker-1': 4, 'kovo-worker-2': 1 })
  assert.equal(s.headlessJobs, 5)
  assert.equal(s.headlessSkew, 0.75)
  assert.deepEqual(s.queueWaitMs, { n: 10, p50: 500, p95: 60_000, max: 60_000 })
  assert.deepEqual(s.containersByApp, { formbricks: 4, twenty: 2 })
  assert.deepEqual(s.containersByNode, { 'kovo-worker-1': 5, 'kovo-worker-2': 1 })
  assert.deepEqual(s.psi, { 'kovo-worker-1': { cpu: 12, mem: 0 } })
  assert.equal(s.unleasedPlacements, 1)
  const balanced = ev.computeClusterSkew({
    nodes: NODES,
    leases: [lease('kovo-worker-1', 1), lease('kovo-worker-2', 2)],
    now: NOW,
  })
  assert.equal(balanced.headlessSkew, 0)
  assert.equal(
    ev.computeClusterSkew({ nodes: NODES, now: NOW }).headlessSkew,
    0,
    'idle cluster is not skewed',
  )
  assert.match(
    ev.formatPoolTop(s, NODES),
    /^cluster: local 1j \| kovo-worker-1 4j psi\(cpu 12 mem 0\) 5c \| kovo-worker-2 1j 1c {2}headlessSkew=0\.75 qwait p95=60s \(n=10\)$/,
  )
  assert.match(
    ev.formatPoolLeases([lease('kovo-worker-2', 9)], NOW)[0],
    /kovo-worker-2 coding-worker age=60s ttl=10m/,
  )
  assert.deepEqual(ev.formatPoolEvents([events.at(-1)], NOW), ['  -10ms place local - unleased'])
})

test('computeClusterAlerts: skew, queue wait, PSI, uncapped / over-cap / misplaced containers, unleased placements', () => {
  const skew = {
    jobsByNode: { local: 0, 'kovo-worker-1': 4, 'kovo-worker-2': 0 },
    headlessSkew: 1,
    queueWaitMs: { n: 4, p50: 1000, p95: 11 * 60_000, max: 11 * 60_000 },
    psi: { 'kovo-worker-1': { cpu: 70, mem: 2 } },
    containersByNode: { 'kovo-worker-1': 26, 'kovo-worker-3': 2 },
    appsByNode: { 'kovo-worker-1': { chatwoot: 1 }, 'kovo-worker-3': { grafana: 2 } },
    unleasedPlacements: 2,
  }
  const topo = {
    caps: { 'kovo-worker-1': 25, 'kovo-worker-2': 25 },
    appToNode: { chatwoot: 'kovo-worker-2' },
  }
  const codes = pc.computeClusterAlerts(skew, NODES, topo).map((a: { code: string }) => a.code)
  assert.deepEqual(codes.sort(), [
    'CLUSTER_PSI',
    'CLUSTER_QUEUE_WAIT',
    'CLUSTER_SKEW',
    'CONTAINERS_MISPLACED',
    'CONTAINERS_OVER_CAP',
    'CONTAINERS_UNCAPPED',
    'UNLEASED_PLACEMENTS',
  ])
  const calm = {
    ...skew,
    jobsByNode: { 'kovo-worker-1': 1, 'kovo-worker-2': 0 },
    headlessSkew: 1,
    queueWaitMs: { n: 0, p50: null, p95: null, max: null },
    psi: {},
    containersByNode: { 'kovo-worker-1': 4 },
    appsByNode: { 'kovo-worker-1': {} },
    unleasedPlacements: 0,
  }
  assert.deepEqual(
    pc.computeClusterAlerts(calm, NODES, topo),
    [],
    'a 1-job delta is noise, not skew',
  )
})

test('widened liveness regex counts remote-only jobs and ignores grep / self / unrelated processes', () => {
  const ps = [
    '  101 node scripts/kovo-dispatch.mjs --stream lb-s5 --prompt-file brief.md',
    '  102 node scripts/recall-feeder.mjs run --pool auto',
    '  103 node scripts/pool-scheduler.mjs remote-exec --host kovo-worker-2 --cmd x',
    '  104 node scripts/dispatch-worker.mjs --tier standard',
    '  105 grep -E kovo-dispatch',
    '  106 vim notes.md',
    `  ${process.pid} node scripts/lib/pulse-cluster.mjs pulse kovo-dispatch`,
  ].join('\n')
  assert.equal(pc.countLivenessProcs(ps), 4)
  for (const s of ['kovo-dispatch', 'recall-feeder', 'remote-exec'])
    assert.ok(pc.LIVENESS_PROC_RE.test(s), s)
})

function pulseRepo(t: TestContext): { repo: string; state: string } {
  const repo = tmp(t, 'pulse-cluster-repo-')
  const state = tmp(t, 'pulse-cluster-state-')
  const git = (...a: string[]) => execFileSync('git', ['-C', repo, ...a], { stdio: 'ignore' })
  git('init', '-b', 'main')
  git('config', 'user.email', 'qa@example.test')
  git('config', 'user.name', 'QA Bot')
  writeFileSync(join(repo, 'README.md'), 'ok\n')
  git('add', '.')
  git('commit', '-m', 'initial')
  writeFileSync(
    join(state, 'autonomous-lease.json'),
    JSON.stringify({
      goal: 'g',
      untilIso: new Date(NOW + 3600_000).toISOString(),
      nextQueue: ['next'],
    }),
  )
  return { repo, state }
}

function runPulse(
  repo: string,
  state: string,
  extraEnv: Record<string, string>,
  args: string[] = [],
) {
  const res = spawnSync('bash', [PULSE_SH, ...args], {
    cwd: repo,
    encoding: 'utf8',
    env: {
      ...process.env,
      KOVO_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
      KOVO_PULSE_SKIP_CI_CHECK: '1',
      KOVO_PULSE_SKIP_PROC_SCAN: '1',
      KOVO_PULSE_NOW_EPOCH: String(NOW_EPOCH),
      KOVO_COMPUTE_POOL: 'local,kovo-worker-1,kovo-worker-2',
      ...extraEnv,
    },
  })
  assert.equal(res.status, 0, res.stderr)
  return res.stdout
}

test('a live remote placement lease is liveness: no false LEASE_IDLE_VIOLATION, cluster bar + --json schema', t => {
  const { repo, state } = pulseRepo(t)
  const ledger = join(state, 'pool-leases.json')
  const events = join(state, 'pool-events.jsonl')
  const env = { KOVO_POOL_LEASES_PATH: ledger, KOVO_POOL_EVENTS_PATH: events }
  assert.ok(runPulse(repo, state, env).includes(VIOLATION), 'idle baseline still fires')
  const leases = [1, 2, 3].map(i => lease('kovo-worker-1', i))
  writeFileSync(ledger, JSON.stringify({ version: 1, leases, lastPlacedAt: {} }))
  ev.appendPoolEvent(
    { type: 'place', node: 'kovo-worker-1', jobKind: 'coding-worker', queueWaitMs: 2000 },
    { path: events, now: NOW - 5000 },
  )
  const out = runPulse(repo, state, env)
  assert.ok(!out.includes(VIOLATION), out)
  assert.match(out, /live_workers=3\)/)
  assert.match(
    out,
    /^cluster: local 0j \| kovo-worker-1 3j \| kovo-worker-2 0j {2}headlessSkew=1 qwait p95=2s \(n=1\)$/m,
  )
  assert.match(
    out,
    /^ACTION CLUSTER_SKEW: headlessSkew=1 \(kovo-worker-1 3j vs kovo-worker-2 0j\)/m,
  )
  const j = JSON.parse(runPulse(repo, state, env, ['--json']))
  assert.equal(j.autonomousLease.idleViolation, false)
  assert.equal(j.autonomousLease.activePoolLeases, 3)
  assert.deepEqual(j.cluster.jobsByNode, { local: 0, 'kovo-worker-1': 3, 'kovo-worker-2': 0 })
  assert.equal(j.cluster.headlessSkew, 1)
  assert.deepEqual(j.cluster.queueWaitMs, { n: 1, p50: 2000, p95: 2000, max: 2000 })
  assert.deepEqual(j.cluster.containersByApp, {})
  assert.deepEqual(
    JSON.parse(readFileSync(ledger, 'utf8')).leases.length,
    3,
    'pulse never drops live leases',
  )
})

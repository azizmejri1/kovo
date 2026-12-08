/**
 * Warm-farm topology + placement: 4 + 4 home-node resolution (file + deterministic fallback, fail-closed on
 * malformed files), sync-warm-farm.sh `--all-pool` default, the KOVO_DOCKER_VERIFY_CONCURRENCY <= 4 cap,
 * per-node 2 + 2 slot leases with renewal, and pool-kvm-run.mjs headlessOnly + 45m renewable lease.
 * Hermetic: temp ledgers / topology files, a local fake ssh, no Docker, no network.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { spawnSync } from 'node:child_process'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string): Promise<Mod> => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const topo = await load('scripts/lib/warm-farm-topology.mjs')
const place = await load('scripts/lib/warm-farm-placement.mjs')
const kvm = await load('scripts/pool-kvm-run.mjs')
const probe = await load('scripts/rolling-app-probe.mjs')
const TOPO_CLI = join(REPO_ROOT, 'scripts/lib/warm-farm-topology.mjs')
const SYNC_SH = join(REPO_ROOT, 'scripts/sync-warm-farm.sh')
const W1 = ['formbricks', 'documenso', 'directus', 'twenty']
const W2 = ['chatwoot', 'label-studio', 'xwiki', 'grafana']
const MIN = 60_000

function tempDir(t: TestContext): string {
  const root = join(process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp'))
  mkdirSync(root, { recursive: true })
  const d = mkdtempSync(join(root, 'wf-topology-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}
const writeTopology = (dir: string, doc: unknown) => {
  const p = join(dir, 'warm-farm-topology.json')
  writeFileSync(p, typeof doc === 'string' ? doc : JSON.stringify(doc))
  return p
}
const readLedger = (path: string) => JSON.parse(readFileSync(path, 'utf8')).leases as Mod[]

describe('warm-farm topology resolution', () => {
  test('missing file -> deterministic 4 + 4 + 0 fallback over all 3 headless workers; apps map home', t => {
    const env = { KOVO_WARM_FARM_TOPOLOGY: join(tempDir(t), 'absent.json') }
    const tp = topo.loadWarmFarmTopology({ env })
    assert.equal(tp.source, 'fallback')
    assert.deepEqual(topo.headlessNodes(tp), ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3'])
    assert.deepEqual(tp.nodes['kovo-worker-3'].apps, [])
    assert.deepEqual(topo.topologyApps(tp), [...W1, ...W2])
    for (const a of W1) assert.equal(topo.homeNodeFor(tp, a), 'kovo-worker-1')
    for (const a of W2) assert.equal(topo.homeNodeFor(tp, a), 'kovo-worker-2')
    assert.equal(topo.homeNodeFor(tp, 'grafana-twin'), 'kovo-worker-2')
    assert.equal(topo.homeNodeFor(tp, 'documenso-clean'), 'kovo-worker-1')
    assert.equal(topo.homeNodeFor(tp, 'unpinned-app'), null)
  })

  test('file wins: nodes + appToNode fold together; interactive nodes are never warm-farm targets', t => {
    const path = writeTopology(tempDir(t), {
      schema: topo.TOPOLOGY_SCHEMA,
      nodes: {
        'box-a': { apps: ['alpha'], role: 'headless', maxStandingContainers: 25 },
        'box-b': { apps: [], role: 'headless' },
        desk: { apps: ['gamma'], role: 'interactive' },
      },
      appToNode: { alpha: 'box-a', beta: 'box-b' },
    })
    const tp = topo.loadWarmFarmTopology({ env: { KOVO_WARM_FARM_TOPOLOGY: path } })
    assert.equal(tp.source, 'file')
    assert.deepEqual(topo.headlessNodes(tp), ['box-a', 'box-b'])
    assert.equal(topo.homeNodeFor(tp, 'beta'), 'box-b')
    assert.deepEqual(tp.nodes['box-b'].apps, ['beta'])
    const r = spawnSync(process.execPath, [TOPO_CLI, 'nodes'], {
      encoding: 'utf8',
      env: { ...process.env, KOVO_WARM_FARM_TOPOLOGY: path },
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout, 'box-a\nbox-b\n')
  })

  test('malformed topology fails closed (never a silent fallback)', t => {
    const dir = tempDir(t)
    const bad = [
      '{not json',
      { schema: 'other/v1', nodes: { a: { apps: [] } } },
      { schema: topo.TOPOLOGY_SCHEMA, nodes: {} },
      { schema: topo.TOPOLOGY_SCHEMA, nodes: { a: { apps: ['x'] }, b: { apps: ['x'] } } },
      { schema: topo.TOPOLOGY_SCHEMA, nodes: { a: { apps: ['x'] } }, appToNode: { x: 'b' } },
      { schema: topo.TOPOLOGY_SCHEMA, nodes: { 'a;rm': { apps: [] } } },
      { schema: topo.TOPOLOGY_SCHEMA, nodes: { a: { apps: [], role: 'gpu' } } },
    ]
    for (const doc of bad) {
      const env = { KOVO_WARM_FARM_TOPOLOGY: writeTopology(dir, doc) }
      assert.throws(() => topo.loadWarmFarmTopology({ env }), topo.TopologyError)
    }
    const r = spawnSync(process.execPath, [TOPO_CLI, 'nodes'], {
      encoding: 'utf8',
      env: { ...process.env, KOVO_WARM_FARM_TOPOLOGY: writeTopology(dir, '{x') },
    })
    assert.equal(r.status, 1)
  })

  test('remote DOCKER_HOST is refused: routing is per-node ssh only', () => {
    for (const h of ['ssh://kovo-worker-2', 'tcp://10.0.0.2:2375', 'https://d:2376'])
      assert.throws(() => topo.assertNoRemoteDockerHost({ DOCKER_HOST: h }), topo.TopologyError)
    topo.assertNoRemoteDockerHost({ DOCKER_HOST: 'unix:///var/run/docker.sock' })
    topo.assertNoRemoteDockerHost({})
  })
})

describe('verify concurrency cap + slot split', () => {
  test('KOVO_DOCKER_VERIFY_CONCURRENCY is clamped to <= 4 (never raised past the operator value)', () => {
    const cases: [string | undefined, number][] = [
      [undefined, 4],
      ['16', 4],
      ['4', 4],
      ['2', 2],
      ['0', 4],
      ['nope', 4],
    ]
    for (const [raw, want] of cases)
      assert.equal(
        place.verifyConcurrency({ KOVO_DOCKER_VERIFY_CONCURRENCY: raw }),
        want,
        String(raw),
      )
    assert.deepEqual(place.scanEnvPairs({ KOVO_DOCKER_VERIFY_CONCURRENCY: '32' }), [
      'KOVO_DOCKER_VERIFY_CONCURRENCY=4',
    ])
  })

  test('4 parallel scans split evenly per node; lanes follow home nodes and spill evenly', () => {
    assert.deepEqual(
      [1, 2, 3, 4].map(n => place.perNodeScanSlots(n)),
      [4, 2, 2, 1],
    )
    const tp = topo.DEFAULT_TOPOLOGY
    const lanes = place.planTopologyLanes(
      [...W2, ...W1, 'x1', 'x2'],
      ['kovo-worker-1', 'kovo-worker-2'],
      tp,
    )
    assert.deepEqual(lanes, [
      { worker: 'kovo-worker-1', targets: [...W1, 'x1'] },
      { worker: 'kovo-worker-2', targets: [...W2, 'x2'] },
    ])
    const one = place.planTopologyLanes(['grafana', 'twenty'], ['kovo-worker-1'], tp)
    assert.deepEqual(one, [{ worker: 'kovo-worker-1', targets: ['twenty', 'grafana'] }])
  })

  test('local pool node: KOVO_POOL_NODE, else hostname, only when it is a topology node', () => {
    const tp = topo.DEFAULT_TOPOLOGY
    assert.equal(place.localPoolNode(tp, { KOVO_POOL_NODE: 'kovo-worker-2' }, 'x'), 'kovo-worker-2')
    assert.equal(place.localPoolNode(tp, {}, 'kovo-worker-1'), 'kovo-worker-1')
    assert.equal(place.localPoolNode(tp, { KOVO_POOL_NODE: 'desk' }, 'laptop'), null)
  })
})

describe('renewable slot leases (cross-process ledger)', () => {
  const nodes = ['kovo-worker-1', 'kovo-worker-2']

  test('flash-scan slots fill 2 + 2, then wait; the per-node cap also binds with the ledger off', t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const spec = { nodes, jobKind: 'flash-scan', perNodeCap: place.perNodeScanSlots(2), leaseOpts }
    const placed = [1, 2, 3, 4].map(() => place.reserveSlot(spec))
    assert.deepEqual(
      placed.map(p => p.decision.node),
      ['kovo-worker-1', 'kovo-worker-1', 'kovo-worker-2', 'kovo-worker-2'],
    )
    const full = place.reserveSlot({ ...spec, jobKind: 'warm-farm' })
    assert.deepEqual(full.decision, { action: 'wait', reason: 'node_slots_full' })
    const leases = readLedger(leaseOpts.path)
    assert.equal(leases.length, 4)
    assert.ok(leases.every(l => l.pid === process.pid && l.expiresAt - l.startedAt === 45 * MIN))
    const off = place.reserveSlot({
      ...spec,
      localActive: { 'kovo-worker-1': 2, 'kovo-worker-2': 2 },
      leaseOpts: {},
    })
    assert.equal(off.decision.reason, 'node_slots_full', 'in-process slots bind without a ledger')
  })

  test('acquireSlot waits until a slot opens or the deadline passes', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const spec = { nodes: ['kovo-worker-1'], jobKind: 'flash-scan', perNodeCap: 1, leaseOpts }
    const first = await place.acquireSlot({ ...spec, waitMs: 0 })
    assert.equal(first.node, 'kovo-worker-1')
    const late = await place.acquireSlot({ ...spec, waitMs: 30, pollMs: 10 })
    assert.deepEqual(late, { node: null, reason: 'node_slots_full' })
  })

  test('renewal heartbeats the SAME lease in place; stop() releases it', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const spec = { nodes, jobKind: 'flash-scan', perNodeCap: 2, ttlMs: 45 * MIN, leaseOpts }
    const slot = await place.acquireSlot(spec)
    const firstId = slot.leaseId
    assert.match(firstId, /^pl-/)
    const [placed] = readLedger(leaseOpts.path)
    const renewAt = placed.startedAt + 10 * MIN
    assert.equal(place.renewSlotLease(slot, { ...leaseOpts, now: renewAt }), firstId)
    const [renewed] = readLedger(leaseOpts.path)
    assert.equal(renewed.id, firstId, 'no rotation: one lease id for the whole scan')
    assert.equal(
      renewed.startedAt,
      placed.startedAt,
      'ramp weight / container reservation not restarted',
    )
    assert.equal(renewed.containers, placed.containers)
    assert.equal(renewed.expiresAt, renewAt + 45 * MIN)
    const ledger = JSON.parse(readFileSync(leaseOpts.path, 'utf8'))
    assert.ok(
      ledger.lastPlacedAt['kovo-worker-1'] <= placed.startedAt,
      'renewal never bumps LRP order',
    )
    const renewal = place.startLeaseRenewal(slot, { leaseOpts, intervalMs: 5 })
    await new Promise(r => setTimeout(r, 40))
    assert.equal(slot.leaseId, firstId, 'the timer renewed in place')
    assert.deepEqual(
      readLedger(leaseOpts.path).map(l => l.id),
      [firstId],
    )
    renewal.stop()
    renewal.stop()
    assert.deepEqual(readLedger(leaseOpts.path), [], 'stop() releases the lease (idempotent)')
  })

  test('a lease pruned under us is re-recorded on the same node, never left lease-less', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const spec = {
      nodes: ['kovo-worker-2'],
      jobKind: 'warm-farm',
      perNodeCap: 2,
      ttlMs: MIN,
      leaseOpts,
    }
    const slot = await place.acquireSlot(spec)
    const lostId = slot.leaseId
    const [placed] = readLedger(leaseOpts.path)
    const id = place.renewSlotLease(slot, { ...leaseOpts, now: placed.expiresAt + 1 })
    assert.ok(id && id !== lostId)
    const live = readLedger(leaseOpts.path)
    assert.deepEqual(
      live.map(l => [l.id, l.node]),
      [[id, 'kovo-worker-2']],
    )
  })

  test('placement folds ramping container reservations into Docker admission', t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const t0 = Date.now()
    const probed = {
      name: 'kovo-worker-1',
      host: 'kovo-worker-1',
      online: true,
      load1: 0,
      load5: 0,
      nproc: 32,
      memTotalKb: 256 * 1024 * 1024,
      memAvailKb: 240 * 1024 * 1024,
      hasClaude: true,
      hasDocker: true,
      hasKvm: true,
      heavyProcs: null,
      diskAvailGb: 500,
      activeContainers: 42,
    }
    const spec = {
      nodes: ['kovo-worker-1'],
      jobKind: 'warm-farm',
      perNodeCap: 4,
      state: { nodes: [probed] },
    }
    const first = place.reserveSlot({ ...spec, leaseOpts: { ...leaseOpts, now: t0 } })
    assert.equal(first.decision.action, 'place')
    assert.equal(first.lease.containers, 6, 'lease records the warm-farm container weight')
    const second = place.reserveSlot({ ...spec, leaseOpts: { ...leaseOpts, now: t0 + 1_000 } })
    assert.equal(
      second.decision.action,
      'wait',
      'the ramping reservation (42 + 6) hits the ceiling',
    )
    assert.equal(readLedger(leaseOpts.path).length, 1)
    const settled = place.reserveSlot({ ...spec, leaseOpts: { ...leaseOpts, now: t0 + 2 * MIN } })
    assert.equal(settled.decision.action, 'place', 'after the ramp only the probed count binds')
  })

  test('topology maxStandingContainers gates node eligibility (over-cap node refused + surfaced)', t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const node = (name: string, standing: number | null) => ({
      name,
      host: name,
      online: true,
      load1: 0,
      load5: 0,
      nproc: 32,
      memTotalKb: 256 * 1024 * 1024,
      memAvailKb: 240 * 1024 * 1024,
      hasClaude: true,
      hasDocker: true,
      hasKvm: true,
      heavyProcs: null,
      diskAvailGb: 500,
      activeContainers: (standing ?? 0) + 1,
      standingWarmContainers: standing,
      activeEphemeralContainers: 1,
    })
    const capped = (cap: number | undefined) =>
      topo.parseTopology({
        schema: topo.TOPOLOGY_SCHEMA,
        nodes: {
          'box-a': { apps: ['alpha'], role: 'headless', maxStandingContainers: cap },
          'box-b': { apps: ['beta'], role: 'headless' },
          desk: { apps: [], role: 'interactive', maxStandingContainers: 1 },
        },
      })
    assert.deepEqual(topo.standingContainerCaps(capped(10)), { 'box-a': 10 })
    const spec = { nodes: ['box-a'], jobKind: 'warm-farm', perNodeCap: 4, leaseOpts }
    const crowded = { nodes: [node('box-a', 12)] }
    // Same probed node, same ledger: only the topology cap differs.
    const uncapped = place.reserveSlot({ ...spec, state: crowded, topology: capped(undefined) })
    assert.equal(uncapped.decision.action, 'place', 'no cap: 12 resting containers are admitted')
    place.startLeaseRenewal({ leaseId: uncapped.lease.id, ttlMs: MIN }, { leaseOpts }).stop()
    const over = place.reserveSlot({ ...spec, state: crowded, topology: capped(10) })
    assert.equal(over.decision.action, 'wait')
    assert.equal(over.decision.reason, 'standing_containers_over_cap')
    assert.deepEqual(over.decision.rejected, [
      { node: 'box-a', reason: 'standing_containers_over_cap', standing: 12, cap: 10 },
    ])
    assert.equal(over.lease, null)
    assert.deepEqual(readLedger(leaseOpts.path), [], 'an over-cap node records no lease')
    const atCap = place.reserveSlot({
      ...spec,
      state: { nodes: [node('box-a', 10)] },
      topology: capped(10),
    })
    assert.equal(atCap.decision.action, 'place', 'at the cap is still eligible')
    place.startLeaseRenewal({ leaseId: atCap.lease.id, ttlMs: MIN }, { leaseOpts }).stop()
    const unknown = place.reserveSlot({
      ...spec,
      state: { nodes: [node('box-a', null)] },
      topology: capped(1),
    })
    assert.equal(unknown.decision.action, 'place', 'an unknown standing reading never refuses')
    place.startLeaseRenewal({ leaseId: unknown.lease.id, ttlMs: MIN }, { leaseOpts }).stop()
    // Two candidates: the over-cap home spills to the uncapped node, and the refusal stays visible.
    const spill = place.reserveSlot({
      ...spec,
      nodes: ['box-a', 'box-b'],
      state: { nodes: [node('box-a', 12), node('box-b', 12)] },
      topology: capped(10),
    })
    assert.equal(spill.decision.action, 'place')
    assert.equal(spill.decision.node, 'box-b')
    assert.equal(spill.decision.rejected[0].reason, 'standing_containers_over_cap')
  })

  test('withFarmNodeLease: pool node leased + released; off-topology node runs unleased', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const topology = topo.DEFAULT_TOPOLOGY
    const leased = await place.withFarmNodeLease(
      { topology, node: 'kovo-worker-2', waitMs: 0, leaseOpts },
      async (slot: Mod) => {
        assert.equal(slot.node, 'kovo-worker-2')
        assert.equal(readLedger(leaseOpts.path)[0].jobKind, 'warm-farm')
        return 'ran'
      },
    )
    assert.equal(leased.value, 'ran')
    assert.deepEqual(readLedger(leaseOpts.path), [])
    const off = await place.withFarmNodeLease(
      { topology, node: 'laptop', leaseOpts },
      async (s: Mod) => s,
    )
    assert.deepEqual(off, { placed: true, slot: null, value: null })
  })

  test('holdFarmNodeSlot admits through the probe: standing cap + headroom refuse, healthy node places', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const topology = topo.parseTopology({
      schema: topo.TOPOLOGY_SCHEMA,
      nodes: { 'box-a': { apps: ['alpha'], role: 'headless', maxStandingContainers: 4 } },
    })
    const probed = (extra: Mod) => async () => ({
      nodes: [
        {
          name: 'box-a',
          host: 'box-a',
          online: true,
          load1: 0,
          nproc: 32,
          memTotalKb: 256 * 1024 * 1024,
          memAvailKb: 240 * 1024 * 1024,
          hasClaude: true,
          hasDocker: true,
          diskAvailGb: 500,
          activeContainers: 1,
          activeEphemeralContainers: 1,
          standingWarmContainers: 0,
          ...extra,
        },
      ],
    })
    const hold = (probe: () => Promise<Mod>) =>
      place.holdFarmNodeSlot({ topology, node: 'box-a', waitMs: 0, leaseOpts, probe })
    const crowded = await hold(probed({ standingWarmContainers: 9 }))
    assert.deepEqual([crowded.held, crowded.reason], [false, 'standing_containers_over_cap'])
    const saturated = await hold(probed({ load1: 64 }))
    assert.equal(saturated.held, false)
    assert.equal(existsSync(leaseOpts.path), false, 'a refused hold records no lease')
    const ok = await hold(probed({}))
    assert.equal(ok.held, true)
    assert.equal(readLedger(leaseOpts.path)[0].node, 'box-a')
    ok.release()
    assert.deepEqual(readLedger(leaseOpts.path), [])
  })
})

/** Local "remote" ssh: drops options, rejects host `offline` (exit 255), runs the command under FAKE_HOME. */
function farm(t: TestContext) {
  const root = tempDir(t)
  const [bin, home, local] = ['bin', 'home', 'local'].map(d => join(root, d))
  for (const d of [bin, home, local]) mkdirSync(d, { recursive: true })
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    '#!/usr/bin/env bash\nwhile [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; host="$1"; shift\n' +
      '[[ "$host" == offline ]] && exit 255\nHOME="$FAKE_HOME" exec bash -c "$1"\n',
  )
  chmodSync(ssh, 0o755)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_SSH_BIN: ssh,
    FAKE_HOME: home,
    KOVO_TMPDIR: join(root, 'scratch'),
  }
  delete env.KOVO_WARM_FARM_HOST
  delete env.KOVO_REMOTE_REPO_DIR
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'a.txt'), 'a\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-q', '-m', 'a')
  const remote = join(home, 'guardian-lab', 'repo')
  mkdirSync(dirname(remote), { recursive: true })
  git(root, 'clone', '-q', local, remote)
  writeFileSync(join(local, 'b.txt'), 'b\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-q', '-m', 'b')
  const sync = (topology: string, ...args: string[]) =>
    spawnSync('bash', [SYNC_SH, ...args], {
      cwd: local,
      env: { ...env, KOVO_WARM_FARM_TOPOLOGY: topology },
      encoding: 'utf8',
      timeout: 60_000,
    })
  return { root, sync, headOf: (cwd: string) => git(cwd, 'rev-parse', 'HEAD'), local, remote }
}
const twoNodes = (a: string, b: string) => ({
  schema: 'warm-farm-topology/v1',
  nodes: { [a]: { apps: ['alpha'] }, [b]: { apps: ['beta'] } },
})

describe('sync-warm-farm.sh --all-pool (default)', () => {
  test('no --host syncs every headless topology node, one status line each + a POOL summary', t => {
    const f = farm(t)
    const r = f.sync(writeTopology(f.root, twoNodes('node-a', 'node-b')), '--ref', 'main')
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const lines = r.stdout.trim().split('\n')
    assert.match(lines[0]!, /^sync-warm-farm: SYNCED host=node-a ref=main mode=incremental /)
    assert.match(lines[1]!, /^sync-warm-farm: ALREADY_SYNCED host=node-b ref=main /)
    assert.equal(lines[2], 'sync-warm-farm: POOL hosts=node-a,node-b ok=2 unreachable=0 failed=0')
    assert.equal(f.headOf(f.remote), f.headOf(f.local))
  })

  test('an unreachable node exits 75 (non-fatal warning); --host keeps single-node mode', t => {
    const f = farm(t)
    const path = writeTopology(f.root, twoNodes('offline', 'node-b'))
    const r = f.sync(path, '--all-pool', '--dry-run')
    assert.equal(r.status, 75, r.stdout + r.stderr)
    assert.match(r.stdout, /^sync-warm-farm: UNREACHABLE host=offline/m)
    assert.match(r.stdout, /^sync-warm-farm: PLAN host=node-b /m)
    assert.match(r.stdout, /POOL hosts=offline,node-b ok=1 unreachable=1 failed=0\n$/)
    const one = f.sync(path, '--host', 'node-b', '--dry-run')
    assert.equal(one.status, 0, one.stderr)
    assert.equal(one.stdout.trim().split('\n').length, 1)
    assert.equal(f.sync(path, '--all-pool', '--host', 'node-b').status, 2)
    const broken = f.sync(writeTopology(f.root, '{bad'), '--dry-run')
    assert.equal(broken.status, 1)
    assert.match(broken.stdout, /^sync-warm-farm: FAILED pool reason=topology-unresolved/)
  })
})

describe('pool-kvm-run.mjs: headlessOnly + 45m renewable lease', () => {
  const pool = [
    { name: 'local', local: true, interactive: true },
    { name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, interactive: false },
    { name: 'kovo-worker-2', host: 'kovo-worker-2', local: false, interactive: false },
  ]

  test('candidates are headless nodes only; the interactive desktop is refused', () => {
    assert.deepEqual(
      kvm.headlessCandidates(pool).map((n: Mod) => n.name),
      ['kovo-worker-1', 'kovo-worker-2'],
    )
    assert.throws(() => kvm.headlessCandidates(pool, 'local'), kvm.KvmUsageError)
    assert.throws(() => kvm.headlessCandidates([pool[0]]), kvm.KvmUsageError)
    assert.throws(() => kvm.parseArgs(['bogus']), kvm.KvmUsageError)
    const o = kvm.parseArgs(['oss-dogfood', '--node', 'kovo-worker-2', '--', '--target', "a'b"])
    assert.deepEqual(
      [o.kind, o.node, o.scriptArgs],
      ['oss-dogfood', 'kovo-worker-2', ['--target', "a'b"]],
    )
    assert.equal(
      kvm.buildKvmCommand('oss-dogfood', o.scriptArgs, {}),
      `bash "$HOME"/'foundry'/scripts/oss-dogfood-vm.sh --kovo-repo "$PWD" '--target' 'a'\\''b'`,
    )
    assert.equal(
      kvm.buildKvmCommand('release-smoke', ['--version', 'v1.2.3'], {}),
      "bash scripts/release-smoke-vm.sh '--version' 'v1.2.3'",
    )
  })

  test('places on a headless node under a 45m lease renewed every 15m, released after the run', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const opts = kvm.parseArgs(['release-smoke', '--wait-min', '0', '--', '--version', 'v1.2.3'])
    const seen: Mod[] = []
    const { exitCode, report } = await kvm.runKvm(opts, {
      loadPool: () => pool,
      probe: async () => null,
      leaseOpts,
      runRemote: async (job: Mod) => {
        const live = readLedger(leaseOpts.path)
        seen.push({ job, live })
        return { exitCode: 7, reason: 'job_failed' }
      },
    })
    assert.equal(exitCode, 7, 'the remote exit code is propagated')
    assert.deepEqual(
      [report.placed, report.node, report.jobKind],
      [true, 'kovo-worker-1', 'kvm-cert'],
    )
    assert.deepEqual([report.leaseTtlMs, report.renewEveryMs], [45 * MIN, 15 * MIN])
    const [{ job, live }] = seen as [Mod]
    assert.equal(job.host, 'kovo-worker-1')
    assert.equal(job.jobKind, 'kvm-cert')
    assert.equal(live.length, 1)
    assert.equal(live[0].expiresAt - live[0].startedAt, 45 * MIN)
    assert.deepEqual(readLedger(leaseOpts.path), [], 'lease released after the run')
    const busy = await kvm.runKvm(opts, {
      loadPool: () => pool,
      probe: async () => null,
      leaseOpts,
      acquire: async () => ({ node: null, reason: 'node_slots_full' }),
    })
    assert.deepEqual(
      [busy.exitCode, busy.report.placed, busy.report.reason],
      [3, false, 'node_slots_full'],
    )
    const dry = await kvm.runKvm({ ...opts, dryRun: true }, { loadPool: () => pool })
    assert.deepEqual(dry.report.candidates, ['kovo-worker-1', 'kovo-worker-2'])
  })
})

describe('rolling-app-probe: topology-driven host + verify cap', () => {
  const run = async (argv: string[], t: TestContext) => {
    const out: string[] = []
    const code = await probe.main(argv, {
      write: (s: string) => out.push(s),
      stderr: (s: string) => out.push(s),
      exists: () => false,
      readSha: () => 'abc123def456',
      env: { ...process.env, KOVO_TMPDIR: tempDir(t), KOVO_SSH_BIN: 'ssh' },
    })
    return { code, plan: JSON.parse(out.join('').trim()) }
  }

  test('--host auto resolves the app home node; live scans carry the verify cap', async t => {
    const remote = await run(
      ['--app', 'grafana-clean', '--mode', 'live', '--host', 'auto', '--dry-run', '--json'],
      t,
    )
    assert.equal(remote.code, 0)
    assert.equal(remote.plan.host, 'kovo-worker-2')
    const local = await run(['--app', 'twenty', '--mode', 'live', '--dry-run', '--json'], t)
    const argv: string[] = local.plan.steps[0].argv
    assert.equal(argv[argv.indexOf('--env') + 1], 'KOVO_DOCKER_VERIFY_CONCURRENCY=4')
    const unpinned = await probe.main(
      ['--app', 'nope', '--mode', 'live', '--host', 'auto', '--dry-run'],
      {
        write: () => {},
        stderr: () => {},
      },
    )
    assert.equal(unpinned, 2)
  })
})

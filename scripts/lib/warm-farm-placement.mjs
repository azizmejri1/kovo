/**
 * warm-farm-placement: topology-driven placement + renewable leases for every remote warm-farm scan,
 * replay, probe and KVM cert (scripts/lib/warm-farm-topology.mjs decides each app's home node).
 *
 *  - Verify cap: every warm-farm scan runs with `KOVO_DOCKER_VERIFY_CONCURRENCY` <= 4
 *    (`verifyConcurrency` / `scanEnvPairs`; an operator value above 4 is clamped, never raised).
 *  - Slots: `WARM_FARM_PARALLEL_SCANS` (4) concurrent scans split evenly across the headless nodes
 *    (`perNodeScanSlots`: 2 nodes -> 2 + 2). `reserveSlot` counts live ledger leases of the same slot
 *    family per node (pool-leases.json, cross-process) plus this process's own in-flight slots, and only
 *    then runs pool-scheduler `selectNode` (load + disk + container admission) over the open nodes, with
 *    every ramping lease's container reservation folded in (`withContainerReservations`) and the shared
 *    turbo in-flight fold (pool-headroom `leaseInflight`) of every placement path, inside ONE canonical pool-leases
 *    `transactPlacement` that records the lease with its profile's container weight.
 *  - Standing cap: a topology node's `maxStandingContainers` refuses a probed node whose resting warm
 *    containers (`standingWarmContainers`) exceed it (`standing_containers_over_cap`, surfaced in the
 *    decision's `rejected`); an unknown reading never refuses (pool-disk-quota convention).
 *  - Leases are renewable: `startLeaseRenewal` heartbeats the SAME lease in place every TTL/3 through the
 *    canonical `renewPlacementLease` (startedAt, ramp weight, container reservation and least-recently-placed
 *    order are untouched); only a lease already pruned under us is re-recorded on the same node.
 *    `withFarmNodeLease` acquires, renews, and always stops + releases in `finally`.
 * Zero dependencies beyond pool-scheduler / pool-leases.
 */
import { hostname } from 'node:os'
import {
  DEFAULT_JOB_KIND,
  leaseTtlMs,
  loadPoolConfig,
  probePool,
  resolveProfile,
  selectNode,
} from '../pool-scheduler.mjs'
import {
  releasePlacementLease,
  renewPlacementLease,
  transactPlacement,
  withContainerReservations,
} from './pool-leases.mjs'
import {
  assertNoRemoteDockerHost,
  headlessNodes,
  homeNodeFor,
  loadWarmFarmTopology,
  standingContainerCaps,
} from './warm-farm-topology.mjs'

export const WARM_FARM_VERIFY_CONCURRENCY = 4
export const WARM_FARM_PARALLEL_SCANS = 4
/** Job kinds sharing one per-node scan slot family (a farm scan and a Flash scan compete for the same apps). */
export const SCAN_SLOT_KINDS = Object.freeze(['flash-scan', 'warm-farm'])
export const KVM_JOB_KIND = 'kvm-cert'
/** A KVM VM gauntlet owns its node: one per headless node. */
export const KVM_SLOTS_PER_NODE = 1
export const KVM_LEASE_TTL_MS = 45 * 60_000
export const PLACEMENT_POLL_MS = 15_000

const slotKinds = jobKind => (SCAN_SLOT_KINDS.includes(jobKind) ? SCAN_SLOT_KINDS : [jobKind])

/** `KOVO_DOCKER_VERIFY_CONCURRENCY` for a warm-farm scan: the operator value clamped to [1, 4], else 4. */
export function verifyConcurrency(env = process.env) {
  const n = Number(String(env.KOVO_DOCKER_VERIFY_CONCURRENCY ?? '').trim())
  if (!Number.isFinite(n) || n < 1) return WARM_FARM_VERIFY_CONCURRENCY
  return Math.min(WARM_FARM_VERIFY_CONCURRENCY, Math.floor(n))
}

/** `KEY=VAL` pairs every warm-farm scan carries (`warm-oss-farm.sh scan --env <pair>`). */
export function scanEnvPairs(env = process.env) {
  return [`KOVO_DOCKER_VERIFY_CONCURRENCY=${verifyConcurrency(env)}`]
}

/** Concurrent scans per node so `total` scans split evenly (4 over 2 nodes -> 2 each). */
export function perNodeScanSlots(nodeCount, total = WARM_FARM_PARALLEL_SCANS) {
  return Math.max(1, Math.ceil(total / Math.max(1, Math.floor(nodeCount) || 1)))
}

/**
 * Topology lanes: each target goes to its home node when that node is a worker; an unpinned target (or one
 * whose home is not a worker) spills to the least-loaded worker (ties: worker order). One lane per worker
 * that ends up with targets; workers with nothing to run (e.g. an app-less node) get no lane.
 */
export function planTopologyLanes(targets, workers, topology) {
  const lanes = workers.map(worker => ({ worker, targets: [] }))
  const byWorker = new Map(lanes.map(l => [l.worker, l]))
  const spill = []
  for (const t of targets) {
    const home = byWorker.get(homeNodeFor(topology, t))
    if (home) home.targets.push(t)
    else spill.push(t)
  }
  for (const t of spill)
    lanes.reduce((a, b) => (b.targets.length < a.targets.length ? b : a)).targets.push(t)
  return lanes.filter(l => l.targets.length > 0)
}

/** The local machine's pool node (`KOVO_POOL_NODE`, else the hostname) when it is a topology node. */
export function localPoolNode(topology, env = process.env, host = hostname()) {
  const nodes = headlessNodes(topology)
  return [env.KOVO_POOL_NODE, host].find(n => n && nodes.includes(n)) ?? null
}

/** Live leases per node within the job kind's slot family. */
export function countSlotLeases(leases, jobKind) {
  const kinds = slotKinds(jobKind)
  const out = {}
  for (const l of leases ?? [])
    if (l?.node && kinds.includes(l.jobKind)) out[l.node] = (out[l.node] ?? 0) + 1
  return out
}

const leaseSpec = (jobKind, ttlMs) => {
  const prof = resolveProfile(jobKind)
  return {
    jobKind,
    pid: process.pid,
    caller: `warm-farm-placement:${jobKind}`,
    ttlMs,
    cores: prof.cores,
    ramGb: prof.ramGb,
    containers: prof.containers,
  }
}

/** Refusal for a probed node holding more resting warm containers than its topology cap (null = admitted / unknown). */
function standingCapRefusal(node, cap) {
  const standing = node?.standingWarmContainers
  if (!(cap > 0) || !Number.isFinite(standing) || standing <= cap) return null
  return { node: node.name, reason: 'standing_containers_over_cap', standing, cap }
}

/**
 * ONE locked reserve through the canonical pool-leases `transactPlacement`: open nodes = candidates under
 * `perNodeCap` (ledger leases vs `localActive`, whichever is larger); with `state` (a probePool result) the
 * open probed nodes minus any over its topology `maxStandingContainers` go through pool-scheduler `selectNode`
 * with ramping container reservations folded in; without `state` (an unprobed pinned node) the slot cap is
 * the only admission. `topology` defaults to the live warm-farm topology.
 * Returns `{ decision, lease }`; a ledger error propagates (callers fail the placement closed).
 */
export function reserveSlot({
  nodes,
  jobKind = DEFAULT_JOB_KIND,
  perNodeCap,
  ttlMs = leaseTtlMs(jobKind),
  state = null,
  localActive = {},
  topology = null,
  leaseOpts = {},
}) {
  const env = leaseOpts.env ?? process.env
  assertNoRemoteDockerHost(env)
  const caps = standingContainerCaps(topology ?? loadWarmFarmTopology({ env }))
  const now = leaseOpts.now ?? Date.now()
  const select = ({ inflightByNode, lastPlacedAt, leases }) => {
    const used = countSlotLeases(leases, jobKind)
    const open = nodes.filter(n => Math.max(used[n] ?? 0, localActive[n] ?? 0) < perNodeCap)
    if (open.length === 0) return { action: 'wait', reason: 'node_slots_full' }
    if (!state) return { action: 'place', node: open[0], host: open[0], unprobed: true }
    const probed = (state.nodes ?? []).filter(n => open.includes(n.name))
    const overCap = probed.map(n => standingCapRefusal(n, caps[n.name])).filter(Boolean)
    const admitted = probed.filter(n => !overCap.some(r => r.node === n.name))
    if (overCap.length > 0 && admitted.length === 0)
      return { action: 'wait', reason: 'standing_containers_over_cap', rejected: overCap }
    const pool = { nodes: withContainerReservations(admitted, leases, now) }
    const d = selectNode(pool, jobKind, inflightByNode, { lastPlacedAt })
    return overCap.length > 0 ? { ...d, rejected: [...overCap, ...(d.rejected ?? [])] } : d
  }
  const lease = () => leaseSpec(jobKind, ttlMs)
  const res = transactPlacement({ ...leaseOpts, now, jobKind, select, lease })
  return { decision: res.decision, lease: res.lease }
}

const sleep = ms => new Promise(r => setTimeout(r, ms))

/**
 * Poll `reserveSlot` until a node opens or `waitMs` passes. `probe()` (optional) returns a fresh probePool
 * state per attempt. Resolves `{ node, host, leaseId, jobKind, ttlMs }` or `{ node: null, reason }`.
 */
export async function acquireSlot({ probe, waitMs = 0, pollMs = PLACEMENT_POLL_MS, ...spec }) {
  const jobKind = spec.jobKind ?? DEFAULT_JOB_KIND
  const ttlMs = spec.ttlMs ?? leaseTtlMs(jobKind)
  const deadline = Date.now() + waitMs
  for (;;) {
    const state = probe ? await probe() : null
    const { decision: d, lease } = reserveSlot({ ...spec, jobKind, ttlMs, state })
    if (d?.action === 'place') {
      const node = d.node
      return { node, host: d.host ?? node, leaseId: lease?.id ?? null, jobKind, ttlMs }
    }
    if (Date.now() >= deadline) return { node: null, reason: d?.reason ?? 'pool_saturated' }
    await sleep(pollMs)
  }
}

/**
 * Heartbeat a slot's lease in place (`renewPlacementLease`: same id, fresh `expiresAt`, unchanged
 * startedAt / container reservation / placement order). A lease already pruned under us (TTL lapsed while
 * the event loop was blocked) is re-recorded on the same node, never left lease-less.
 */
export function renewSlotLease(slot, leaseOpts = {}) {
  if (!slot?.leaseId) return null
  if (renewPlacementLease(slot.leaseId, { ...leaseOpts, ttlMs: slot.ttlMs })) return slot.leaseId
  const select = () => ({
    action: 'place',
    node: slot.node,
    host: slot.host ?? slot.node,
    forced: true,
  })
  const res = transactPlacement({
    ...leaseOpts,
    select,
    lease: () => leaseSpec(slot.jobKind, slot.ttlMs),
  })
  if (!res.lease) return null
  slot.leaseId = res.lease.id
  return slot.leaseId
}

/**
 * Renew every TTL/3 until `stop()`. `stop()` clears the timer and releases the current lease; it is
 * idempotent. A failed renewal is reported through `onError` (the TTL still bounds the stale lease).
 */
export function startLeaseRenewal(slot, { leaseOpts = {}, intervalMs, onError } = {}) {
  const every = intervalMs ?? Math.max(1_000, Math.floor((slot?.ttlMs ?? 0) / 3))
  const report =
    onError ?? (e => process.stderr.write(`[warm-farm-placement] renew: ${e?.message}\n`))
  let timer = null
  if (slot?.leaseId) {
    timer = setInterval(() => {
      try {
        renewSlotLease(slot, leaseOpts)
      } catch (err) {
        report(err)
      }
    }, every)
    timer.unref?.()
  }
  let stopped = false
  return {
    stop() {
      if (stopped) return
      stopped = true
      if (timer) clearInterval(timer)
      try {
        if (slot?.leaseId) releasePlacementLease(slot.leaseId, leaseOpts)
      } catch (err) {
        report(err) // the lease TTL / dead-PID prune still bounds it; never mask the job's own result
      }
    },
  }
}

/** A `node --test` process (per-file child or `--test` execArgv): never SSH-probes the operator pool. */
const underTestRunner = env =>
  !!(env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT) ||
  process.execArgv.some(a => a === '--test' || a.startsWith('--test='))

/**
 * Default `holdFarmNodeSlot` probe: a fresh probePool of `target` (its pool-registry entry, else a bare headless
 * ssh entry; THIS machine's own node is probed locally), so standing-cap / headroom / container admission apply.
 * Hermetic under the test runner (same rule as the topology loader and pool-leases): tests inject `probe`.
 */
function farmNodeProbe(target, self, env) {
  if (underTestRunner(env)) return null
  const entry = loadPoolConfig({ env }).find(n => n.name === target) ?? {
    name: target,
    host: target,
    local: false,
    interactive: false,
  }
  const probed = target === self ? { ...entry, local: true } : entry
  return () => probePool({ nodes: [probed] })
}

/**
 * Hold a renewable `jobKind` slot on a warm-farm node: `node` (an ssh target), else THIS machine's topology
 * node. Off-topology targets run unleased (`slot: null`). Admission probes the node every attempt
 * (`farmNodeProbe` unless the caller injects `probe`). Resolves `{ held, slot, reason, release }`;
 * `release()` stops renewal and drops the lease (idempotent).
 */
export async function holdFarmNodeSlot({
  topology,
  node = null,
  env = process.env,
  jobKind = 'warm-farm',
  probe,
  ...rest
}) {
  const nodes = headlessNodes(topology)
  const self = localPoolNode(topology, env)
  const target = node ?? self
  if (!target || !nodes.includes(target)) return { held: true, slot: null, release() {} }
  const perNodeCap = perNodeScanSlots(nodes.length)
  const slot = await acquireSlot({
    nodes: [target],
    jobKind,
    perNodeCap,
    topology,
    ...rest,
    probe: probe ?? farmNodeProbe(target, self, env),
  })
  if (!slot.node) return { held: false, slot: null, reason: slot.reason, release() {} }
  const renewal = startLeaseRenewal(slot, { leaseOpts: rest.leaseOpts })
  return { held: true, slot, release: () => renewal.stop() }
}

/** `holdFarmNodeSlot`, run `fn(slot)`, always release. Resolves `{ placed, slot, value, reason }`; unplaced work never runs. */
export async function withFarmNodeLease(spec, fn) {
  const hold = await holdFarmNodeSlot(spec)
  if (!hold.held) return { placed: false, slot: null, reason: hold.reason }
  try {
    return { placed: true, slot: hold.slot, value: await fn(hold.slot) }
  } finally {
    hold.release()
  }
}

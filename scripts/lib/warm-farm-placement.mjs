/**
 * warm-farm-placement: topology-driven placement + renewable leases for every remote warm-farm scan,
 * replay, probe and KVM cert (scripts/lib/warm-farm-topology.mjs decides each app's home node).
 *
 *  - Verify cap: every warm-farm scan runs with `KOVO_DOCKER_VERIFY_CONCURRENCY` <= 4
 *    (`verifyConcurrency` / `scanEnvPairs`; an operator value above 4 is clamped, never raised).
 *  - Slots: `WARM_FARM_PARALLEL_SCANS` (4) concurrent scans split evenly across the headless nodes
 *    (`perNodeScanSlots`: 2 nodes -> 2 + 2). `reserveSlot` counts live ledger leases of the same slot
 *    family per node (pool-leases.json, cross-process) plus this process's own in-flight slots, and only
 *    then runs pool-scheduler `selectNode` (load + disk + container admission) over the open nodes.
 *  - Leases are renewable: `startLeaseRenewal` rotates the lease (fresh TTL, then drops the old id) every
 *    TTL/3; `withFarmNodeLease` acquires, renews, and always stops + releases in `finally`.
 * Zero dependencies beyond pool-scheduler / pool-leases.
 */
import { hostname } from 'node:os'
import { DEFAULT_JOB_KIND, leaseTtlMs, resolveProfile, selectNode } from '../pool-scheduler.mjs'
import { releasePlacementLease, transactPlacement } from './pool-leases.mjs'
import { assertNoRemoteDockerHost, headlessNodes, homeNodeFor } from './warm-farm-topology.mjs'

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
 * whose home is not a worker) spills to the least-loaded worker (ties: worker order). One lane per worker.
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
  return lanes
}

/** The local machine's pool node (`KOVO_POOL_NODE`, else the hostname) when it is a topology node. */
export function localPoolNode(topology, env = process.env, host = hostname()) {
  const nodes = headlessNodes(topology)
  return [env.KOVO_POOL_NODE, host].find(n => n && nodes.includes(n)) ?? null
}

/** Live leases per node within the job kind's slot family (minus one lease id being rotated). */
export function countSlotLeases(leases, jobKind, excludeId = null) {
  const kinds = slotKinds(jobKind)
  const out = {}
  for (const l of leases ?? [])
    if (l?.node && kinds.includes(l.jobKind) && l.id !== excludeId)
      out[l.node] = (out[l.node] ?? 0) + 1
  return out
}

const leaseSpec = (jobKind, ttlMs) => {
  const prof = resolveProfile(jobKind)
  return { jobKind, pid: process.pid, ttlMs, cores: prof.cores, ramGb: prof.ramGb }
}

/**
 * ONE locked reserve: open nodes = candidates under `perNodeCap` (ledger leases vs `localActive`, whichever
 * is larger), then `selectNode` over `state` (probePool result) when given, else the first open node.
 * Returns `{ decision, lease }`; a ledger error propagates (callers fail the placement closed).
 */
export function reserveSlot({
  nodes,
  jobKind = DEFAULT_JOB_KIND,
  perNodeCap,
  ttlMs = leaseTtlMs(jobKind),
  state = null,
  localActive = {},
  leaseOpts = {},
}) {
  assertNoRemoteDockerHost(leaseOpts.env ?? process.env)
  const select = ({ inflightByNode, lastPlacedAt, leases }) => {
    const used = countSlotLeases(leases, jobKind)
    const open = nodes.filter(n => Math.max(used[n] ?? 0, localActive[n] ?? 0) < perNodeCap)
    if (open.length === 0) return { action: 'wait', reason: 'node_slots_full' }
    if (!state) return { action: 'place', node: open[0], host: open[0] }
    const pool = { nodes: (state.nodes ?? []).filter(n => open.includes(n.name)) }
    return selectNode(pool, jobKind, inflightByNode, { lastPlacedAt })
  }
  const res = transactPlacement({ select, lease: () => leaseSpec(jobKind, ttlMs), ...leaseOpts })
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

/** Rotate a slot's lease: record a fresh-TTL lease on the same node, then drop the old one. */
export function renewSlotLease(slot, leaseOpts = {}) {
  if (!slot?.leaseId) return null
  const select = () => ({ action: 'place', node: slot.node })
  const lease = () => leaseSpec(slot.jobKind, slot.ttlMs)
  const res = transactPlacement({ select, lease, ...leaseOpts })
  if (!res.lease) return null
  releasePlacementLease(slot.leaseId, leaseOpts)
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

/**
 * Hold a renewable `jobKind` slot on a warm-farm node: `node` (an ssh target), else THIS machine's topology
 * node. Off-topology targets run unleased (`slot: null`). Resolves `{ held, slot, reason, release }`;
 * `release()` stops renewal and drops the lease (idempotent).
 */
export async function holdFarmNodeSlot({
  topology,
  node = null,
  env = process.env,
  jobKind = 'warm-farm',
  ...rest
}) {
  const nodes = headlessNodes(topology)
  const target = node ?? localPoolNode(topology, env)
  if (!target || !nodes.includes(target)) return { held: true, slot: null, release() {} }
  const perNodeCap = perNodeScanSlots(nodes.length)
  const slot = await acquireSlot({ nodes: [target], jobKind, perNodeCap, ...rest })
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

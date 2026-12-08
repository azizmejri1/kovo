/**
 * run-batch-leases: run-batch's handle on THE canonical placement ledger (scripts/lib/pool-leases.mjs).
 *
 * Every pool-mode launch is ONE pool-leases transaction: select over the probed nodes with every live
 * lease of every process folded in (inflight cost, pending container reservations, least-recently-placed
 * tie-break) and record the job's lease atomically, so concurrent run-batch / kovo-dispatch / pick /
 * pool-daemon callers never double-book a slot and no job is ever placed lease-less.
 *
 * Global POOL_FLOOR: when every eligible node is saturated, the progress-floor token is granted only if
 * NO live lease (of any process) holds one of the job's eligible nodes, decided inside the same locked
 * transaction, so N concurrent batches on an idle-but-saturated pool start exactly one job between them.
 *
 * Leases: owner = this process (`pid`), bound after spawn to the job's detached process group (`pgid`)
 * so a `--keep-running` job outliving run-batch keeps its reservation; renewed every ttl/3 while the
 * job runs (`renewPlacementLease`), released the moment it ends. A handle shares in-process release
 * wake-ups between the batches that use it (other processes re-probe on their poll interval). With the
 * file ledger disabled (KOVO_POOL_LEASES_OFF / node --test) a handle uses a pool-leases memory store.
 *
 * Zero dependencies.
 */

import {
  createMemoryLeaseStore,
  leasesDisabled,
  releasePlacementLease,
  renewPlacementLease,
  transactPlacement,
  withContainerReservations,
} from './pool-leases.mjs'
import { leaseTtlMs } from './pool-profiles.mjs'
import {
  CAPACITY_WAIT_REASONS,
  inflightWeight,
  resolveProfile,
  selectNode,
} from '../pool-scheduler.mjs'

/** Floor decision: `selectNode`'s capacity wait (CAPACITY_WAIT_REASONS) turned into a place on its best node. */
function floorDecision(decision, nodes) {
  const node = nodes.find(n => n.name === decision.bestNode)
  if (!node) return decision
  return {
    ...decision,
    action: 'place',
    node: node.name,
    local: !!node.local,
    ...(node.host ? { host: node.host } : {}),
    effectiveFreeRatio: decision.bestHeadroom,
    floor: true,
  }
}

/** Decision forced onto one node (REMOTE_FALLBACK_LOCAL / lost-lease re-record). */
function forcedDecision(node) {
  return {
    action: 'place',
    node: node.name,
    local: !!node.local,
    ...(node.host ? { host: node.host } : {}),
    forced: true,
  }
}

/**
 * Create a ledger handle. Concurrent `runBatch` calls sharing one handle (kovo-dispatch --dag) also share
 * release wake-ups. deps: { env, store, path, stderr, now }.
 */
export function createInflightLedger(deps = {}) {
  const env = deps.env ?? process.env
  const now = deps.now ?? (() => Date.now())
  // This process writes the ledger, so its own `--test` execArgv counts even for a copied env
  // (`--test-isolation=none` batches set no NODE_TEST_CONTEXT; never touch the operator ledger).
  const ledger = deps.store
    ? { store: deps.store }
    : deps.path
      ? { path: deps.path, env }
      : leasesDisabled(env, process.execArgv)
        ? { store: createMemoryLeaseStore() }
        : { env }
  /** job -> { leaseId, node, timer } for this handle's live leases. */
  const held = new Map()
  const waiters = new Set()

  const record = (job, { nodes = [], force }) => {
    const prof = resolveProfile(job.kind)
    const t = now()
    const res = transactPlacement({
      ...ledger,
      now: t,
      weight: inflightWeight,
      select: ({ inflightByNode, lastPlacedAt, leases }) => {
        if (force) return forcedDecision(force)
        const view = withContainerReservations(nodes, leases, t)
        const d = selectNode(view, job.kind, inflightByNode, { lastPlacedAt })
        if (d.action === 'place' || !CAPACITY_WAIT_REASONS.includes(d.reason)) return d
        const eligible = new Set(nodes.map(n => n.name))
        return leases.some(l => eligible.has(l.node)) ? d : floorDecision(d, nodes)
      },
      lease: () => ({
        jobKind: job.kind,
        pid: process.pid,
        caller: `run-batch:${job.name}`,
        ttlMs: leaseTtlMs(job.kind),
        cores: prof.cores,
        ramGb: prof.ramGb,
        containers: prof.containers,
      }),
    })
    if (res.lease) track(job, res.lease)
    return res
  }

  const track = (job, lease) => {
    const prev = held.get(job)
    if (prev) clearInterval(prev.timer)
    const node = {
      name: lease.node,
      local: lease.local,
      ...(lease.host ? { host: lease.host } : {}),
    }
    const entry = { leaseId: lease.id, node, pgid: prev?.pgid ?? null, timer: null }
    entry.timer = setInterval(
      () => heartbeat(job, entry),
      Math.max(1000, Math.floor(lease.ttlMs / 3)),
    )
    entry.timer.unref?.()
    held.set(job, entry)
  }

  const heartbeat = (job, entry) => {
    if (held.get(job) !== entry) return
    const stderr = deps.stderr ?? process.stderr
    let renewed
    try {
      renewed = renewPlacementLease(entry.leaseId, {
        ...ledger,
        now: now(),
        pgid: entry.pgid ?? undefined,
      })
    } catch (err) {
      // Lock/IO hiccup: the TTL is 3x this interval, so the next tick still renews in time.
      stderr.write(`[run-batch] POOL_LEASE renew failed job=${job.name} (${err?.message ?? err})\n`)
      return
    }
    if (renewed) return
    // Pruned under us (TTL lapsed while the event loop was blocked): re-record on the same node.
    stderr.write(
      `[run-batch] POOL_LEASE lost job=${job.name} node=${entry.node.name}; re-recording\n`,
    )
    record(job, { force: entry.node })
    if (entry.pgid) bind(job, entry.pgid)
  }

  const bind = (job, pgid) => {
    const entry = held.get(job)
    if (!entry || !(Number.isInteger(pgid) && pgid > 1)) return
    entry.pgid = pgid
    renewPlacementLease(entry.leaseId, { ...ledger, now: now(), pgid })
  }

  return {
    /**
     * Select + lease one job in one transaction. `nodes`: the job's probed eligible nodes; `force`: a
     * registry node to lease unconditionally. Returns { decision, lease, activeLeases } (decision.floor marks the global progress-floor token).
     */
    place(job, { nodes = [], force } = {}) {
      return record(job, { nodes, force })
    },
    /** Bind the spawned job's detached process group to its lease (liveness beyond run-batch's PID). */
    bind,
    /** Release the job's lease (idempotent) and wake every batch waiting on this handle. */
    remove(job) {
      const entry = held.get(job)
      if (!entry) return
      held.delete(job)
      clearInterval(entry.timer)
      releasePlacementLease(entry.leaseId, { ...ledger, now: now() })
      for (const w of [...waiters]) w()
    },
    /**
     * Stop heartbeating a job left running past the batch (`--keep-running`) WITHOUT releasing: its lease
     * stays bound to the job's process group and is pruned once that group exits or the TTL lapses.
     */
    detach(job) {
      const entry = held.get(job)
      if (!entry) return
      held.delete(job)
      clearInterval(entry.timer)
    },
    entries() {
      return [...held.keys()]
    },
    get size() {
      return held.size
    },
    onRelease(fn) {
      waiters.add(fn)
      return () => waiters.delete(fn)
    },
  }
}

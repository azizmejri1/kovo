/**
 * W3-C — Instance-owned `AssignmentLedger`.
 *
 * Leases `AssignmentPlan`s to runners and records their terminal `AssignmentOutcome`s:
 *  - duplicate-lease protection: an id that is already active OR already settled cannot be leased;
 *  - optional per-run active-lease concurrency cap (`maxConcurrentPerRun`);
 *  - idempotent `settle()` (first terminal outcome wins) that frees the active slot immediately;
 *  - idempotent `ManagedLease.release()` that frees the slot without touching a settled outcome;
 *  - `releaseRun(runId)` / `bindRunScope(scope)` reclaim every per-run record on run disposal.
 *
 * All state lives inside the ledger instance (no module-level mutable state), so one ledger per
 * owner is reclaimed with its owner and per-run records are reclaimed by `releaseRun`.
 */
import type { AssignmentLedger, Lease, RunScope } from '../spi.ts'
import type { AssignmentOutcome, AssignmentPlan } from '../state/types.ts'

export interface ManagedLease extends Lease {
  readonly leaseId: string
  readonly assignmentId: string
  readonly runId: string
  readonly acquiredAt: number
  readonly expiresAt?: number
  /** Idempotent: frees the active slot iff this lease still holds it; never overwrites a settlement. */
  release(): void
}

export interface AssignmentLedgerOptions {
  /** Per-run active-lease cap. Finite `>= 1` caps concurrency; `<= 0` rejects every lease. */
  readonly maxConcurrentPerRun?: number
  /** Clock used for `acquiredAt` / `expiresAt` (default `Date.now`). */
  readonly clock?: () => number
  /** When provided, `expiresAt = acquiredAt + leaseTtlMs`. */
  readonly leaseTtlMs?: number
}

export interface AssignmentLedgerSnapshot {
  readonly runId: string
  readonly inFlight: readonly string[]
  readonly settled: Readonly<Record<string, AssignmentOutcome>>
  readonly activeCount: number
  readonly settledCount: number
}

export interface ManagedAssignmentLedger extends AssignmentLedger {
  lease(plan: AssignmentPlan): ManagedLease | null
  settle(id: string, outcome: AssignmentOutcome): void
  inFlight(runId: string): readonly string[]
  snapshot(runId: string): AssignmentLedgerSnapshot
  /** Releases every active lease of `runId` and drops its settled records; returns leases released. */
  releaseRun(runId: string): number
  /** Calls `releaseRun(scope.runId)` when `scope` disposes (immediately if already disposed). */
  bindRunScope(scope: RunScope): void
}

interface ActiveEntry {
  readonly leaseId: string
  readonly runId: string
}

interface SettledEntry {
  readonly runId: string | undefined
  readonly outcome: AssignmentOutcome
}

function resolveConcurrencyCap(raw: number | undefined): number {
  if (raw === undefined || Number.isNaN(raw)) return Number.POSITIVE_INFINITY
  if (raw <= 0) return 0
  return Number.isFinite(raw) ? Math.floor(raw) : Number.POSITIVE_INFINITY
}

function resolveLeaseTtl(raw: number | undefined): number | undefined {
  return raw !== undefined && Number.isFinite(raw) && raw >= 0 ? raw : undefined
}

class InstanceAssignmentLedger implements ManagedAssignmentLedger {
  private readonly active = new Map<string, ActiveEntry>()
  private readonly activeByRun = new Map<string, Set<string>>()
  private readonly settled = new Map<string, SettledEntry>()
  private readonly settledByRun = new Map<string, Set<string>>()
  private readonly boundScopes = new WeakSet<RunScope>()
  private readonly cap: number
  private readonly clock: () => number
  private readonly leaseTtlMs: number | undefined
  private leaseSeq = 0

  constructor(opts: AssignmentLedgerOptions) {
    this.cap = resolveConcurrencyCap(opts.maxConcurrentPerRun)
    this.clock = opts.clock ?? Date.now
    this.leaseTtlMs = resolveLeaseTtl(opts.leaseTtlMs)
  }

  lease(plan: AssignmentPlan): ManagedLease | null {
    if (this.active.has(plan.id) || this.settled.has(plan.id)) return null
    if ((this.activeByRun.get(plan.runId)?.size ?? 0) >= this.cap) return null
    this.leaseSeq += 1
    const leaseId = `lease:${plan.runId}:${plan.id}:${this.leaseSeq}`
    this.active.set(plan.id, { leaseId, runId: plan.runId })
    let runSet = this.activeByRun.get(plan.runId)
    if (!runSet) {
      runSet = new Set()
      this.activeByRun.set(plan.runId, runSet)
    }
    runSet.add(plan.id)
    const acquiredAt = this.clock()
    const assignmentId = plan.id
    const runId = plan.runId
    const release = (): void => { this.releaseIfHolder(assignmentId, leaseId) }
    const lease: ManagedLease = this.leaseTtlMs === undefined
      ? { leaseId, assignmentId, runId, acquiredAt, release }
      : { leaseId, assignmentId, runId, acquiredAt, expiresAt: acquiredAt + this.leaseTtlMs, release }
    return Object.freeze(lease)
  }

  settle(id: string, outcome: AssignmentOutcome): void {
    if (this.settled.has(id)) return
    const runId = this.active.get(id)?.runId
    this.settled.set(id, { runId, outcome })
    if (runId !== undefined) {
      let runSet = this.settledByRun.get(runId)
      if (!runSet) {
        runSet = new Set()
        this.settledByRun.set(runId, runSet)
      }
      runSet.add(id)
    }
    this.dropActive(id)
  }

  inFlight(runId: string): readonly string[] {
    return Object.freeze([...(this.activeByRun.get(runId) ?? [])])
  }

  snapshot(runId: string): AssignmentLedgerSnapshot {
    const inFlight = this.inFlight(runId)
    const settled: Record<string, AssignmentOutcome> = {}
    for (const id of this.settledByRun.get(runId) ?? []) {
      const entry = this.settled.get(id)
      if (entry) settled[id] = entry.outcome
    }
    return Object.freeze({
      runId,
      inFlight,
      settled: Object.freeze(settled),
      activeCount: inFlight.length,
      settledCount: Object.keys(settled).length,
    })
  }

  releaseRun(runId: string): number {
    const runSet = this.activeByRun.get(runId)
    let released = 0
    if (runSet) {
      for (const id of [...runSet]) {
        this.active.delete(id)
        released += 1
      }
      runSet.clear()
      this.activeByRun.delete(runId)
    }
    const settledSet = this.settledByRun.get(runId)
    if (settledSet) {
      for (const id of settledSet) this.settled.delete(id)
      settledSet.clear()
      this.settledByRun.delete(runId)
    }
    return released
  }

  bindRunScope(scope: RunScope): void {
    if (scope.disposed) {
      this.releaseRun(scope.runId)
      return
    }
    if (this.boundScopes.has(scope)) return
    this.boundScopes.add(scope)
    scope.registerDisposer('assignment-ledger:release-run', () => { this.releaseRun(scope.runId) })
  }

  private releaseIfHolder(assignmentId: string, leaseId: string): void {
    if (this.active.get(assignmentId)?.leaseId !== leaseId) return
    this.dropActive(assignmentId)
  }

  private dropActive(id: string): void {
    const entry = this.active.get(id)
    if (!entry) return
    this.active.delete(id)
    const runSet = this.activeByRun.get(entry.runId)
    if (!runSet) return
    runSet.delete(id)
    if (runSet.size === 0) this.activeByRun.delete(entry.runId)
  }
}

/** Creates an instance-owned assignment ledger (see module doc for lease/settle semantics). */
export function createAssignmentLedger(opts: AssignmentLedgerOptions = {}): ManagedAssignmentLedger {
  return new InstanceAssignmentLedger(opts)
}

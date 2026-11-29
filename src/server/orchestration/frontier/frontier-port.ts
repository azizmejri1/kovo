/**
 * W3-B — `FrontierPort` implementation with Universal Precision Primitive 2 (root-violation edge
 * closure).
 *
 *  - `preview()` is pure: it rejects proposals that are already committed or duplicated within the
 *    batch (`duplicate`), currently in flight (`in_flight`), on a closed root-violation edge
 *    (`closed_root_edge`, also recorded in `closedByRootEdge` with the primary finding id), or past
 *    the `maxAccepted` cap (`budget_cap`). It never mutates instance state.
 *  - `commit()` is optimistic: it refuses (`stale: true`) unless both the caller's expected revision
 *    and the preview's revision match the current revision. A successful commit bumps the revision.
 *  - `closeRootViolationEdge()` closes an edge (normalized key) once its primary finding is
 *    confirmed. The first primary finding id wins; re-closing is a no-op. Closing a NEW edge bumps
 *    the revision so any preview taken before the closure is stale and must be re-previewed — a
 *    lateral-spray proposal on the closed edge can never sneak through a pre-closure preview.
 *
 * All state is instance-owned (one port per run/board); there is no module-level mutable state.
 */
import type {
  FrontierCommitResult,
  FrontierPort,
  FrontierPreview,
  FrontierRejection,
  FrontierRootEdgeClosure,
  StepProposal,
} from '../spi.ts'

/** `FrontierRootEdgeClosure` enriched with the primary finding that closed the edge. */
export interface FrontierRootEdgeClosureRecord extends FrontierRootEdgeClosure {
  readonly reason: 'root_violation_edge_closed'
  readonly primaryFindingId: string
}

export interface FrontierPortOptions {
  /** Starting frontier revision (default `0`). */
  readonly initialRevision?: number
  /** Maximum proposals a single preview may accept (default: unbounded). */
  readonly maxAccepted?: number
  /** Step ids already in flight when the port is created. */
  readonly inFlightIds?: Iterable<string>
  /** Live read-only view of in-flight step ids owned by the host (unioned with `markInFlight`). */
  readonly getInFlightIds?: () => Iterable<string>
}

/**
 * Deterministic root-violation edge key normalization: trim, collapse internal whitespace runs to a
 * single space, lowercase. Returns `''` for blank / non-string keys (callers treat `''` as "no edge").
 */
export function normalizeRootViolationEdgeKey(edgeKey: string): string {
  if (typeof edgeKey !== 'string') return ''
  return edgeKey.trim().replace(/\s+/g, ' ').toLowerCase()
}

function normalizeMaxAccepted(value: number | undefined): number {
  if (value === undefined || Number.isNaN(value)) return Number.POSITIVE_INFINITY
  return Math.max(0, Math.floor(value))
}

export class DefaultFrontierPort implements FrontierPort {
  private revision: number
  private readonly maxAccepted: number
  private readonly committedIds = new Set<string>()
  private readonly inFlightIds = new Set<string>()
  private readonly closedEdges = new Map<string, string>()
  private readonly getHostInFlightIds: (() => Iterable<string>) | undefined

  constructor(opts: FrontierPortOptions = {}) {
    const initial = opts.initialRevision ?? 0
    this.revision = Number.isFinite(initial) ? Math.floor(initial) : 0
    this.maxAccepted = normalizeMaxAccepted(opts.maxAccepted)
    for (const id of opts.inFlightIds ?? []) this.inFlightIds.add(id)
    this.getHostInFlightIds = opts.getInFlightIds
  }

  getRevision(): number {
    return this.revision
  }

  /** Snapshot of closed edges (`normalizedEdgeKey -> primaryFindingId`), sorted by edge key. */
  getClosedRootViolationEdges(): ReadonlyArray<readonly [edgeKey: string, primaryFindingId: string]> {
    return Object.freeze([...this.closedEdges.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(e => Object.freeze(e)))
  }

  isRootViolationEdgeClosed(edgeKey: string): boolean {
    const key = normalizeRootViolationEdgeKey(edgeKey)
    return key !== '' && this.closedEdges.has(key)
  }

  isCommitted(proposalId: string): boolean {
    return this.committedIds.has(proposalId)
  }

  markInFlight(stepId: string): void {
    this.inFlightIds.add(stepId)
  }

  clearInFlight(stepId: string): void {
    this.inFlightIds.delete(stepId)
  }

  private currentInFlight(): ReadonlySet<string> {
    if (!this.getHostInFlightIds) return this.inFlightIds
    const union = new Set(this.inFlightIds)
    for (const id of this.getHostInFlightIds()) union.add(id)
    return union
  }

  preview(proposals: readonly StepProposal[]): FrontierPreview {
    const inFlight = this.currentInFlight()
    const seen = new Set<string>()
    const accepted: StepProposal[] = []
    const rejected: FrontierRejection[] = []
    const closedByRootEdge: FrontierRootEdgeClosureRecord[] = []
    for (const p of proposals) {
      const duplicate = this.committedIds.has(p.id) || seen.has(p.id)
      seen.add(p.id)
      if (duplicate) {
        rejected.push(Object.freeze({ proposalId: p.id, reason: 'duplicate' }))
        continue
      }
      if (inFlight.has(p.id)) {
        rejected.push(Object.freeze({ proposalId: p.id, reason: 'in_flight' }))
        continue
      }
      const edge = p.rootViolationKey !== undefined ? normalizeRootViolationEdgeKey(p.rootViolationKey) : ''
      const primaryFindingId = edge !== '' ? this.closedEdges.get(edge) : undefined
      if (primaryFindingId !== undefined && p.rootViolationKey !== undefined) {
        const rootViolationKey = p.rootViolationKey
        closedByRootEdge.push(Object.freeze({ proposalId: p.id, rootViolationKey, reason: 'root_violation_edge_closed', primaryFindingId }))
        rejected.push(Object.freeze({ proposalId: p.id, reason: 'closed_root_edge', rootViolationKey }))
        continue
      }
      if (accepted.length >= this.maxAccepted) {
        rejected.push(Object.freeze({ proposalId: p.id, reason: 'budget_cap' }))
        continue
      }
      accepted.push(p)
    }
    return Object.freeze({
      revision: this.revision,
      accepted: Object.freeze(accepted),
      rejected: Object.freeze(rejected),
      closedByRootEdge: Object.freeze(closedByRootEdge),
      counts: Object.freeze({
        proposed: proposals.length,
        accepted: accepted.length,
        rejected: rejected.length,
        closedByRootEdge: closedByRootEdge.length,
      }),
    })
  }

  commit(preview: FrontierPreview, expectedRevision: number): FrontierCommitResult {
    if (expectedRevision !== this.revision || preview.revision !== this.revision) {
      return Object.freeze({ committed: Object.freeze([]), stale: true })
    }
    const committed: string[] = []
    for (const p of preview.accepted) {
      if (this.committedIds.has(p.id)) continue
      this.committedIds.add(p.id)
      committed.push(p.id)
    }
    this.revision += 1
    return Object.freeze({ committed: Object.freeze(committed), stale: false })
  }

  /**
   * Close a root-violation edge. Idempotent: the first `primaryFindingId` for an edge is preserved and
   * re-closing an already-closed edge neither overwrites it nor bumps the revision. Blank keys are
   * ignored. Closing a new edge bumps the revision (pre-closure previews become stale).
   */
  closeRootViolationEdge(edgeKey: string, primaryFindingId: string): void {
    const key = normalizeRootViolationEdgeKey(edgeKey)
    if (key === '' || this.closedEdges.has(key)) return
    this.closedEdges.set(key, primaryFindingId)
    this.revision += 1
  }
}

export function createFrontierPort(opts: FrontierPortOptions = {}): DefaultFrontierPort {
  return new DefaultFrontierPort(opts)
}

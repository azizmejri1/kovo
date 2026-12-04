/**
 * FrontierLedger: mass-conserving accounting for every discovered frontier item (Council 7).
 *
 * Every item the engine discovers (an operation, route, or lead) is keyed by
 * `lane x protocol x source` and sits in exactly ONE bucket at all times:
 *
 *   queued -> inFlight -> resolved (probed -> verdicted -> confirmed)
 *   queued -> physicallyTruncated[guardId]   (spilled by a named physical guard, see `boundedTake`)
 *   queued -> droppedByArbitraryCap[capId]   (legacy count caps; telemetry drives this to 0)
 *
 * Conservation law (checked per cell and in aggregate by `assertConservation()`):
 *
 *   discovered === queued + inFlight + resolved + physicallyTruncated + droppedByArbitraryCap
 *
 * Once every legacy count cap is retired (`scripts/check-no-arbitrary-caps.ts` ratchets them down),
 * the last term is 0 and the law reduces to `discovered === queued + inFlight + resolved + physicallyTruncated`.
 * Nothing leaves the frontier silently: an item can only exit the queue by being dispatched, or by being
 * truncated with an attributable guard ID that surfaces in `getCoverageSnapshot()`.
 *
 * The ledger is order-independent: the snapshot depends only on each item's final state, never on the
 * interleaving of events across items (permutation invariance), and resolution counts never decrease
 * under forward transitions (coverage monotonicity). Illegal transitions throw instead of being ignored.
 */

export type FrontierState = 'queued' | 'inFlight' | 'probed' | 'verdicted' | 'confirmed' | 'truncated' | 'dropped'

export interface FrontierItemKey {
  readonly lane: string
  readonly protocol: string
  readonly source: string
}

export interface FrontierCellCounts {
  discovered: number
  queued: number
  inFlight: number
  /** Cumulative: items that finished probing (includes verdicted and confirmed). */
  probed: number
  /** Cumulative: items with a verdict (includes confirmed). */
  verdicted: number
  confirmed: number
  physicallyTruncated: number
  droppedByArbitraryCap: number
}

export interface FrontierCell extends FrontierItemKey, FrontierCellCounts {}

export interface FrontierCoverageRatios {
  /** Dispatched at least once and not returned to the queue: (inFlight + resolved) / discovered. */
  auditedPct: number
  /** resolved / discovered. */
  probedPct: number
  /** verdicted / discovered. */
  verifiedPct: number
}

export interface FrontierProtocolCoverage extends FrontierCellCounts, FrontierCoverageRatios {}

export interface FrontierUnreachedCell extends FrontierItemKey {
  /** queued + physicallyTruncated + droppedByArbitraryCap: discovered items never dispatched. */
  unreached: number
}

export type FrontierStopReason =
  | 'frontier_exhausted'
  | 'budget_exhausted'
  | 'deadline'
  | 'cancelled'
  | 'error'

export interface FrontierCoverageSnapshot extends FrontierCoverageRatios {
  discoveredTotal: number
  totals: FrontierCellCounts
  byProtocol: Record<string, FrontierProtocolCoverage>
  /** Physical truncation per guard ID (bounded by bytes/ms/requests, never by item count). */
  physicallyTruncatedByGuard: Record<string, number>
  /** Total items dropped by legacy count caps; the target value is 0. */
  droppedByArbitraryCap: number
  droppedByArbitraryCapById: Record<string, number>
  /** Explicit stop reason, else `frontier_exhausted` when nothing is queued or in flight, else null (running). */
  stopReason: FrontierStopReason | null
  /** Cells with the most never-dispatched items, largest first (rendering bound: `topUnreachedLimit`). */
  topUnreached: FrontierUnreachedCell[]
}

export interface CoverageSnapshotOptions {
  /** How many `topUnreached` cells to render (default 10; render-only, the ledger itself is unbounded). */
  topUnreachedLimit?: number
}

/** Physical guard / cap identifiers: `UPPER_SNAKE` or dotted/kebab lower-case names, no whitespace. */
const FRONTIER_GUARD_ID_RE = /^[A-Za-z][A-Za-z0-9_.:-]*$/

export class FrontierConservationError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'FrontierConservationError'
  }
}

interface ItemRecord {
  readonly cell: string
  state: FrontierState
  guardId?: string
}

const RESOLVED_STATES: ReadonlySet<FrontierState> = new Set(['probed', 'verdicted', 'confirmed'])
const CELL_SEP = '\u0000'

function emptyCounts(): FrontierCellCounts {
  return { discovered: 0, queued: 0, inFlight: 0, probed: 0, verdicted: 0, confirmed: 0, physicallyTruncated: 0, droppedByArbitraryCap: 0 }
}

function assertGuardId(guardId: string, what: string): void {
  if (typeof guardId !== 'string' || !FRONTIER_GUARD_ID_RE.test(guardId)) {
    throw new FrontierConservationError(`${what} must match ${FRONTIER_GUARD_ID_RE} (got ${JSON.stringify(guardId)})`)
  }
}

function pct(part: number, whole: number): number {
  return whole === 0 ? 0 : Math.round((part / whole) * 10_000) / 100
}

function ratios(c: FrontierCellCounts): FrontierCoverageRatios {
  return { auditedPct: pct(c.inFlight + c.probed, c.discovered), probedPct: pct(c.probed, c.discovered), verifiedPct: pct(c.verdicted, c.discovered) }
}

function addCounts(into: FrontierCellCounts, from: FrontierCellCounts): void {
  for (const k of Object.keys(into) as (keyof FrontierCellCounts)[]) into[k] += from[k]
}

function sortedRecord<V>(entries: Iterable<[string, V]>): Record<string, V> {
  return Object.fromEntries([...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}

export class FrontierLedger {
  private readonly items = new Map<string, ItemRecord>()
  private readonly cells = new Map<string, FrontierCellCounts>()
  private readonly cellKeys = new Map<string, FrontierItemKey>()
  private readonly truncatedByGuard = new Map<string, number>()
  private readonly droppedByCap = new Map<string, number>()
  private explicitStop: FrontierStopReason | null = null

  /** Records a discovered item (queued). Re-discovering a known id is an idempotent no-op; a key change throws. */
  discover(id: string, key: FrontierItemKey): boolean {
    const cell = this.cellOf(key)
    const existing = this.items.get(id)
    if (existing) {
      if (existing.cell !== cell) {
        throw new FrontierConservationError(`frontier item ${JSON.stringify(id)} rediscovered under a different lane/protocol/source`)
      }
      return false
    }
    this.items.set(id, { cell, state: 'queued' })
    const counts = this.counts(cell)
    counts.discovered += 1
    counts.queued += 1
    return true
  }

  /** queued -> inFlight. */
  dispatch(id: string): void {
    this.move(id, ['queued'], 'inFlight')
  }

  /** inFlight -> queued (worker lost / lease expired). */
  requeue(id: string): void {
    this.move(id, ['inFlight'], 'queued')
  }

  /** inFlight -> probed. */
  recordProbe(id: string): void {
    this.move(id, ['inFlight'], 'probed')
  }

  /** inFlight|probed -> verdicted|confirmed (a verdict implies the probe finished). */
  recordVerdict(id: string, verdict: { confirmed: boolean }): void {
    this.move(id, ['inFlight', 'probed'], verdict.confirmed ? 'confirmed' : 'verdicted')
  }

  /** queued -> physicallyTruncated[guardId]: spilled by a physical (bytes/ms/requests) guard. */
  truncate(id: string, guardId: string): void {
    assertGuardId(guardId, 'physical guardId')
    this.move(id, ['queued'], 'truncated', guardId)
  }

  /** queued -> droppedByArbitraryCap[capId]: legacy count cap, kept visible until it is retired. */
  dropByArbitraryCap(id: string, capId: string): void {
    assertGuardId(capId, 'arbitrary capId')
    this.move(id, ['queued'], 'dropped', capId)
  }

  /** `spill` callback for `boundedTake` that records every spilled item as physically truncated. */
  spillTo<T>(guardId: string, idOf: (item: T) => string): (tail: readonly T[]) => void {
    assertGuardId(guardId, 'physical guardId')
    return tail => {
      for (const item of tail) this.truncate(idOf(item), guardId)
    }
  }

  stop(reason: FrontierStopReason): void {
    this.explicitStop = reason
  }

  stateOf(id: string): FrontierState | undefined {
    return this.items.get(id)?.state
  }

  get size(): number {
    return this.items.size
  }

  /** Per-cell counts, sorted by lane, protocol, source. */
  getCells(): FrontierCell[] {
    return [...this.cells.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([cell, counts]) => ({ ...this.cellKeys.get(cell)!, ...counts }))
  }

  totals(): FrontierCellCounts {
    const out = emptyCounts()
    for (const c of this.cells.values()) addCounts(out, c)
    return out
  }

  /**
   * Throws `FrontierConservationError` unless, per cell and in aggregate,
   * `discovered === queued + inFlight + resolved + physicallyTruncated + droppedByArbitraryCap`,
   * the funnel is nested (`confirmed <= verdicted <= probed`), the incremental counters match a recount
   * of the per-item states, and the per-guard truncation map sums to the truncation counter.
   */
  assertConservation(): void {
    const recount = new Map<string, FrontierCellCounts>()
    const guardRecount = new Map<string, number>()
    const capRecount = new Map<string, number>()
    for (const rec of this.items.values()) {
      let c = recount.get(rec.cell)
      if (!c) recount.set(rec.cell, (c = emptyCounts()))
      c.discovered += 1
      switch (rec.state) {
        case 'queued': c.queued += 1; break
        case 'inFlight': c.inFlight += 1; break
        case 'confirmed': c.confirmed += 1; c.verdicted += 1; c.probed += 1; break
        case 'verdicted': c.verdicted += 1; c.probed += 1; break
        case 'probed': c.probed += 1; break
        case 'truncated': c.physicallyTruncated += 1; guardRecount.set(rec.guardId!, (guardRecount.get(rec.guardId!) ?? 0) + 1); break
        case 'dropped': c.droppedByArbitraryCap += 1; capRecount.set(rec.guardId!, (capRecount.get(rec.guardId!) ?? 0) + 1); break
      }
    }
    const problems: string[] = []
    const check = (label: string, c: FrontierCellCounts): void => {
      const accounted = c.queued + c.inFlight + c.probed + c.physicallyTruncated + c.droppedByArbitraryCap
      if (c.discovered !== accounted) {
        problems.push(`${label}: discovered ${c.discovered} !== queued ${c.queued} + inFlight ${c.inFlight} + resolved ${c.probed} + physicallyTruncated ${c.physicallyTruncated} + droppedByArbitraryCap ${c.droppedByArbitraryCap} (= ${accounted})`)
      }
      if (!(c.confirmed <= c.verdicted && c.verdicted <= c.probed)) {
        problems.push(`${label}: funnel not nested (confirmed ${c.confirmed}, verdicted ${c.verdicted}, probed ${c.probed})`)
      }
      for (const v of Object.values(c)) if (!Number.isSafeInteger(v) || v < 0) problems.push(`${label}: negative or non-integer count`)
    }
    const cellNames = new Set([...this.cells.keys(), ...recount.keys()])
    for (const cell of cellNames) {
      const label = this.cellLabel(cell)
      const c = this.cells.get(cell) ?? emptyCounts()
      const r = recount.get(cell) ?? emptyCounts()
      check(label, c)
      for (const k of Object.keys(r) as (keyof FrontierCellCounts)[]) {
        if (c[k] !== r[k]) problems.push(`${label}: counter ${k}=${c[k]} drifted from item recount ${r[k]}`)
      }
    }
    const totals = this.totals()
    check('total', totals)
    const mapDrift = (name: string, live: Map<string, number>, re: Map<string, number>, total: number): void => {
      const sum = [...live.values()].reduce((a, b) => a + b, 0)
      if (sum !== total) problems.push(`${name} sums to ${sum}, expected ${total}`)
      for (const id of new Set([...live.keys(), ...re.keys()])) {
        if ((live.get(id) ?? 0) !== (re.get(id) ?? 0)) problems.push(`${name}[${id}]=${live.get(id) ?? 0} drifted from item recount ${re.get(id) ?? 0}`)
      }
    }
    mapDrift('physicallyTruncatedByGuard', this.truncatedByGuard, guardRecount, totals.physicallyTruncated)
    mapDrift('droppedByArbitraryCapById', this.droppedByCap, capRecount, totals.droppedByArbitraryCap)
    if (problems.length > 0) {
      throw new FrontierConservationError(`frontier conservation violated (${problems.length} issue(s)):\n  ${problems.join('\n  ')}`)
    }
  }

  getCoverageSnapshot(options: CoverageSnapshotOptions = {}): FrontierCoverageSnapshot {
    const totals = this.totals()
    const byProtocol = new Map<string, FrontierCellCounts>()
    const unreached: FrontierUnreachedCell[] = []
    for (const [cell, counts] of this.cells) {
      const key = this.cellKeys.get(cell)!
      let p = byProtocol.get(key.protocol)
      if (!p) byProtocol.set(key.protocol, (p = emptyCounts()))
      addCounts(p, counts)
      const n = counts.queued + counts.physicallyTruncated + counts.droppedByArbitraryCap
      if (n > 0) unreached.push({ lane: key.lane, protocol: key.protocol, source: key.source, unreached: n })
    }
    unreached.sort((a, b) => b.unreached - a.unreached || this.cellOf(a).localeCompare(this.cellOf(b)))
    const limit = Math.max(0, Math.floor(options.topUnreachedLimit ?? 10))
    let stopReason = this.explicitStop
    if (stopReason === null && totals.discovered > 0 && totals.queued === 0 && totals.inFlight === 0) stopReason = 'frontier_exhausted'
    return {
      discoveredTotal: totals.discovered,
      ...ratios(totals),
      totals,
      byProtocol: sortedRecord([...byProtocol].map(([proto, c]) => [proto, { ...c, ...ratios(c) }])),
      physicallyTruncatedByGuard: sortedRecord(this.truncatedByGuard),
      droppedByArbitraryCap: totals.droppedByArbitraryCap,
      droppedByArbitraryCapById: sortedRecord(this.droppedByCap),
      stopReason,
      // kovo-cap: render:top-unreached rendering window; full per-cell counts stay in getCells()
      topUnreached: unreached.slice(0, limit),
    }
  }

  private cellOf(key: FrontierItemKey): string {
    for (const part of [key.lane, key.protocol, key.source]) {
      if (typeof part !== 'string' || part.length === 0 || part.includes(CELL_SEP)) {
        throw new FrontierConservationError(`frontier key parts must be non-empty strings (got ${JSON.stringify(key)})`)
      }
    }
    const cell = `${key.lane}${CELL_SEP}${key.protocol}${CELL_SEP}${key.source}`
    if (!this.cellKeys.has(cell)) this.cellKeys.set(cell, { lane: key.lane, protocol: key.protocol, source: key.source })
    return cell
  }

  private cellLabel(cell: string): string {
    return cell.split(CELL_SEP).join(' x ')
  }

  private counts(cell: string): FrontierCellCounts {
    let c = this.cells.get(cell)
    if (!c) this.cells.set(cell, (c = emptyCounts()))
    return c
  }

  private move(id: string, from: readonly FrontierState[], to: FrontierState, guardId?: string): void {
    const rec = this.items.get(id)
    if (!rec) throw new FrontierConservationError(`frontier item ${JSON.stringify(id)} was never discovered (${to})`)
    if (!from.includes(rec.state)) {
      throw new FrontierConservationError(`illegal frontier transition for ${JSON.stringify(id)}: ${rec.state} -> ${to} (allowed from ${from.join('|')})`)
    }
    const c = this.counts(rec.cell)
    // Leave the current bucket (resolution counters are cumulative and only grow).
    if (rec.state === 'queued') c.queued -= 1
    else if (rec.state === 'inFlight') c.inFlight -= 1
    else if (rec.state === 'probed' && to !== 'probed') c.probed -= 1 // re-added below: verdicts imply probed
    // Enter the next bucket.
    switch (to) {
      case 'queued': c.queued += 1; break
      case 'inFlight': c.inFlight += 1; break
      case 'probed': c.probed += 1; break
      case 'verdicted': c.probed += 1; c.verdicted += 1; break
      case 'confirmed': c.probed += 1; c.verdicted += 1; c.confirmed += 1; break
      case 'truncated': c.physicallyTruncated += 1; this.truncatedByGuard.set(guardId!, (this.truncatedByGuard.get(guardId!) ?? 0) + 1); break
      case 'dropped': c.droppedByArbitraryCap += 1; this.droppedByCap.set(guardId!, (this.droppedByCap.get(guardId!) ?? 0) + 1); break
    }
    rec.state = to
    if (guardId !== undefined) rec.guardId = guardId
  }
}

export interface BoundedTakeOptions<T> {
  /** Physical guard that bounds this draw (surfaces in `physicallyTruncatedByGuard`). */
  guardId: string
  /** Physical byte budget for the taken prefix; omitted = unbounded (every item is taken). */
  maxBytes?: number
  /** Receives the untaken tail (never called with an empty tail). Spilled items must be accounted, not dropped. */
  spill: (tail: readonly T[], info: { guardId: string; takenBytes: number; maxBytes: number }) => void
  /** Byte size of one item (default: UTF-8 length of its JSON encoding). */
  sizeOf?: (item: T) => number
}

const utf8 = new TextEncoder()

function defaultSizeOf(item: unknown): number {
  if (typeof item === 'string') return utf8.encode(item).length
  const json = JSON.stringify(item)
  return json === undefined ? 0 : utf8.encode(json).length
}

/**
 * Physical-bounded draw: takes the longest in-order prefix of `items` whose summed byte size fits `maxBytes`
 * and hands the remaining tail to `spill` (e.g. `ledger.spillTo(guardId, idOf)` or a durable spill queue)
 * instead of silently dropping it. The bound is strict: an item that alone exceeds the budget is spilled.
 */
export function boundedTake<T>(items: readonly T[], options: BoundedTakeOptions<T>): T[] {
  assertGuardId(options.guardId, 'boundedTake guardId')
  const { maxBytes } = options
  if (maxBytes === undefined) return [...items]
  if (!Number.isFinite(maxBytes) || maxBytes < 0) {
    throw new FrontierConservationError(`boundedTake(${options.guardId}) maxBytes must be a finite non-negative number (got ${maxBytes})`)
  }
  const sizeOf = options.sizeOf ?? defaultSizeOf
  let used = 0
  let cut = items.length
  for (let i = 0; i < items.length; i++) {
    const size = sizeOf(items[i]!)
    if (!Number.isFinite(size) || size < 0) {
      throw new FrontierConservationError(`boundedTake(${options.guardId}) sizeOf returned an invalid size ${size} at index ${i}`)
    }
    if (used + size > maxBytes) {
      cut = i
      break
    }
    used += size
  }
  const taken = items.slice(0, cut)
  if (cut < items.length) options.spill(items.slice(cut), { guardId: options.guardId, takenBytes: used, maxBytes })
  return taken
}

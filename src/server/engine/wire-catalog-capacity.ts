/**
 * C26 W1: `WireTemplateCatalog` capacity accounting (`layer: engine`).
 *
 * The Plane-2 exemplar ceiling is workload-scaled by the distinct (origin, operation) identities the catalog has
 * observed (`WIRE_CATALOG_EXEMPLAR_BUDGET`), so a 500+-op monorepo is never squeezed through a fixed micro-cap. A full
 * catalog never drops an exemplar without counting it, and the FIRST eviction / rejection is reported once to every
 * `onTruncated` listener (structured truncation telemetry).
 */
import {
  resolveWireCatalogExemplarBudget,
  WIRE_CATALOG_EXEMPLAR_BUDGET,
} from '../core/budgets/run-safety-budgets-workload.ts'

/** Eviction / rejection accounting: a full catalog never drops an exemplar without counting it. */
export interface WireCatalogStats {
  readonly size: number
  /** Current ceiling: the explicit option, else workload-scaled by `observedOps` (grows, never shrinks). */
  readonly maxExemplars: number
  /** Distinct (origin, operation) identities seen (tracked until they saturate the hard ceiling). */
  readonly observedOps: number
  /** Stored exemplars displaced by a richer / more distinct newcomer. */
  readonly evicted: number
  /** Newcomers refused because every stored exemplar kept a higher keep-score. */
  readonly rejected: number
}

export class WireCatalogCapacity {
  evicted = 0
  rejected = 0
  private readonly fixedMax: number | null
  private readonly observedOps = new Set<string>()
  private readonly listeners = new Set<(stats: WireCatalogStats) => void>()
  /** Stats at the first eviction / rejection (handed to listeners that subscribe after it). */
  private firstTruncation: WireCatalogStats | null = null

  /** `explicitMax` pins the ceiling (floored at 16); omitted = workload-scaled. */
  constructor(explicitMax?: number) {
    this.fixedMax = explicitMax === undefined ? null : Math.max(16, explicitMax)
  }

  get maxExemplars(): number {
    return this.fixedMax ?? resolveWireCatalogExemplarBudget(this.observedOps.size)
  }

  /** Track one (origin, operation) identity; stops once the scaled ceiling is saturated (bounded memory). */
  observe(origin: string, operationKey: string): void {
    const b = WIRE_CATALOG_EXEMPLAR_BUDGET
    if (this.observedOps.size * b.perObservedOp < b.hardMax)
      this.observedOps.add(`${origin}|${operationKey}`)
  }

  stats(size: number): WireCatalogStats {
    const { maxExemplars, evicted, rejected } = this
    return { size, maxExemplars, observedOps: this.observedOps.size, evicted, rejected }
  }

  /** Subscribe to the first truncation; a late subscriber (truncated during Phase 0) is called at once. */
  onTruncated(listener: (stats: WireCatalogStats) => void): void {
    if (this.firstTruncation) listener(this.firstTruncation)
    else this.listeners.add(listener)
  }

  /** Count one eviction (`evicted`) or rejection; the first one fires every `onTruncated` listener once. */
  note(kind: 'evicted' | 'rejected', size: () => number): void {
    this[kind] += 1
    if (this.firstTruncation) return
    const stats = this.stats(size())
    this.firstTruncation = stats
    for (const fn of this.listeners) fn(stats)
    this.listeners.clear()
  }

  clear(): void {
    this.listeners.clear()
  }
}

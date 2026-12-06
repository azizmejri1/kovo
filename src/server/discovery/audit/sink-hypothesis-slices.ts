/**
 * Rank-then-allocate `codeSlice` budget for compiled sink hypotheses (defensive white-box QA, `$0` LLM).
 *
 * The compiler emits families in a fixed order (route families first, template documents last, each in file-lex order),
 * so spending the briefing char budget at emit time starves whatever emits late. Instead every hypothesis is collected
 * first, ranked structurally, and the budget is allocated round-robin across hypothesis kinds in rank order:
 *   1. route evidence tier: exact Phase-0 live route > same-space projection > cross-space projection > unrouted
 *      (`template:<file>`); a non-template operation key is a Phase-0 operation (exact) unless unrouted;
 *   2. a request-shape hint (dispatch guards / framing) before none;
 *   3. more caller-controlled unbound names first;
 *   4. fewer call / include hops first;
 *   5. deterministic `file:line` (then id).
 * No vocabulary: only operation-key shape, hint presence and counts.
 */
import {
  ROUTE_MATCH_TIER,
  type RouteMatchTier,
  UNROUTED_TEMPLATE_OPERATION_PREFIX,
} from './sink-template-compile.ts'

export interface SliceCandidate {
  readonly id: string
  readonly kind: string
  readonly file: string
  readonly line: number
  readonly operationKey: string
  readonly hops: number
  readonly unboundParams: readonly string[]
  readonly requestShapeHint?: string
  readonly routeMatchTier?: RouteMatchTier
}

export interface SliceAllocation {
  /** Hypothesis id -> rendered code slice (absent = no slice: dropped or empty source). */
  readonly slices: ReadonlyMap<string, string>
  /** Hypotheses whose non-empty slice did not fit the remaining budget. */
  readonly slicesDropped: number
}

/** A hypothesis whose entry is a Phase-0 operation (not an offline `template:<file>` lead). */
export const isLiveBoundOperation = (operationKey: string): boolean =>
  !operationKey.startsWith(UNROUTED_TEMPLATE_OPERATION_PREFIX)

/** Route evidence tier of a hypothesis: the compiled template tier, else exact for a live-bound operation key. */
export const routeMatchTierOf = (
  h: Pick<SliceCandidate, 'operationKey' | 'routeMatchTier'>,
): RouteMatchTier =>
  h.routeMatchTier ??
  (isLiveBoundOperation(h.operationKey) ? ROUTE_MATCH_TIER.exact : ROUTE_MATCH_TIER.unrouted)

/** Structural slice priority (negative = `a` first). */
export function compareSliceCandidates(a: SliceCandidate, b: SliceCandidate): number {
  const flag = (x: boolean): number => (x ? 0 : 1)
  return (
    routeMatchTierOf(b) - routeMatchTierOf(a) ||
    flag(a.requestShapeHint !== undefined) - flag(b.requestShapeHint !== undefined) ||
    b.unboundParams.length - a.unboundParams.length ||
    a.hops - b.hops ||
    (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) ||
    a.line - b.line ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
  )
}

/** Rank order, interleaved round-robin across kinds (kinds ordered by their best-ranked member). */
export function sliceAllocationOrder<T extends SliceCandidate>(candidates: readonly T[]): T[] {
  const lanes = new Map<string, T[]>()
  for (const c of [...candidates].sort(compareSliceCandidates)) {
    const lane = lanes.get(c.kind) ?? []
    lane.push(c)
    lanes.set(c.kind, lane)
  }
  const ordered = [...lanes.values()]
  const out: T[] = []
  for (let k = 0; out.length < candidates.length; k += 1) {
    for (const lane of ordered) if (k < lane.length) out.push(lane[k]!)
  }
  return out
}

/** Spend `maxChars` over the ranked, kind-interleaved candidates; a slice that does not fit is dropped and counted. */
export function allocateCodeSlices(
  candidates: readonly SliceCandidate[],
  sliceOf: (c: SliceCandidate) => string,
  maxChars: number,
): SliceAllocation {
  const slices = new Map<string, string>()
  let used = 0
  let slicesDropped = 0
  for (const c of sliceAllocationOrder(candidates)) {
    const text = sliceOf(c)
    if (!text) continue
    if (used + text.length > maxChars) {
      slicesDropped += 1
      continue
    }
    used += text.length
    slices.set(c.id, text)
  }
  return { slices, slicesDropped }
}

/**
 * Static polyglot sink-compiler walk ceilings (split from `run-safety-budgets.ts`).
 *
 * `maxDepth`: call hops followed from a Go route handler (the handler itself is depth 0) into same-package functions,
 * own-receiver methods and injected struct-field services (`sink-go-helper-hops.ts`). Fan-out per hop is bounded by
 * the finite declaration index (each `file#line` is entered once). Never silent: an entrypoint whose walk reaches a
 * tainted call past the ceiling is counted in `SinkHypothesisCompileReport.goHelperHopTruncated` and flips `truncated`.
 */
// kovo-cap: physical:GO_HELPER_HOP_BUDGETS (call-hop depth; per-entrypoint truncation telemetry)
export const GO_HELPER_HOP_BUDGETS = Object.freeze({
  maxDepth: 2,
} as const)
/**
 * TS sink call-graph walk (`sink-callgraph-binder.ts`): `maxDepth` levels including the entry handler (5 = four callee
 * hops: route -> controller -> service -> helper -> ORM, across workspace packages) and `fanoutMax` reached functions
 * per entrypoint. Never silent: a capped entrypoint is counted in `fanoutTruncatedEntries()` and flips `truncated`.
 */
// kovo-cap: physical:SINK_CALLGRAPH_REACH_BUDGETS (call-hop depth + per-entrypoint reach fan-out; truncation telemetry)
export const SINK_CALLGRAPH_REACH_BUDGETS = Object.freeze({
  maxDepth: 5,
  fanoutMax: 128,
} as const)
/**
 * Route-IR guard-chain label ceiling (`route-ir/ts-extractors.ts`): `maxChars` of one guard label as written, so a
 * multi-argument permission-flag decorator stays whole. Never silent: every clipped label (a guard factory falling back
 * to its bare callee, or a `.use(..)` argument cut short) is counted in {@link guardLabelClipCount}, which the sink
 * compiler reports as `CompiledSinkReport.guardLabelClips`.
 */
// kovo-cap: physical:ROUTE_IR_GUARD_LABEL_BUDGETS (guard label chars; clip telemetry)
export const ROUTE_IR_GUARD_LABEL_BUDGETS = Object.freeze({
  maxChars: 240,
} as const)
let guardLabelClips = 0
/** Count one guard label clipped at {@link ROUTE_IR_GUARD_LABEL_BUDGETS}. */
export const recordGuardLabelClip = (): void => {
  guardLabelClips += 1
}
/** Process-monotonic count of clipped guard labels (consumers diff successive reads). */
export const guardLabelClipCount = (): number => guardLabelClips

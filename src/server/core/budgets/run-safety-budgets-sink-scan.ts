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

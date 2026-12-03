/**
 * Live Wave-1/2 white-box source-tool budgets: the single source of truth shared by the Option 7 coordinator
 * runtime cap and the asset-owner prompt copy, so the number the model reads never drifts from the enforced one.
 */

/** Combined `read_source` + `grep_source` calls per asset (enough to trace route -> middleware -> guard -> sink). */
export const MAX_SOURCE_CALLS_PER_ASSET = 12

/** Tighter combined cap when white-box hypotheses / pre-inlined code slices already ride on Turn 1. */
export const WHITEBOX_PRIMED_SOURCE_CALLS_PER_ASSET = 8

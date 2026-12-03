/**
 * Deep single/few-origin audit breadth: widens crown-jewel triage (`triageCrownJewelAssets` `maxAssets`) beyond the
 * default 8 only when the operator explicitly requested a deep run. Kept outside `asset-triage.ts` (file-size cap).
 */
/** Crown-jewel breadth for an explicitly deep single/few-origin audit (see `resolveDeepRunMaxAssets`). */
export const DEEP_RUN_MAX_ASSETS = 12
/** Deep-run gates: at most this many origins, at least this many live endpoints, USD budget, and wall-clock minutes. */
export const DEEP_RUN_ASSET_GATES = { maxOrigins: 2, minEndpoints: 25, minBudgetUsd: 5, minDeadlineMinutes: 25 } as const

/**
 * Widen crown-jewel triage from the default 8 to `DEEP_RUN_MAX_ASSETS` only for an explicitly deep single/few-origin
 * audit (≤2 origins, ≥25 endpoints, ≥$5 budget, ≥25-minute window). Returns `undefined` otherwise so normal, smoke,
 * and small runs keep `DEFAULT_MAX_ASSETS` unchanged.
 */
export function resolveDeepRunMaxAssets(input: {
  readonly endpoints: number; readonly origins: number; readonly budgetUsd?: number; readonly deadlineMinutes?: number
}): number | undefined {
  const g = DEEP_RUN_ASSET_GATES
  const ok = (v: number | undefined, min: number): boolean => typeof v === 'number' && Number.isFinite(v) && v >= min
  if (!Number.isFinite(input.origins) || input.origins < 1 || input.origins > g.maxOrigins) return undefined
  if (!ok(input.endpoints, g.minEndpoints) || !ok(input.budgetUsd, g.minBudgetUsd) || !ok(input.deadlineMinutes, g.minDeadlineMinutes)) return undefined
  return DEEP_RUN_MAX_ASSETS
}

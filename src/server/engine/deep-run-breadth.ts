/**
 * Deep single/few-origin audit breadth: widens crown-jewel triage (`triageCrownJewelAssetsDetailed` `maxAssets`) beyond the
 * default 8 only when the operator explicitly requested a deep run, and scales dynamically with the v10 Lead Market
 * + SpendController (retiring the static 12-card ceiling; the Lead Market is an unconditional pipeline stage).
 */
/** Crown-jewel breadth for an explicitly deep single/few-origin audit (see `resolveDeepRunMaxAssets`). */
export const DEEP_RUN_MAX_ASSETS = 12
/** Maximum bounded triage capacity when the v10 Lead Market dynamically scales breadth beyond 12 cards. */
export const LEAD_MARKET_MAX_TRIAGE_ASSETS = 250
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

/**
 * Dynamic breadth resolver for v10 Lead Market runs: retires the static 12-card cap when `leadMarketEnabled` is true
 * and scales breadth with discovered endpoints, queued leads, and USD budget (bounded at `LEAD_MARKET_MAX_TRIAGE_ASSETS`).
 * When `leadMarketEnabled` is false/omitted, delegates directly to `resolveDeepRunMaxAssets`.
 */
export function resolveLeadMarketBreadth(input: {
  readonly endpoints: number
  readonly origins: number
  readonly budgetUsd?: number
  readonly deadlineMinutes?: number
  readonly leadCount?: number
  readonly leadMarketEnabled?: boolean
}): number | undefined {
  if (input.leadMarketEnabled !== true) return resolveDeepRunMaxAssets(input)
  const endpoints = Number.isFinite(input.endpoints) && input.endpoints > 0 ? Math.floor(input.endpoints) : 0
  const leads = typeof input.leadCount === 'number' && Number.isFinite(input.leadCount) && input.leadCount > 0 ? Math.floor(input.leadCount) : 0
  const budget = typeof input.budgetUsd === 'number' && Number.isFinite(input.budgetUsd) && input.budgetUsd > 0 ? input.budgetUsd : 2
  const budgetAllowance = Math.max(16, Math.floor(budget * 12))
  const desired = Math.max(DEEP_RUN_MAX_ASSETS + 4, endpoints, leads, budgetAllowance)
  return Math.min(LEAD_MARKET_MAX_TRIAGE_ASSETS, desired)
}

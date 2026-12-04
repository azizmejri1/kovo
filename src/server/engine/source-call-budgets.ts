/**
 * Live Wave-1/2 white-box source-tool budgets: the single source of truth shared by the Option 7 coordinator
 * runtime cap and the asset-owner prompt copy, so the number the model reads never drifts from the enforced one.
 *
 * Stall-governed consecutive-no-wire-progress enforcement:
 *   - Keeps `MAX_SOURCE_CALLS_PER_ASSET === 12` and `WHITEBOX_PRIMED_SOURCE_CALLS_PER_ASSET === 8` intact; Lead Market
 *     focused branches use the tighter `FOCUSED_LEAD_*` 4 / 8 profile (`resolveSourceCallBudgetLimits`).
 *   - `SOURCE_CALL_TOOLS` is the canonical source-tool classification (includes `code_graph`).
 *   - Counts *consecutive* source-tool calls without an intervening live wire request (`http_send`, `race_burst`,
 *     `browser_verify`, etc.), resetting the consecutive streak whenever real wire progress occurs while retaining
 *     a finite per-asset total safety ceiling (`MAX_TOTAL_SOURCE_CALLS_PER_ASSET = 24`, i.e. two full consecutive
 *     windows) so one unmapped asset cannot burn dozens of source turns and starve Wave 2.
 */

/** Combined `read_source` + `grep_source` calls per asset (enough to trace route -> middleware -> guard -> sink). */
export const MAX_SOURCE_CALLS_PER_ASSET = 12

/** Tighter combined cap when white-box hypotheses / pre-inlined code slices already ride on Turn 1. */
export const WHITEBOX_PRIMED_SOURCE_CALLS_PER_ASSET = 8

/**
 * Finite total source-tool safety ceiling per asset even with continuous wire progress (prevents runaway loops).
 * 24 = 2x `MAX_SOURCE_CALLS_PER_ASSET`: the Phase 1 KVM run showed unmapped `data_access_obligation` assets burning
 * 64 source turns each on ORM-symbol mapping; obligations now arrive route-bound when the static matrix knows the
 * handler, so a larger ceiling only starves Wave 2.
 */
export const MAX_TOTAL_SOURCE_CALLS_PER_ASSET = 24

/**
 * Focused Lead Market branch caps (Formbricks Wave 2: source reads were 61% of all tool calls because every focused
 * lead got a fresh 8-consecutive / 24-total window). A focused lead already carries its operation, handler citation,
 * and hypothesis, so it gets 4 consecutive / 8 total source calls and must pivot to live `http_send` + `verify_chain`.
 */
export const FOCUSED_LEAD_SOURCE_CALLS_PER_BRANCH = 4
export const FOCUSED_LEAD_TOTAL_SOURCE_CALLS_PER_BRANCH = 8

/** Asset-ID prefix stamped on Lead Market focused assets (`LeadMarket.toFocusedAsset`). */
export const FOCUSED_LEAD_ASSET_ID_PREFIX = 'asset_lead_'

/**
 * Canonical source-call tool classification (single source of truth for every source-budget enforcement site).
 * `code_graph` answers repo-structure queries over the same white-box source and counts against the same budget.
 */
export const SOURCE_CALL_TOOLS: ReadonlySet<string> = new Set(['read_source', 'grep_source', 'repo_bash', 'code_graph'])

/** True when `tool` consumes the per-asset source-call budget. */
export function isSourceCallTool(tool: string): boolean {
  return SOURCE_CALL_TOOLS.has(tool)
}

/** Budget profile for one asset: white-box priming and Lead Market focus (by flag or `asset_lead_*` ID) tighten the caps. */
export interface SourceCallBudgetProfile {
  readonly whiteboxPrimed?: boolean
  readonly focusedLead?: boolean
  readonly assetId?: string
}

/** Resolve `{ limit, totalCeiling }` for a profile: focused lead 4/8, white-box primed 8/24, otherwise 12/24. */
export function resolveSourceCallBudgetLimits(profile: SourceCallBudgetProfile): { readonly limit: number; readonly totalCeiling: number } {
  const focused = profile.focusedLead === true || (typeof profile.assetId === 'string' && profile.assetId.startsWith(FOCUSED_LEAD_ASSET_ID_PREFIX))
  if (focused) return { limit: FOCUSED_LEAD_SOURCE_CALLS_PER_BRANCH, totalCeiling: FOCUSED_LEAD_TOTAL_SOURCE_CALLS_PER_BRANCH }
  return {
    limit: profile.whiteboxPrimed === true ? WHITEBOX_PRIMED_SOURCE_CALLS_PER_ASSET : MAX_SOURCE_CALLS_PER_ASSET,
    totalCeiling: MAX_TOTAL_SOURCE_CALLS_PER_ASSET,
  }
}

export interface SourceCallBudgetState {
  consecutiveCalls: number
  totalCalls: number
  limit: number
  totalCeiling: number
  wireProgressResets: number
}

export interface SourceCallBudgetDecision {
  readonly allowed: boolean
  readonly used: number
  readonly limit: number
  readonly totalUsed: number
  readonly totalCeiling: number
  readonly resetCount: number
  readonly cappedBy: 'none' | 'consecutive_stall' | 'total_ceiling'
}

export function createSourceCallBudgetState(
  limit: number = MAX_SOURCE_CALLS_PER_ASSET,
  totalCeiling: number = MAX_TOTAL_SOURCE_CALLS_PER_ASSET,
): SourceCallBudgetState {
  const safeLimit = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : MAX_SOURCE_CALLS_PER_ASSET
  const safeCeiling = Number.isFinite(totalCeiling) && totalCeiling >= safeLimit ? Math.floor(totalCeiling) : Math.max(safeLimit, MAX_TOTAL_SOURCE_CALLS_PER_ASSET)
  return {
    consecutiveCalls: 0,
    totalCalls: 0,
    limit: safeLimit,
    totalCeiling: safeCeiling,
    wireProgressResets: 0,
  }
}

/**
 * Set the consecutive-call limit (number form, legacy) or apply a full budget profile (object form). A profile also
 * sets the total ceiling, so a focused lead branch is bounded at 8 total source calls rather than the per-asset 24.
 */
export function setSourceCallBudgetLimit(state: SourceCallBudgetState, limitOrProfile: number | SourceCallBudgetProfile): void {
  if (typeof limitOrProfile !== 'number') {
    const { limit, totalCeiling } = resolveSourceCallBudgetLimits(limitOrProfile)
    state.limit = limit
    state.totalCeiling = totalCeiling
    return
  }
  const limit = limitOrProfile
  if (!Number.isFinite(limit) || limit <= 0) return
  state.limit = Math.floor(limit)
  if (state.totalCeiling < state.limit) state.totalCeiling = Math.max(state.limit, MAX_TOTAL_SOURCE_CALLS_PER_ASSET)
}

/** Reset the consecutive-source-read stall counter once an investigator sends a live wire probe. */
export function recordSourceBudgetWireProgress(state: SourceCallBudgetState): boolean {
  if (state.consecutiveCalls <= 0) return false
  state.consecutiveCalls = 0
  state.wireProgressResets += 1
  return true
}

/** Check whether the next source-tool call is blocked (either by consecutive stall or total ceiling). */
export function isSourceCallBudgetBlocked(state: SourceCallBudgetState): boolean {
  return state.consecutiveCalls >= state.limit || state.totalCalls >= state.totalCeiling
}

/**
 * Consume one source-tool call slot under stall-governed consecutive-no-wire-progress enforcement. When `tool` is
 * given, non-source tools (per `SOURCE_CALL_TOOLS`) never consume a slot and are always allowed.
 */
export function consumeSourceCallSlot(state: SourceCallBudgetState, tool?: string): SourceCallBudgetDecision {
  if (tool !== undefined && !isSourceCallTool(tool)) {
    return {
      allowed: true,
      used: state.consecutiveCalls,
      limit: state.limit,
      totalUsed: state.totalCalls,
      totalCeiling: state.totalCeiling,
      resetCount: state.wireProgressResets,
      cappedBy: 'none',
    }
  }
  if (state.totalCalls >= state.totalCeiling) {
    return {
      allowed: false,
      used: state.totalCalls,
      limit: state.totalCeiling,
      totalUsed: state.totalCalls,
      totalCeiling: state.totalCeiling,
      resetCount: state.wireProgressResets,
      cappedBy: 'total_ceiling',
    }
  }
  if (state.consecutiveCalls >= state.limit) {
    return {
      allowed: false,
      used: state.consecutiveCalls,
      limit: state.limit,
      totalUsed: state.totalCalls,
      totalCeiling: state.totalCeiling,
      resetCount: state.wireProgressResets,
      cappedBy: 'consecutive_stall',
    }
  }
  state.consecutiveCalls += 1
  state.totalCalls += 1
  return {
    allowed: true,
    used: state.consecutiveCalls,
    limit: state.limit,
    totalUsed: state.totalCalls,
    totalCeiling: state.totalCeiling,
    resetCount: state.wireProgressResets,
    cappedBy: 'none',
  }
}

/** Structured stall-nudge JSON payload returned when consecutive source reads stall without wire progress. */
export function renderSourceCapNudge(tool: string, state: SourceCallBudgetState): string {
  const hitTotal = state.totalCalls >= state.totalCeiling
  const used = hitTotal ? state.totalCalls : state.consecutiveCalls
  const limit = hitTotal ? state.totalCeiling : state.limit
  const message = hitTotal
    ? `Source-read total safety cap (${state.totalCeiling}) reached — use the routes/hypotheses already in context and execute live http_send / hmac_sign / race_burst / verify_chain calls now.`
    : `Source-read cap (${state.limit}) reached — use the routes/hypotheses already in context and execute live http_send / hmac_sign / race_burst / verify_chain calls now.`
  const hint = hitTotal
    ? `You already inspected ${state.totalCalls} source slice(s) on this asset. Switch immediately to live http_send (POST/PATCH/PUT/GET), race_burst, and verify_chain.`
    : `You already inspected ${state.consecutiveCalls} source slice(s) without an intervening live wire request. Send a live http_send / race_burst / browser_verify probe to reset your source-read stall window and verify your hypothesis.`
  return JSON.stringify({
    ok: false,
    tool,
    errorCode: 'SOURCE_READ_BUDGET_REACHED',
    wireSent: false,
    used,
    limit,
    totalUsed: state.totalCalls,
    wireProgressResets: state.wireProgressResets,
    message,
    hint,
  })
}

/**
 * Source-tool loop guard for Option 7 investigator branches (v11 Move 3a: "let the models cook").
 *
 * White-box source tools (`read_source`, `grep_source`, `repo_bash`, `code_graph`) interleave freely with live HTTP /
 * browser probing. There is NO per-asset consecutive or total source-call cap anymore (the retired 12 / 8 / 24 and
 * focused-lead 4 / 8 gags starved `asset_lead_*` branches mid-trace). The only enforcement is an identical-call
 * infinite-loop / stall guard: a source call whose canonical signature (tool + arguments) was already issued
 * `IDENTICAL_SOURCE_CALL_REPEAT_LIMIT` times since the last real progress (a live wire request or any NEW distinct
 * source call) is refused, because re-reading the same slice cannot produce new evidence. Run spend is governed by the
 * operator's `--budget-usd` / `--budget-requests` / `--timeout-sec` budgets, never by a per-asset call count (C17 also
 * retired the `~12 calls per asset` prompt pacing figure).
 *
 * Compaction sync (C17-E3): the refusal tells the model the result "is still in context", which is only true while the
 * earlier result has not been folded away by branch tail compaction. `compactBranchDeltaMessages` returns / clears the
 * evicted source-call signatures through {@link forgetSourceCallSignatures}, so a re-read after eviction is always allowed.
 */

/**
 * Identical-call stall guard: the same canonical source call may run this many times between two progress events
 * (a live wire request or a new distinct source call); the next identical repeat is refused as a zero-progress loop.
 */
export const IDENTICAL_SOURCE_CALL_REPEAT_LIMIT = 2

/** OOM bound on remembered distinct source-call signatures per asset (oldest are forgotten first; never a call cap). */
export const MAX_TRACKED_SOURCE_CALL_SIGNATURES = 4_096

/** Asset-ID prefix stamped on Lead Market focused assets (`LeadMarket.toFocusedAsset`). */
export const FOCUSED_LEAD_ASSET_ID_PREFIX = 'asset_lead_'

/** Canonical source-call tool classification (single source of truth for every source-guard enforcement site). */
export const SOURCE_CALL_TOOLS: ReadonlySet<string> = new Set(['read_source', 'grep_source', 'repo_bash', 'code_graph'])

/** True when `tool` is a white-box source tool tracked by the identical-call stall guard. */
export function isSourceCallTool(tool: string): boolean {
  return SOURCE_CALL_TOOLS.has(tool)
}

export interface SourceCallBudgetState {
  /** Total source calls observed on this asset (telemetry only — never a ceiling). */
  totalCalls: number
  /** Distinct-signature repeat counts since the last progress event. */
  readonly repeats: Map<string, number>
  wireProgressResets: number
  /** Identical-call refusals (structured stall telemetry). */
  stallRefusals: number
  /** Signatures re-allowed because compaction evicted their results from the branch context. */
  compactionForgets: number
}

export interface SourceCallBudgetDecision {
  readonly allowed: boolean
  readonly totalUsed: number
  readonly repeatCount: number
  readonly repeatLimit: number
  readonly resetCount: number
  readonly cappedBy: 'none' | 'identical_call_stall'
}

export function createSourceCallBudgetState(): SourceCallBudgetState {
  return { totalCalls: 0, repeats: new Map(), wireProgressResets: 0, stallRefusals: 0, compactionForgets: 0 }
}

/** Canonical, order-independent signature of one source-tool call (tool + sorted primitive arguments). */
export function sourceCallSignature(tool: string, args: Readonly<Record<string, unknown>>): string {
  const keys = Object.keys(args).filter(k => k !== 'tool' && k !== 'callId').sort()
  const parts = keys.map(k => {
    const v = args[k]
    const text = typeof v === 'string' ? v.trim().replace(/\s+/g, ' ') : JSON.stringify(v ?? null)
    return `${k}=${text}`
  })
  return `${tool}|${parts.join('&')}`
}

/** Reset the repeat window once an investigator sends a live wire probe (real progress). */
export function recordSourceBudgetWireProgress(state: SourceCallBudgetState): boolean {
  if (state.repeats.size === 0) return false
  state.repeats.clear()
  state.wireProgressResets += 1
  return true
}

/** Re-allow source calls whose results compaction folded out of the branch context; returns how many were forgotten. */
export function forgetSourceCallSignatures(state: SourceCallBudgetState, signatures: Iterable<string>): number {
  let forgotten = 0
  for (const signature of signatures) if (state.repeats.delete(signature)) forgotten += 1
  state.compactionForgets += forgotten
  return forgotten
}

/**
 * Observe one tool call. Non-source tools are always allowed and never charged. A source call is refused only when it
 * repeats an identical signature past {@link IDENTICAL_SOURCE_CALL_REPEAT_LIMIT} with zero intervening progress.
 */
export function consumeSourceCallSlot(state: SourceCallBudgetState, tool: string, signature: string): SourceCallBudgetDecision {
  const decision = (allowed: boolean, repeatCount: number): SourceCallBudgetDecision => ({
    allowed, totalUsed: state.totalCalls, repeatCount, repeatLimit: IDENTICAL_SOURCE_CALL_REPEAT_LIMIT,
    resetCount: state.wireProgressResets, cappedBy: allowed ? 'none' : 'identical_call_stall',
  })
  if (!isSourceCallTool(tool)) return decision(true, 0)
  const seen = state.repeats.get(signature) ?? 0
  if (seen >= IDENTICAL_SOURCE_CALL_REPEAT_LIMIT) {
    state.stallRefusals += 1
    return decision(false, seen)
  }
  state.totalCalls += 1
  state.repeats.delete(signature) // re-insert last => Map iteration order is LRU for the OOM trim below
  state.repeats.set(signature, seen + 1)
  while (state.repeats.size > MAX_TRACKED_SOURCE_CALL_SIGNATURES) {
    const oldest = state.repeats.keys().next().value
    if (oldest === undefined) break
    state.repeats.delete(oldest)
  }
  return decision(true, seen + 1)
}

/** Structured stall-nudge JSON returned when an identical source call repeats without any progress. */
export function renderSourceCapNudge(tool: string, state: SourceCallBudgetState, signature: string): string {
  return JSON.stringify({
    ok: false,
    tool,
    errorCode: 'SOURCE_CALL_IDENTICAL_REPEAT',
    wireSent: false,
    repeatCount: state.repeats.get(signature) ?? 0,
    repeatLimit: IDENTICAL_SOURCE_CALL_REPEAT_LIMIT,
    totalUsed: state.totalCalls,
    wireProgressResets: state.wireProgressResets,
    message: `This exact ${tool} call already ran ${IDENTICAL_SOURCE_CALL_REPEAT_LIMIT}x with no new evidence in between; its result is still in your context above (results folded away by compaction are re-allowed).`,
    hint: 'Source tools stay available: read a different slice, follow a caller / guard / sink, or send a live http_send / race_burst / browser_verify probe.',
  })
}

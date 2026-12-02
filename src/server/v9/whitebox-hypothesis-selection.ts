/**
 * White-box hypothesis selection primitives shared by the sharded per-app auditor (`whitebox-app-auditor.ts`) and the
 * chunked planner (`whitebox-planner.ts`): duplicate-dossier merging, deterministic-first capped selection, the
 * org-scaled hypothesis cap, and the bounded model-turn retry. Strictly defensive QA framing; zero `RegExp`.
 */
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import { resolveWhiteBoxHypothesisCap, selectWithPerKeyFloor, WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS } from '../run-safety-budgets.ts'
import type { CodeGuidedHypothesis, HypothesisEvidenceSource, VerificationHint } from './whitebox-app-auditor.ts'
import { dossierLocationKey } from './whitebox-shard-paths.ts'

/** Org-scale hypothesis ceiling (> 10 app units, no explicit / env cap): `min(60, units * 3)`, deterministic leads reserved first. */
const ORG_HYPOTHESIS_APP_THRESHOLD = 10, ORG_HYPOTHESES_PER_APP = 3, HARD_ORG_MAX_HYPOTHESES = 60
/** One bounded re-issue of a thrown shard / chunk turn (stall timeout, dropped stream) before it is reported `driver_error`. */
const MAX_TURN_RETRIES = 1
const EVIDENCE_RANK: Readonly<Record<HypothesisEvidenceSource, number>> = { sca_config: 4, sibling_diff: 3, static_matrix: 2, llm_audit: 1 }

function mergeDossierPair(prev: CodeGuidedHypothesis, next: CodeGuidedHypothesis): CodeGuidedHypothesis {
  const best = (next.priority ?? 0) > (prev.priority ?? 0) || ((next.priority ?? 0) === (prev.priority ?? 0) && EVIDENCE_RANK[next.evidenceSource] > EVIDENCE_RANK[prev.evidenceSource]) ? next : prev
  const other = best === next ? prev : next
  const related = [...new Set([...(best.relatedFiles ?? []), ...(other.relatedFiles ?? [])])].slice(0, 8)
  const mergedHint: VerificationHint | undefined = best.verificationHint || other.verificationHint ? { ...other.verificationHint, ...best.verificationHint } : undefined
  return {
    ...other, ...best,
    evidenceSource: EVIDENCE_RANK[best.evidenceSource] >= EVIDENCE_RANK[other.evidenceSource] ? best.evidenceSource : other.evidenceSource,
    ...(related.length > 0 ? { relatedFiles: related } : {}), ...(mergedHint ? { verificationHint: mergedHint } : {}),
    detail: (best.detail?.length ?? 0) >= (other.detail?.length ?? 0) ? best.detail : other.detail,
  }
}

/**
 * Merge duplicate dossiers and select at most `cap`. The first `deterministicCount` inputs are host-derived leads
 * (sibling-diff anomalies, confirmed SCA x config matches): they are reserved AHEAD of LLM speculation — never starved
 * by LLM priorities or the per-app floor, and kept even when their app's shard stalled, errored, or returned 0.
 */
export function deduplicateAndSelectDossiers(all: readonly CodeGuidedHypothesis[], cap: number, multiApp: boolean, deterministicCount = 0): { hypotheses: CodeGuidedHypothesis[]; candidateCount: number; perApp: Record<string, number> } {
  const list: CodeGuidedHypothesis[] = [], isDet: boolean[] = [], byTitle = new Map<string, number>(), byLocRoute = new Map<string, number>()
  all.forEach((h, i) => {
    const titleKey = `${(h.appId ?? '').toLowerCase()}|${h.summary.toLowerCase()}`
    const locKey = dossierLocationKey(h)
    const existing = byTitle.get(titleKey) ?? (locKey ? byLocRoute.get(locKey) : undefined)
    if (existing !== undefined) { list[existing] = mergeDossierPair(list[existing]!, h); isDet[existing] ||= i < deterministicCount; return }
    const idx = list.length; list.push(h); isDet.push(i < deterministicCount); byTitle.set(titleKey, idx); if (locKey) byLocRoute.set(locKey, idx)
  })
  const rank = (a: CodeGuidedHypothesis, b: CodeGuidedHypothesis): number =>
    (b.priority ?? 0) - (a.priority ?? 0) || (EVIDENCE_RANK[b.evidenceSource] - EVIDENCE_RANK[a.evidenceSource]) || (a.summary < b.summary ? -1 : a.summary > b.summary ? 1 : 0)
  const det = list.filter((_, i) => isDet[i]).sort(rank), llm = list.filter((_, i) => !isDet[i]).sort(rank)
  const limit = Math.max(0, Math.floor(cap)), reserved = det.slice(0, limit), rest = Math.max(0, limit - reserved.length)
  const selected = [...reserved, ...(multiApp ? selectWithPerKeyFloor(llm, rest, h => h.appId) : llm.slice(0, rest))], perApp: Record<string, number> = {}
  for (const h of selected) if (h.appId) perApp[h.appId] = (perApp[h.appId] ?? 0) + 1
  return { hypotheses: selected.map((h, i) => ({ ...h, id: `wb_plan_${i + 1}` })), candidateCount: list.length, perApp }
}

/**
 * Hypothesis cap for a sharded audit: the repo/budget-scaled {@link resolveWhiteBoxHypothesisCap}, raised to
 * `min(60, units * 3)` for multi-app orgs (> 10 units) only when no explicit / env cap is set and the run budget
 * is not what bounds the base cap (a budget-bound cap is never raised).
 */
export function resolveShardedHypothesisCap(input: {
  readonly appCount: number; readonly budgetUsd?: number; readonly explicit?: number; readonly env?: Readonly<Record<string, string | undefined>>
}): number {
  const repoCount = Math.max(1, input.appCount)
  const base = resolveWhiteBoxHypothesisCap({ repoCount, budgetUsd: input.budgetUsd, explicit: input.explicit, env: input.env })
  const envSet = (input.env ?? process.env)[WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS.maxHypotheses]?.trim()
  if (input.explicit !== undefined || envSet || input.appCount <= ORG_HYPOTHESIS_APP_THRESHOLD) return base
  if (input.budgetUsd !== undefined && base < resolveWhiteBoxHypothesisCap({ repoCount, env: input.env })) return base
  return Math.max(base, Math.min(HARD_ORG_MAX_HYPOTHESES, Math.floor(input.appCount) * ORG_HYPOTHESES_PER_APP))
}

/** Issue one planner/auditor turn with at most {@link MAX_TURN_RETRIES} re-issue(s) of a thrown turn (never after abort). */
export async function driveTurnWithRetry(
  turnDriver: Option7TurnDriver, request: Parameters<Option7TurnDriver>[0], signal?: AbortSignal, onRetry?: () => void,
): Promise<readonly InvestigatorAction[]> {
  for (let attempt = 0; ; attempt += 1) {
    try { return await turnDriver(attempt === 0 ? request : { ...request, branchId: `${request.branchId}_retry${attempt}` }) } catch (err) {
      if (attempt >= MAX_TURN_RETRIES || signal?.aborted) throw err
      onRetry?.()
    }
  }
}

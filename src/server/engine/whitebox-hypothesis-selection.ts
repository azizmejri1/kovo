/**
 * White-box hypothesis selection primitives shared by the sharded per-app auditor (`whitebox-app-auditor.ts`) and the
 * chunked planner (`whitebox-planner.ts`): duplicate-dossier merging, deterministic-first capped selection, the
 * org-scaled hypothesis cap, and the bounded model-turn retry. Strictly defensive QA framing; zero `RegExp`.
 */
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import { resolveObligationScaledHypothesisCap, resolveWhiteBoxHypothesisCap, selectWithPerKeyFloor, WHITEBOX_EVIDENCE_QUOTA_DEFAULTS, WHITEBOX_HYPOTHESIS_CAP_DEFAULTS, WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS } from '../run-safety-budgets.ts'
import type { CodeGuidedHypothesis, HypothesisEvidenceSource, VerificationHint } from './whitebox-app-auditor.ts'
import { dossierLocationKey } from './whitebox-shard-paths.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'

/** Org-scale hypothesis ceiling (> 10 app units, no explicit / env cap): `min(60, units * 3)`, deterministic leads reserved first. */
const ORG_HYPOTHESIS_APP_THRESHOLD = 10, ORG_HYPOTHESES_PER_APP = 3, HARD_ORG_MAX_HYPOTHESES = 60
/** One bounded re-issue of a thrown shard / chunk turn (stall timeout, dropped stream) before it is reported `driver_error`. */
const MAX_TURN_RETRIES = 1
/**
 * Evidence tiers. v10 `data_access_obligation` (host-derived, code-audit work) leads; when a candidate pool carries any
 * obligation, `sca_config` lockfile leads are demoted BELOW `llm_audit` at selection time (see
 * {@link deduplicateAndSelectDossiers}) so dependency leads never starve code-audit obligations.
 */
const EVIDENCE_RANK: Readonly<Record<HypothesisEvidenceSource, number>> = { data_access_obligation: 5, sca_config: 4, sibling_diff: 3, static_matrix: 2, llm_audit: 1 }
const SEVERITY_RANK: Readonly<Record<string, number>> = { critical: 4, high: 3, medium: 2, low: 1 }
/** Sibling-guard anomaly kinds that prove a whole auth/gateway hop is absent (lead their severity band). */
const MISSING_GUARD_HOP_KINDS: ReadonlySet<string> = new Set(['missing_gateway_vs_siblings', 'missing_auth_vs_siblings'])

/** Static `trust proxy` / `x-forwarded-for`-keyed limiter anomaly (`sibling-guard-diff.ts`), confirmed only by `verify_corroborated`. */
export const XFF_RATE_LIMIT_ANOMALY_KIND = 'trust_proxy_rate_limit_bypass'

/** Control-vs-variant plan for an XFF rate-limit lead: baseline, spoofed `X-Forwarded-For`, post-spoof control (no payloads). */
export function xffRateLimitVerificationHint(method: string, pathTemplate: string): VerificationHint {
  return {
    requiredHeaders: ['X-Forwarded-For'],
    controlVsVariant: `Run the rate-limit keying differential on ${method} ${pathTemplate} with ONE principal and identical method, path, body and non-XFF headers within 60s: 3 baseline requests without X-Forwarded-For, then 2 with one fresh benign X-Forwarded-For value, then 1 post-spoof control without it; then call verify_corroborated kind=xff_ratelimit_bypass.`,
    inspectSignal: 'Compare RateLimit / RateLimit-Remaining / X-RateLimit-Remaining / Retry-After headers and 429 vs 2xx: the budget resets or the 429 clears only when X-Forwarded-For changes.',
  }
}

/** Minimal dossier shape ranked by {@link compareDossiersDeterministicFirst} (CodeAuditHypothesis + optional WB-1 fields). */
export interface RankableDossier {
  readonly priority?: number; readonly method?: string; readonly pathTemplate?: string
  readonly evidenceSource?: HypothesisEvidenceSource; readonly anomalyKind?: string; readonly authStrength?: string
}

/**
 * v11: a code-traced model dossier (cites a concrete `file:line` handler AND binds to a live `method` + `pathTemplate`)
 * is traced evidence, not speculation. It ranks directly below host-derived evidence ({@link CODE_TRACED_TIER}: above
 * `static_matrix` and untraced `llm_audit`) and is reserved alongside host leads at selection, never buried at the
 * bottom or squeezed into the `llmAuditShare` quota.
 */
const CODE_TRACED_TIER = 2.5
export function isCodeTracedDossier(h: RankableDossier & { readonly file?: string; readonly line?: number }): boolean {
  return h.evidenceSource === 'llm_audit' && isRouteBoundDossier(h) && typeof h.file === 'string' && h.file.trim().length > 0
    && typeof h.line === 'number' && Number.isFinite(h.line) && h.line > 0
}

/** Evidence tier: `data_access_obligation` 5 > `sca_config` 4 > `sibling_diff` 3 > code-traced model 2.5 > `static_matrix` 2 > untraced `llm_audit` 1. */
export function dossierEvidenceTier(h: RankableDossier): number {
  if (isCodeTracedDossier(h)) return CODE_TRACED_TIER
  if (h.evidenceSource && h.evidenceSource in EVIDENCE_RANK) return EVIDENCE_RANK[h.evidenceSource]
  return h.anomalyKind ? EVIDENCE_RANK.sibling_diff : 0
}

/** True when the dossier is bound to a concrete live route (`method` + `pathTemplate`), i.e. directly verifiable. */
export function isRouteBoundDossier(h: RankableDossier): boolean {
  return Boolean(h.method && h.pathTemplate)
}

/** True for `sibling_diff` leads, including v10 P3 role-premise RBAC policy leads (`intra_tenant_rbac_bfla`). */
export function isSiblingRbacDossier(h: { readonly evidenceSource?: HypothesisEvidenceSource; readonly rolePremise?: unknown }): boolean {
  return h.evidenceSource === 'sibling_diff' || Boolean(h.rolePremise)
}

/** True for host-derived deterministic leads (`data_access_obligation` / `sca_config` confirmed config match / `sibling_diff` anomaly). */
export function isDeterministicDossier(h: RankableDossier): boolean {
  return dossierEvidenceTier(h) >= EVIDENCE_RANK.sibling_diff
}

/** Severity band of a deterministic lead: explicit `severity` when carried, else the promotion priority band (98/96/94/90/88). */
function dossierSeverityRank(h: RankableDossier): number {
  const explicit = (h as { readonly severity?: unknown }).severity
  if (typeof explicit === 'string' && explicit.toLowerCase() in SEVERITY_RANK) return SEVERITY_RANK[explicit.toLowerCase()]!
  const p = h.priority ?? 0
  return p >= 97 ? 4 : p >= 93 ? 3 : p >= 85 ? 2 : 1
}

/**
 * C9-A: deterministic-first dossier order (shared by selection and per-origin brief rendering):
 * 1. `sca_config` confirmed config matches; 2. `sibling_diff` by severity (critical > high > medium > low) with
 * `missing_gateway_vs_siblings` / `missing_auth_vs_siblings` (or header-presence-only guards) leading their band;
 * 3. `static_matrix` / `llm_audit` by priority. Within a deterministic evidence + severity band, route-bound dossiers
 * (`method` + `pathTemplate`) strictly lead unbound ones, so unbound obligations never evict directly verifiable leads.
 * Returns 0 on full ties (callers append their own stable tie-break).
 */
export function compareDossiersDeterministicFirst(a: RankableDossier, b: RankableDossier): number {
  const ta = dossierEvidenceTier(a), tb = dossierEvidenceTier(b)
  if (ta !== tb) return tb - ta
  if (ta >= EVIDENCE_RANK.sibling_diff) {
    const sev = dossierSeverityRank(b) - dossierSeverityRank(a)
    if (sev !== 0) return sev
    const routed = Number(isRouteBoundDossier(b)) - Number(isRouteBoundDossier(a))
    if (routed !== 0) return routed
    const hopA = MISSING_GUARD_HOP_KINDS.has(a.anomalyKind ?? '') || a.authStrength === 'header_presence_only' ? 1 : 0
    const hopB = MISSING_GUARD_HOP_KINDS.has(b.anomalyKind ?? '') || b.authStrength === 'header_presence_only' ? 1 : 0
    if (hopA !== hopB) return hopB - hopA
  }
  return (b.priority ?? 0) - (a.priority ?? 0)
}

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
 * by LLM priorities or the per-app floor, and kept even when their app's shard stalled, errored, or returned 0. Multi-app runs
 * cap any one app at `maxAppShare` of the total cap while other apps still have leads waiting (relaxed only for leftovers).
 * v10 balanced quotas ({@link WHITEBOX_EVIDENCE_QUOTA_DEFAULTS}): when the pool overflows a cap >= `minCap`, sibling /
 * RBAC policy leads and LLM shard dossiers each keep a bounded floor so obligation volume cannot evict whole classes.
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
    (b.priority ?? 0) - (a.priority ?? 0) || (dossierEvidenceTier(b) - dossierEvidenceTier(a)) || (a.summary < b.summary ? -1 : a.summary > b.summary ? 1 : 0)
  const bySummary = (a: CodeGuidedHypothesis, b: CodeGuidedHypothesis): number => (a.summary < b.summary ? -1 : a.summary > b.summary ? 1 : 0)
  // Code-traced model dossiers join the reserved (host-evidence) pool: never buried below speculation or quota-capped.
  const detAll = list.filter((h, i) => isDet[i] || isCodeTracedDossier(h)).sort((a, b) => compareDossiersDeterministicFirst(a, b) || bySummary(a, b))
  // v10: with code-audit obligations in the pool, lockfile `sca_config` leads lose their reservation and rank below `llm_audit`.
  const obligationMode = list.some(h => h.evidenceSource === 'data_access_obligation')
  const demotedSca = obligationMode ? detAll.filter(h => h.evidenceSource === 'sca_config') : []
  const det = detAll.filter(h => !demotedSca.includes(h)), llm = [...list.filter((h, i) => !isDet[i] && !isCodeTracedDossier(h)).sort(rank), ...demotedSca]
  // Fair per-app share: no app holds > maxAppShare of the TOTAL cap while another app still has a lead waiting (det + LLM).
  const limit = Math.max(0, Math.floor(cap)), appOf = (h: CodeGuidedHypothesis): string | undefined => h.appId, perApp: Record<string, number> = {}
  const fair = { maxKeyShare: WHITEBOX_HYPOTHESIS_CAP_DEFAULTS.maxAppShare, shareBase: limit }
  const pick = (pool: readonly CodeGuidedHypothesis[], n: number, pre: ReadonlyMap<string, number>): CodeGuidedHypothesis[] =>
    multiApp ? selectWithPerKeyFloor(pool, n, appOf, { ...fair, preCounts: pre }) : pool.slice(0, Math.max(0, n))
  const quotas = resolveEvidenceQuotas(det, llm.length - demotedSca.length, limit)
  const reserved = selectDeterministicWithRbacFloor(det, limit - quotas.llmReserve, quotas.rbacReserve, pick), rest = Math.max(0, limit - reserved.length)
  for (const h of reserved) if (h.appId) perApp[h.appId] = (perApp[h.appId] ?? 0) + 1
  const selected = [...reserved, ...pick(llm, rest, new Map(Object.entries(perApp)))]
  for (const h of selected.slice(reserved.length)) if (h.appId) perApp[h.appId] = (perApp[h.appId] ?? 0) + 1
  return { hypotheses: selected.map((h, i) => ({ ...h, id: `wb_plan_${i + 1}` })), candidateCount: list.length, perApp }
}

/**
 * Balanced quota reservations for one selection: 0 when the pool fits the cap, the cap is below `minCap`, or a bucket is
 * absent. Each reserve is bounded by its bucket size, so unused capacity flows back to the other buckets.
 */
function resolveEvidenceQuotas(det: readonly CodeGuidedHypothesis[], llmShardCount: number, limit: number): { readonly rbacReserve: number; readonly llmReserve: number } {
  const q = WHITEBOX_EVIDENCE_QUOTA_DEFAULTS
  if (limit < q.minCap || det.length + llmShardCount <= limit) return { rbacReserve: 0, llmReserve: 0 }
  const rbac = det.filter(isSiblingRbacDossier).length
  // A deterministic pool made only of sibling leads needs no intra-deterministic floor (it would only reorder them).
  const rbacReserve = rbac > 0 && rbac < det.length ? Math.min(rbac, Math.floor(limit * q.siblingRbacShare)) : 0
  return { rbacReserve, llmReserve: Math.min(Math.max(0, llmShardCount), Math.floor(limit * q.llmAuditShare)) }
}

/**
 * Select at most `budget` deterministic leads, first reserving `rbacFloor` slots for the best-ranked sibling / RBAC policy
 * leads, then filling the remainder from the whole deterministic pool. Preserves the deterministic-first rank order.
 */
function selectDeterministicWithRbacFloor(
  det: readonly CodeGuidedHypothesis[], budget: number, rbacFloor: number,
  pick: (pool: readonly CodeGuidedHypothesis[], n: number, pre: ReadonlyMap<string, number>) => CodeGuidedHypothesis[],
): CodeGuidedHypothesis[] {
  const limit = Math.max(0, budget)
  if (rbacFloor <= 0) return pick(det, limit, new Map())
  const floorPicks = new Set(pick(det.filter(isSiblingRbacDossier), Math.min(rbacFloor, limit), new Map()))
  const pre = new Map<string, number>()
  for (const h of floorPicks) if (h.appId) pre.set(h.appId, (pre.get(h.appId) ?? 0) + 1)
  const fill = new Set(pick(det.filter(h => !floorPicks.has(h)), limit - floorPicks.size, pre))
  return det.filter(h => floorPicks.has(h) || fill.has(h))
}

/**
 * Hypothesis cap for a sharded audit: the repo/budget-scaled {@link resolveWhiteBoxHypothesisCap}, raised to
 * `min(60, units * 3)` for multi-app orgs (> 10 units) only when no explicit / env cap is set and the run budget
 * is not what bounds the base cap (a budget-bound cap is never raised); then v10 scales it with unsatisfied
 * data-access obligations ({@link resolveObligationScaledHypothesisCap}: up to 80 by default, OOM ceiling 150).
 */
export function resolveShardedHypothesisCap(input: {
  readonly appCount: number; readonly budgetUsd?: number; readonly explicit?: number; readonly env?: Readonly<Record<string, string | undefined>>
  readonly obligationCount?: number
}): number {
  const base = resolveOrgHypothesisCap(input)
  return resolveObligationScaledHypothesisCap({ baseCap: base, obligationCount: input.obligationCount ?? 0, budgetUsd: input.budgetUsd, explicit: input.explicit, env: input.env }).cap
}

function resolveOrgHypothesisCap(input: {
  readonly appCount: number; readonly budgetUsd?: number; readonly explicit?: number; readonly env?: Readonly<Record<string, string | undefined>>
}): number {
  const repoCount = Math.max(1, input.appCount)
  const base = resolveWhiteBoxHypothesisCap({ repoCount, budgetUsd: input.budgetUsd, explicit: input.explicit, env: input.env })
  const envSet = (input.env ?? runtimeConfigEnv())[WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS.maxHypotheses]?.trim()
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

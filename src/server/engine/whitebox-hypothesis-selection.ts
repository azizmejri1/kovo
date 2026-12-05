/**
 * White-box dossier ranking primitives (evidence tier, code-traced / route-bound / deterministic classification,
 * deterministic-first ordering) and the XFF rate-limit verification hint. Strictly defensive QA framing; zero `RegExp`.
 */
import type { HypothesisEvidenceSource, VerificationHint } from './whitebox-dossiers.ts'

/**
 * Evidence tiers. v10 `data_access_obligation` (host-derived, code-audit work) leads.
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

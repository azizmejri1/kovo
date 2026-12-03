/**
 * C11-A Wave-2 continuation priority for the Option 7 v9 engine. Pure and deterministic; zero app or host literals.
 *
 * Wave-2 continuation slots (rounds x slice turns) are scarce. Two generic failure modes used to waste them:
 *   1. remainder / bucket cards whose active origins are Phase-0 `edge_protected` (HTTP 401 deployment-protection
 *      walls) won slots on Wave-1 noise even though nothing behind the wall is reachable unauthenticated;
 *   2. dedicated high-signal cards (deterministic white-box leads) with little Wave-1 dynamic signal never qualified.
 * This module excludes (or heavily penalizes) predominantly edge-protected cards and boosts cards by deterministic
 * white-box signal density: `high` sibling-guard diffs, CA-W1 corroborated (`signed_url_upload_policy` /
 * `xff_ratelimit_bypass`) and header-presence / missing-gateway leads, live extracted `Next-Action`
 * routes on the card's origins, and Wave-1 `401` / `201` auth-boundary responses. V10: confirmed SCA x config leads are
 * still counted (telemetry) but weigh zero, so dependency advisories never outrank or starve behavioral / code-audit leads.
 */
import type { CrownJewelAsset } from './asset-triage.ts'
import { canonicalOrigin, corroboratedLeadKind, isHeaderPresenceOrGatewayLead } from './asset-origin-split.ts'
export { countNextActionsByOrigin, normalizeEdgeProtectedOrigins } from './asset-origin-split.ts'

/** A card whose route share on edge-protected origins exceeds this is "predominantly edge-protected". */
export const WAVE2_EDGE_PROTECTED_SHARE = 0.5
/** Priority multiplier for a predominantly edge-protected card that still touched a live (non-edge) origin in Wave 1. */
export const WAVE2_EDGE_PENALTY_FACTOR = 0.25
/**
 * Per-signal weights and per-card caps for the white-box density boost (bounded so one noisy card cannot dominate).
 * `scaConfirmed` is 0 by design (V10): a dependency advisory alone never earns or outranks a Wave-2 slot.
 */
export const WAVE2_BOOST_WEIGHTS = { scaConfirmed: 0, highSiblingDiff: 3, corroboratedLead: 4, headerPresenceLead: 3, nextActionRoute: 2, authBoundary: 1 } as const
const MAX_COUNTED_LEADS = 4, MAX_COUNTED_NEXT_ACTIONS = 3, MAX_COUNTED_AUTH_BOUNDARY = 4

/** Share of the card's HTTP surface (routes, else listed origins) living on edge-protected origins; `0` when none are known. */
export function edgeProtectedShare(asset: Pick<CrownJewelAsset, 'origins' | 'routes'>, edgeProtected: ReadonlySet<string>): number {
  if (edgeProtected.size === 0) return 0
  const origins = asset.routes.length > 0 ? asset.routes.map(r => r.origin) : [...asset.origins]
  if (origins.length === 0) return 0
  return origins.filter(o => edgeProtected.has(canonicalOrigin(o))).length / origins.length
}

export interface Wave2WhiteboxSignal {
  readonly scaConfirmed: number; readonly highSiblingDiff: number; readonly nextActionRoutes: number; readonly authBoundary: number
  /** CA-W1: `signed_url_upload_policy` / `xff_ratelimit_bypass` corroborated leads (verified only by `verify_corroborated`). */
  readonly corroboratedLeads: number
  /** CA-W1: header-presence-only / missing-gateway leads NOT already counted as `high_sibling_diff` (no double boost). */
  readonly headerPresenceLeads: number
}

/** Deterministic white-box + auth-boundary signal carried by one card (each component capped). */
export function wave2WhiteboxSignal(
  asset: Pick<CrownJewelAsset, 'origins' | 'codeAuditHypotheses'>, nextActionsByOrigin: ReadonlyMap<string, number>, authBoundaryResponses: number,
): Wave2WhiteboxSignal {
  const hyps = asset.codeAuditHypotheses ?? []
  const nextActions = [...new Set(asset.origins.map(canonicalOrigin))].reduce((acc, o) => acc + (nextActionsByOrigin.get(o) ?? 0), 0)
  return {
    scaConfirmed: Math.min(MAX_COUNTED_LEADS, hyps.filter(h => h.leadSignal === 'confirmed_config_match').length),
    highSiblingDiff: Math.min(MAX_COUNTED_LEADS, hyps.filter(h => h.leadSignal === 'high_sibling_diff').length),
    corroboratedLeads: Math.min(MAX_COUNTED_LEADS, hyps.filter(h => corroboratedLeadKind(h) !== null).length),
    headerPresenceLeads: Math.min(MAX_COUNTED_LEADS, hyps.filter(h => h.leadSignal !== 'high_sibling_diff' && corroboratedLeadKind(h) === null && isHeaderPresenceOrGatewayLead(h)).length),
    nextActionRoutes: Math.min(MAX_COUNTED_NEXT_ACTIONS, nextActions),
    authBoundary: Math.min(MAX_COUNTED_AUTH_BOUNDARY, Math.max(0, Math.floor(authBoundaryResponses))),
  }
}

export function wave2BoostOf(signal: Wave2WhiteboxSignal): number {
  const w = WAVE2_BOOST_WEIGHTS
  return signal.scaConfirmed * w.scaConfirmed + signal.highSiblingDiff * w.highSiblingDiff + signal.corroboratedLeads * w.corroboratedLead
    + signal.headerPresenceLeads * w.headerPresenceLead + signal.nextActionRoutes * w.nextActionRoute + signal.authBoundary * w.authBoundary
}

export interface Wave2CandidateInput {
  readonly asset: CrownJewelAsset; readonly idx: number
  /** Wave-1/previous-slice dynamic signal (the coordinator's `signalScore`). */
  readonly score: number
  readonly wave2Slices: number; readonly scoreAtLastSlice: number
  /** Canonical origins this card actually reached on the wire. */
  readonly touchedOrigins: ReadonlySet<string>
  /** Distinct Wave-1 `401` / `201` auth-boundary responses on this card. */
  readonly authBoundaryResponses: number
}

export interface Wave2RankOptions {
  readonly edgeProtected: ReadonlySet<string>
  readonly nextActionsByOrigin: ReadonlyMap<string, number>
  readonly maxPicks: number
}

export type Wave2Ranked<T extends Wave2CandidateInput> = T & { readonly priority: number; readonly boost: number; readonly edgeShare: number }

/**
 * Rank Wave-2 continuation candidates. A card qualifies when it has dynamic signal OR deterministic white-box boost and,
 * after its first slice, only when its dynamic signal grew. Predominantly edge-protected cards are excluded unless Wave 1
 * reached a live (non-edge) origin from them, in which case their priority is multiplied by {@link WAVE2_EDGE_PENALTY_FACTOR}.
 * Sorted by priority (dynamic + boost) desc, then triage order.
 */
export function rankWave2Candidates<T extends Wave2CandidateInput>(candidates: readonly T[], opts: Wave2RankOptions): Array<Wave2Ranked<T>> {
  const out: Array<Wave2Ranked<T>> = []
  for (const c of candidates) {
    const edgeShare = edgeProtectedShare(c.asset, opts.edgeProtected)
    const edgeDominated = edgeShare > WAVE2_EDGE_PROTECTED_SHARE
    if (edgeDominated && ![...c.touchedOrigins].some(o => !opts.edgeProtected.has(canonicalOrigin(o)))) continue
    const boost = wave2BoostOf(wave2WhiteboxSignal(c.asset, opts.nextActionsByOrigin, c.authBoundaryResponses))
    if (c.score <= 0 && boost <= 0) continue
    if (c.wave2Slices > 0 && c.score <= c.scoreAtLastSlice) continue
    const priority = (c.score + boost) * (edgeDominated ? WAVE2_EDGE_PENALTY_FACTOR : 1)
    out.push({ ...c, priority, boost, edgeShare })
  }
  return out.sort((a, b) => b.priority - a.priority || a.idx - b.idx).slice(0, Math.max(0, opts.maxPicks))
}

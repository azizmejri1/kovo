/**
 * R3-05 `tenancy_canary` boundary extensions (pure, sync, fail-closed):
 *   - same-tenant horizontal peer isolation (`peerIsolation`): an equal, non-elevated peer reading/mutating the victim's
 *     fresh host-minted seed object that is absent from the peer's own collection baseline;
 *   - CWE-306 `unauthenticated_private_canary`: an anonymous read of a fresh seed object whose setup write was
 *     auth-guarded and whose parent collection (or a named non-victim tenant) is denied.
 */
import { AUTH_HDR_KEYS } from '../fact-graph/builder.ts'
import { isAuthDenied, isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { intraTenantRoleRank } from './intra-tenant-rbac-helpers.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-canary.ts'
import { isBetweenSeq, rawResponseContainsCanary, targetsExactObject } from './tenancy-secondary-fk.ts'
import {
  isAnonExchange, isDeniedOrNotFoundFact, isNamedTenant, normStr, oracleFactId, safeSerialize, sameConcreteTarget,
} from './tenancy-visibility.ts'

type Ex = TenancyCanaryExchange
const parentTemplate = (pf: FactExchange): string => pf.pathTemplate.replace(/\/[^/]+\/?$/, '')
const factOf = (graph: EvidenceFactGraph, ex: Ex): FactExchange | undefined => graph.exchangesById.get(oracleFactId(ex))
/** Truly credential-free anonymous exchange: anon labels, no auth-shaped header, no broker credential fingerprint. */
const isCredentialFreeAnon = (ex: Ex, f: FactExchange): boolean => isAnonExchange(ex) && !f.hasAuthHeaders && !normStr(ex.credentialFingerprint)

/**
 * Peer tier gate: both roles ranked, equal, and at most the plain member tier. An org admin/owner (or any elevated or
 * unranked role) reading a member's object is legitimate visibility, never a horizontal peer IDOR.
 */
export function assessPeerTier(victimRole: string | null | undefined, attackerRole: string | null | undefined): boolean {
  const rank = intraTenantRoleRank(attackerRole)
  return rank >= 0 && rank <= intraTenantRoleRank('member') && rank === intraTenantRoleRank(victimRole)
}

export interface PeerIsolationInput {
  readonly input: TenancyCanaryInput
  readonly graph: EvidenceFactGraph
  readonly pending: readonly Ex[]
  readonly anon: readonly Ex[]
  readonly anchor: Ex
  readonly probeFact: FactExchange
  readonly attackerPersona: string
  readonly victimId: string
  /** `isCanonicalUnfilteredReadSingle` (injected: tenancy-canary.ts imports this module). */
  readonly isCanonical: (ex: Ex, fact: FactExchange, forbiddenTokens: readonly string[]) => boolean
}

/** Peer negative controls (after the boundary witness); returns the reject code, or null when every control holds. */
export function assessPeerIsolation(w: PeerIsolationInput): string | null {
  const { victimCanary } = w.input
  const isAttacker = (ex: Ex): boolean => !isAnonExchange(ex) && normStr(ex.actorPersona) === w.attackerPersona
  const victim = normStr(w.anchor.actorPersona)
  // Any non-victim principal's other 2xx response listing the fresh object proves a shared team/org resource.
  for (const ex of w.pending) {
    const f = factOf(w.graph, ex)
    if (!f || f.exchangeId === w.probeFact.exchangeId || isAnonExchange(ex) || normStr(ex.actorPersona) === victim) continue
    if (!isHttp2xx(f.status)) continue
    if (targetsExactObject(ex, w.victimId, f)) continue
    if ([victimCanary, w.victimId].some(t => rawResponseContainsCanary(ex, t))) return 'shared_tenant_resource'
  }
  // The peer's own unfiltered parent-collection read, between the victim anchor and the probe, must exist (and,
  // per the scan above, omit the object): an org-wide collection would list it.
  const b = w.input.attackerBaselineExchange, bf = b ? factOf(w.graph, b) : undefined
  if (!b || !bf || !isAttacker(b) || !isBetweenSeq(b, w.anchor, w.input.probeExchange)) return 'missing_attacker_baseline_control'
  if (!isHttp2xx(bf.status) || bf.semanticOutcome !== 'ok' || bf.hasTypedDenialError) return 'missing_attacker_baseline_control'
  if (bf.pathTemplate !== parentTemplate(w.probeFact) || !w.isCanonical(b, bf, [w.victimId, victimCanary])) {
    return 'missing_attacker_baseline_control'
  }
  const anonDenied = w.anon.some(a => {
    const f = factOf(w.graph, a)
    return !!f && sameConcreteTarget(f, w.probeFact) && isAuthDenied(f)
  })
  return anonDenied ? null : 'missing_same_object_anon_control'
}

/**
 * CWE-306 claim shape; returns the reject code or null. The seed anchor must be an authenticated 2xx POST/PUT write (never
 * a read-shaped or public page) and the probe truly credential-free: no auth-shaped header, no broker fingerprint, and
 * none of the victim's credential values (or their bearer / cookie parts) anywhere in the probe request.
 */
export function assessUnauthClaim(anchor: Ex, anchorFact: FactExchange, probe: Ex, probeFact: FactExchange): string | null {
  const write = ['POST', 'PUT'].includes(anchorFact.method.toUpperCase()) && !anchorFact.isReadOperation && isHttp2xx(anchorFact.status)
  if (!write || isAnonExchange(anchor)) return 'victim_anchor_unverified'
  if (!isCredentialFreeAnon(probe, probeFact)) return 'invalid_tenant_attribution'
  const sent = [probeFact.pathAndQuery, safeSerialize(probe.requestHeaders ?? {}), safeSerialize(probe.requestBody ?? '')].join('\n')
  const secrets = Object.entries(anchor.requestHeaders ?? {}).filter(([k]) => AUTH_HDR_KEYS.has(k.trim().toLowerCase()))
    .flatMap(([, v]) => [v, ...v.split(/[;\s]+/), ...v.split(/[;\s]+/).map(part => part.slice(part.indexOf('=') + 1))])
    .map(v => v.trim()).filter(v => v.length >= 8)
  return secrets.some(v => sent.includes(v)) ? 'invalid_tenant_attribution' : null
}

/**
 * CWE-306 private-object witness: an anonymous 401/403 on the victim's setup-write operation AND either an anonymous
 * 401/403 read of the probe's parent collection or a named non-victim tenant denied on the probed object. Returns the
 * witness exchange id, or null (a public route / public-by-design object never yields one).
 */
export function assessUnauthPrivateWitness(
  graph: EvidenceFactGraph, pool: readonly Ex[], setupFact: FactExchange, probeFact: FactExchange, victimTenant: string,
): string | null {
  let setupGuarded = false, witness: string | null = null
  for (const ex of pool) {
    const f = factOf(graph, ex), tenant = normStr(ex.actorTenant)
    if (!f || f.exchangeId === probeFact.exchangeId) continue
    if (isCredentialFreeAnon(ex, f)) {
      if (f.operationKey === setupFact.operationKey && isAuthDenied(f)) setupGuarded = true
      if (f.isReadOperation && isAuthDenied(f) && f.pathTemplate === parentTemplate(probeFact)) witness ??= ex.exchangeId
    } else if (!isAnonExchange(ex) && isNamedTenant(tenant) && tenant !== victimTenant && sameConcreteTarget(f, probeFact) && isDeniedOrNotFoundFact(f)) {
      witness ??= ex.exchangeId
    }
  }
  return setupGuarded ? witness : null
}

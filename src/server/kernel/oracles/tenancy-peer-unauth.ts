/**
 * R3-05 `tenancy_canary` boundary extensions (pure, sync, fail-closed):
 *   - same-tenant horizontal peer isolation (`peerIsolation`): an equal, non-elevated peer reading/mutating the victim's
 *     fresh host-minted seed object that is absent from the peer's own collection baseline;
 *   - CWE-306 `unauthenticated_private_canary`: an anonymous read of a fresh seed object whose setup write was
 *     auth-guarded and whose parent collection (or a named non-victim tenant) is denied.
 */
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
/** Transport headers that never carry a principal; every other anchor header may (custom identity headers). */
const BENIGN_HDRS: ReadonlySet<string> = new Set(['accept', 'accept-encoding', 'accept-language', 'content-type', 'content-length',
  'user-agent', 'host', 'origin', 'referer', 'connection', 'cache-control', 'pragma', 'x-requested-with'])
const MORE_KEYS: ReadonlySet<string> = new Set(['has_more', 'hasmore', 'has_next', 'hasnext', 'has_next_page', 'hasnextpage', 'next',
  'next_cursor', 'nextcursor', 'next_page', 'nextpage', 'next_page_token', 'nextpagetoken', 'next_url', 'nexturl', 'next_link', 'nextlink'])
const TOTAL_KEYS: ReadonlySet<string> = new Set(['total', 'total_count', 'totalcount', 'count', 'total_items', 'totalitems'])
type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => !!v && typeof v === 'object' && !Array.isArray(v)
/**
 * R3-05 review: a truncated page (Link rel=next, a has-more flag / next cursor, or a total above the listed rows) cannot
 * prove the object is absent from the peer's collection: a team-shared object may simply sit on a later page.
 */
function isTruncatedPage(ex: Ex, f: FactExchange): boolean {
  if (Object.entries(ex.responseHeaders ?? {}).some(([k, v]) => k.trim().toLowerCase() === 'link' && /rel="?next/i.test(String(v)))) return true
  if (!isRec(f.responseJson)) return false
  const levels = [f.responseJson, ...Object.values(f.responseJson).filter(isRec)]
  const rows = Math.max(0, ...levels.flatMap(o => Object.values(o).filter(Array.isArray).map(a => a.length)))
  return levels.some(o => Object.entries(o).some(([k, v]) => {
    const key = k.trim().toLowerCase()
    if (MORE_KEYS.has(key)) return v === true || (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && v > 0)
    return TOTAL_KEYS.has(key) && typeof v === 'number' && v > rows
  }))
}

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
  if (!isHttp2xx(bf.status) || bf.semanticOutcome !== 'ok' || bf.hasTypedDenialError || isTruncatedPage(b, bf)) {
    return 'missing_attacker_baseline_control'
  }
  if (bf.pathTemplate !== parentTemplate(w.probeFact) || !w.isCanonical(b, bf, [w.victimId, victimCanary])) {
    return 'missing_attacker_baseline_control'
  }
  const anonDenied = w.anon.some(a => {
    const f = factOf(w.graph, a)
    return !!f && sameConcreteTarget(f, w.probeFact) && isAuthDenied(f)
  })
  return anonDenied ? null : 'missing_same_object_anon_control'
}

/** Credential-named query keys / probe headers (normalized to [a-z0-9]): an anon probe may not authenticate out of band. */
const CRED_KEYS: ReadonlySet<string> = new Set(['key', 'sid', 'sig', 'pat', 'auth'])
const CRED_FRAGS: readonly string[] = ['token', 'apikey', 'authoriz', 'session', 'secret', 'signature', 'credential', 'passw', 'jwt', 'bearer']
const isCredName = (k: string): boolean => {
  const n = k.toLowerCase().replace(/[^a-z0-9]/g, '')
  return CRED_KEYS.has(n) || CRED_FRAGS.some(f => n.includes(f))
}
const credParts = (v: string): string[] => [v, ...v.split(/[;\s]+/), ...v.split(/[;\s]+/).map(part => part.slice(part.indexOf('=') + 1))]

/**
 * CWE-306 claim shape; returns the reject code or null. The seed anchor must be an authenticated 2xx POST/PUT write (never
 * a read-shaped or public page) and the probe truly credential-free: no auth-shaped header, no broker fingerprint, no
 * resent anchor header, no credential-named query key or header, and no principal's header value (or its bearer / cookie
 * parts) anywhere in the probe request.
 */
export function assessUnauthClaim(anchor: Ex, anchorFact: FactExchange, probe: Ex, probeFact: FactExchange, input: TenancyCanaryInput): string | null {
  const write = ['POST', 'PUT'].includes(anchorFact.method.toUpperCase()) && !anchorFact.isReadOperation && isHttp2xx(anchorFact.status)
  if (!isCredentialFreeAnon(probe, probeFact)) return 'invalid_tenant_attribution'
  if (!write || isAnonExchange(anchor)) return 'victim_anchor_unverified'
  // R3-05 review: the victim's principal may ride in a custom (non AUTH_HDR_KEYS) header; the probe may not resend any
  // non-transport header the anchor carried (any value), nor any anchor header value anywhere in its request.
  const nonBenign = (ex: Ex): [string, string][] => Object.entries(ex.requestHeaders ?? {}).filter(([k]) => !BENIGN_HDRS.has(k.trim().toLowerCase()))
  const names = new Set(nonBenign(anchor).map(([k]) => k.trim().toLowerCase()))
  if (nonBenign(probe).some(([k]) => names.has(k.trim().toLowerCase()) || isCredName(k))) return 'invalid_tenant_attribution'
  // R3-05 review (wiring): a query-string credential (`?access_token=`) or ANY principal's credential value (a teammate's
  // token, not only the anchor's) smuggled into the path, a header, or the body authenticates the "anonymous" probe.
  const query = probeFact.pathAndQuery.split('#', 1)[0]?.split('?').slice(1).join('?') ?? ''
  if (query.split('&').some(kv => isCredName(kv.split('=', 1)[0] ?? ''))) return 'invalid_tenant_attribution'
  const sent = [probeFact.pathAndQuery, safeSerialize(probe.requestHeaders ?? {}), safeSerialize(probe.requestBody ?? '')].join('\n')
  const principals = [anchor, input.victimSetupExchange, input.attackerBaselineExchange, input.afterReadExchange, ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []), ...(input.transcript ?? [])]
    .filter((ex): ex is Ex => !!ex && ex !== probe && (!isAnonExchange(ex) || !!normStr(ex.credentialFingerprint)))
  const secrets = principals.flatMap(ex => nonBenign(ex).flatMap(([, v]) => credParts(String(v)))).map(v => v.trim()).filter(v => v.length >= 8)
  return secrets.some(v => sent.includes(v)) ? 'invalid_tenant_attribution' : null
}

/**
 * CWE-306 private-object witness: an anonymous 401/403 on the victim's setup-write operation AND either an anonymous
 * 401/403 read of the probe's parent collection or a named non-victim tenant denied on the probed object. Returns the
 * witness exchange id, or null (a public route / public-by-design object never yields one).
 * R3-05 review: a tenant denial counts only after the setup write (a pre-creation 404 on a predictable id proves nothing)
 * and only while the object is unmutated since setup; any non-victim tenant reading the object 2xx voids the witness.
 */
export function assessUnauthPrivateWitness(
  graph: EvidenceFactGraph, pool: readonly Ex[], setupFact: FactExchange, probeFact: FactExchange, victimTenant: string,
): string | null {
  let setupGuarded = false, witness: string | null = null, tenantWitness: string | null = null, objectMutated = false
  const objPath = (x: FactExchange): string => x.pathAndQuery.split(/[?#]/, 1)[0] ?? ''
  for (const ex of pool) {
    const f = factOf(graph, ex), tenant = normStr(ex.actorTenant)
    if (!f || f.exchangeId === probeFact.exchangeId) continue
    const afterSetup = f.seq > setupFact.seq
    if (afterSetup && !f.isReadOperation && isHttp2xx(f.status) && objPath(f) === objPath(probeFact)) objectMutated = true
    if (!isAnonExchange(ex) && tenant !== victimTenant && isHttp2xx(f.status) && sameConcreteTarget(f, probeFact)) return null
    if (isCredentialFreeAnon(ex, f)) {
      if (f.operationKey === setupFact.operationKey && isAuthDenied(f)) setupGuarded = true
      if (f.isReadOperation && isAuthDenied(f) && f.pathTemplate === parentTemplate(probeFact)) witness ??= ex.exchangeId
    } else if (!isAnonExchange(ex) && isNamedTenant(tenant) && tenant !== victimTenant && afterSetup && sameConcreteTarget(f, probeFact)
      && isDeniedOrNotFoundFact(f)) {
      tenantWitness ??= ex.exchangeId
    }
  }
  return setupGuarded ? witness ?? (objectMutated ? null : tenantWitness) : null
}

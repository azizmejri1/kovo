/**
 * Universal Precision Primitive 2 (W2-P2): the `RootViolationEdge` quotient and blast-radius rollup.
 *
 * Many confirmed downstream effects often share ONE broken upstream boundary (a capability minted past an
 * authz check, a revoked credential still honored, a forged principal accepted). This module extracts that
 * root edge structurally from a dedup subject, decides when two subjects share it (strict D2=B root-hop
 * origins, compatible root-hop vuln family, same boundary class + root route, and no conflicting identity
 * anchors), ranks terminal impact so the highest-impact effect becomes the primary finding, and rolls the
 * remaining lateral effects up into a bounded, deterministic blast radius.
 *
 * Root-hop identity is terminal-independent: the root is the EARLIEST persona-originated privilege-crossing
 * capability mint in the terminal's causal ancestry (`selectPersonaRootMintHop`, shared with the composite
 * `rootMintSpec`), else the LAST capability-minting ancestor; its family comes from that hop's own
 * `proofReceipt.vulnClass` (wildcard when absent), and its anchors are host-verified only (`hopActors`
 * principal, hop `entityId`, concrete root target, with in-chain response-minted ids scrubbed) — never
 * per-run opaque capability handles or digests.
 *
 * Pure: zero I/O, zero module-level mutable state, no app- or route-specific knowledge.
 */
import { dedupeCweFamiliesFor, lookupVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import { normalizeEndpointTemplate, normalizeOrigin } from './finding-fingerprint.ts'
import type { VerifyTranscriptLike } from './origin-policy.ts'
import type { DedupPolicy, DedupSubject } from './spi.ts'

export type RootViolationBoundaryClass =
  | 'acquired_capability_lineage'
  | 'revoked_credential_reuse'
  | 'forged_principal'
  | 'cross_tenant_mint'
  | 'authz_boundary'

export interface RootViolationEdge {
  readonly origin: string
  readonly rootStepMethod: string | null
  readonly rootStepRouteTemplate: string
  readonly boundaryClass: RootViolationBoundaryClass
  readonly sourcePrincipal: string | null
  readonly targetAuthority: string | null
  readonly acquiredCapabilityKind: string | null
  /** Canonical family of the ROOT hop's own verified class; `null` is a wildcard (compatible with any family). */
  readonly vulnFamily: string | null
  readonly identityEvidenceKey?: string | null
}

export interface BlastRadiusImpact {
  readonly origin: string
  readonly method: string | null
  readonly routeTemplate: string
  readonly terminalOracleFamily?: string | null
  readonly impactRank: number
  readonly findingId?: string
}

const BOUNDARY_CLASSES: ReadonlySet<string> = new Set<RootViolationBoundaryClass>([
  'acquired_capability_lineage', 'revoked_credential_reuse', 'forged_principal', 'cross_tenant_mint', 'authz_boundary',
])
/** Boundary classes whose identity is the credential itself, so a shared auth route may still be the root. */
const CREDENTIAL_LINEAGE_CLASSES: ReadonlySet<string> = new Set(['revoked_credential_reuse', 'forged_principal'])
/** Boundary classes representing a credential / session mint root. */
const MINT_BOUNDARY_CLASSES: ReadonlySet<string> = new Set<RootViolationBoundaryClass>([
  'acquired_capability_lineage',
  'cross_tenant_mint',
])
/** Per-run opaque capability handle prefix (`cap:hop_<id>:<slot>`), never a semantic capability kind. */
const OPAQUE_CAP_HANDLE_RE = /^cap:/i
/** Host-bound principal authority token (`principal:<tenant>:<role>` -> tenant scope `principal:<tenant>`). */
const PRINCIPAL_TENANT_SCOPE_RE = /^principal:([^:\s]+)(?::.*)?$/i
const SHARED_AUTH_UTILITY_ROUTE_RE =
  /^(?:\/(?:api|v\d+)(?:\/v\d+)?)?(?:\/(?:login|logout|me|health|healthz|token|session)|\/oauth\/token|\/auth(?:\/(?:login|logout|callback|token|session|me|refresh))?)$/i
const LEADING_VERB_RE = /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE)\s+(.+)$/i
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])
const TIER_RANK: Readonly<Record<string, number>> = { exec_or_mutation: 4, secret_read: 3, data_read: 2, metadata_read: 1 }
const SEVERITY_RANK: Readonly<Record<string, number>> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1 }
const EXEC_OR_MUTATION_LABEL_RE =
  /(?:^|_)(?:exec|rce|command|cmdi|admin|privesc|privilege|escalation|mutation|mutate|write|tamper|takeover|delete|destructive)(?:_|$)/
const SECRET_LABEL_RE = /(?:^|_)(?:secrets?|credentials?|keys?|tokens?|passwords?)(?:_|$)/
const DATA_LABEL_RE = /(?:^|_)(?:cross_tenant|tenant|private|pii|data|bola|idor|disclosure|exposure|leak|read)(?:_|$)/

/** True for shared login/logout/health/session/token/auth utility routes that never make a shared root by themselves. */
export function isGenericSharedAuthOrUtilityEndpoint(normalizedEndpoint: string): boolean {
  const trimmed = normalizedEndpoint.trim()
  if (!trimmed) return false
  const clean = trimmed.length > 1 ? trimmed.replace(/\/+$/, '') : trimmed
  return SHARED_AUTH_UTILITY_ROUTE_RE.test(clean)
}

const text = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)

/**
 * Host `hopActors` marker for a hop whose resolved exchanges were ALL observed credentialless (no persona, no
 * capability, no host-bound identity, no credential-bearing header). Distinct from `null`, which means unknown.
 */
export const UNAUTHENTICATED_HOP_ACTOR = 'unauthenticated'

/** True for the host `'unauthenticated'` hop-actor marker (case-insensitive). The single authoritative check. */
export const isUnauthenticatedActor = (actor: unknown): boolean =>
  typeof actor === 'string' && actor.trim().toLowerCase() === UNAUTHENTICATED_HOP_ACTOR

/**
 * Replay / ledger persona for a host hop actor: `null` for the `'unauthenticated'` marker (faithful credentialless
 * replay; the marker is never a persona handle and never falls back to a default persona), else `actor ?? fallback`.
 */
export function personaForHopActor<F extends string | null>(actor: string | null | undefined, fallback: F): string | F | null {
  return isUnauthenticatedActor(actor) ? null : (actor ?? fallback)
}

/** Request header names that carry a credential (names only; values are never read). */
const CREDENTIAL_HEADER_NAME_RE = /^(?:(?:proxy-)?authorization|cookie|(?:x-)?(?:api|auth|access|session|bearer|jwt|token|secret|csrf|xsrf)[-_]?(?:key|token|id|secret)?)$/i

/**
 * True when an observed exchange carries no credential: every identity marker (persona handle, capability handle,
 * host-bound tenant / role / label, session) is empty AND `headerNames` was observed (non-null) with no
 * credential-bearing header name. An unobserved header map (`null`) is never treated as credentialless.
 */
export function isCredentiallessExchange(identityMarkers: readonly unknown[], headerNames: Iterable<string> | null | undefined): boolean {
  if (!headerNames || identityMarkers.some(m => (Array.isArray(m) ? m.length > 0 : Boolean(text(m))))) return false
  for (const name of headerNames) if (CREDENTIAL_HEADER_NAME_RE.test(String(name).trim())) return false
  return true
}
const snake = (v: unknown): string => (text(v) ?? '').toLowerCase().replace(/[\s-]+/g, '_')
const cmp = (x: string, y: string): number => (x < y ? -1 : x > y ? 1 : 0)

function methodToken(raw: unknown): string | null {
  const upper = text(raw)?.toUpperCase() ?? null
  return upper && upper !== 'ANY' ? upper : null
}

function parseRoute(rawPath: unknown, rawMethod: unknown): { method: string | null; route: string; concrete: string } | null {
  const trimmed = text(rawPath)
  if (!trimmed) return null
  const verb = LEADING_VERB_RE.exec(trimmed)
  const path = (verb?.[2] ?? trimmed).trim()
  const route = normalizeEndpointTemplate(path)
  // Concrete root target (scheme/host, query, and trailing slash stripped); differs from `route` only when it names an entity.
  const bare = path.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]+/i, '').split(/[?#]/, 1)[0]!.replace(/\/{2,}/g, '/').replace(/\/+$/, '').toLowerCase()
  const concrete = bare.startsWith('/') ? bare : `/${bare}`
  return { method: verb?.[1] ? verb[1].toUpperCase() : methodToken(rawMethod), route, concrete }
}

/** Canonical vuln family: the taxonomy dedupe family of a class label, else the CWE's derived family set. */
function canonicalVulnFamily(vulnClass: unknown, cwe?: unknown): string | null {
  const label = text(vulnClass)
  if (label) return lookupVulnTaxonomy(label)?.dedupeFamily ?? snake(label)
  const families = dedupeCweFamiliesFor(text(cwe))
  return families && families.size > 0 ? [...families].sort().join('+') : null
}

interface HopLike {
  hopId?: unknown
  entityId?: unknown
  target?: { origin?: unknown; method?: unknown; pathAndQuery?: unknown } | null
  producedCapabilities?: unknown
  proofReceipt?: { vulnClass?: unknown } | null
}

interface ReceiptLike {
  hops: HopLike[]
  causalEdges?: unknown
  terminalImpact?: { terminalHopId?: unknown } | null
  terminalVulnClass?: unknown
  terminalOracleFamily?: unknown
}

function receiptOf(subject: DedupSubject): ReceiptLike | null {
  const r = subject.compositeReceipt as Partial<ReceiptLike> | null | undefined
  return r && typeof r === 'object' && Array.isArray(r.hops) && r.hops.length > 0 ? (r as ReceiptLike) : null
}

function terminalHopOf(receipt: ReceiptLike): HopLike | undefined {
  const termId = text(receipt.terminalImpact?.terminalHopId)
  return (termId ? receipt.hops.find(h => h?.hopId === termId) : undefined) ?? receipt.hops[receipt.hops.length - 1]
}

interface CausalEdgeLike { kind?: unknown; fromHopId?: unknown; toHopId?: unknown; capabilityHandle?: unknown; sourceCapabilityId?: unknown }

const causalEdgesOf = (receipt: ReceiptLike): CausalEdgeLike[] =>
  (Array.isArray(receipt.causalEdges) ? receipt.causalEdges : []).filter((e): e is CausalEdgeLike => Boolean(e) && typeof e === 'object')

/**
 * Hop ids in the terminal's causal ancestry (transitive `fromHopId` predecessors over every causal edge
 * kind). Falls back deterministically to every hop listed before the terminal when the receipt declares
 * no edge reaching the terminal.
 */
function terminalAncestorHopIds(receipt: ReceiptLike, terminal: HopLike | undefined): Set<string> {
  const termId = text(terminal?.hopId)
  const predecessors = new Map<string, string[]>()
  for (const e of causalEdgesOf(receipt)) {
    const from = text(e.fromHopId), to = text(e.toHopId)
    if (from && to && from !== to) predecessors.set(to, [...(predecessors.get(to) ?? []), from])
  }
  const out = new Set<string>()
  const queue = termId ? [...(predecessors.get(termId) ?? [])] : []
  while (queue.length > 0) {
    const id = queue.shift()!
    if (id === termId || out.has(id)) continue
    out.add(id)
    queue.push(...(predecessors.get(id) ?? []))
  }
  if (out.size > 0) return out
  const termIndex = terminal ? receipt.hops.indexOf(terminal) : receipt.hops.length
  for (const hop of receipt.hops.slice(0, termIndex < 0 ? receipt.hops.length : termIndex)) {
    const id = text(hop?.hopId)
    if (id) out.add(id)
  }
  return out
}

/** Hop ids that mint a capability (`value_binding` source with a capability) vs. only feed a derived crypto binding. */
function capabilitySourceHopIds(receipt: ReceiptLike): { minted: Set<string>; derivedOnly: Set<string> } {
  const minted = new Set<string>(), derived = new Set<string>()
  for (const e of causalEdgesOf(receipt)) {
    const from = text(e.fromHopId)
    if (!from) continue
    if (e.kind === 'value_binding' && text(e.capabilityHandle)) minted.add(from)
    else if (e.kind === 'derived_crypto_binding' && text(e.sourceCapabilityId)) derived.add(from)
  }
  return { minted, derivedOnly: new Set([...derived].filter(id => !minted.has(id))) }
}

/**
 * Root-hop candidates, most authoritative first: the earliest persona-originated privilege-crossing mint
 * (`selectPersonaRootMintHop`), then the LAST capability-minting hop in the terminal's causal ancestry over
 * earlier hops, and a hop that only sources a `derived_crypto_binding` (a prerequisite key/material lookup)
 * ranks behind every real capability/session mint.
 */
function rootHopCandidates(receipt: ReceiptLike, terminal: HopLike | undefined, subject: RootMintSubject): HopLike[] {
  const ancestry = terminalAncestorHopIds(receipt, terminal)
  const { minted, derivedOnly } = capabilitySourceHopIds(receipt)
  const mints: HopLike[] = [], lookups: HopLike[] = []
  for (const hop of receipt.hops) {
    if (!hop || typeof hop !== 'object' || hop === terminal) continue
    const id = text(hop.hopId) ?? ''
    if (!ancestry.has(id)) continue
    if (hasProducedCapability(hop) || minted.has(id)) mints.push(hop)
    else if (derivedOnly.has(id)) lookups.push(hop)
  }
  const persona = selectPersonaRootMintHop(receipt, subject.hopActors, subject.callerDenials)
  return [...(persona ? [persona] : []), ...mints.reverse().filter(h => h !== persona), ...lookups.reverse()]
}

type HopActorsLike = Readonly<Record<string, string | null>> | null | undefined

/** Host-resolved persona of a hop; per-run opaque capability handles (`cap:*`) are never an identity anchor. */
function hostPrincipalOfActors(actors: HopActorsLike, hop: HopLike | undefined): string | null {
  const id = text(hop?.hopId)
  const raw = id && actors && typeof actors === 'object' ? text((actors as Record<string, unknown>)[id]) : null
  return raw && !/^cap:/i.test(raw) ? raw.toLowerCase() : null
}
const hostPrincipalOf = (subject: DedupSubject, hop: HopLike): string | null => hostPrincipalOfActors(subject.hopActors, hop)

/** A host-observed clean `401`/`403` for `principal` on `METHOD route` (privilege-crossing evidence, R3-iii). */
export interface CallerDenial {
  readonly principal: string
  readonly method?: string | null
  readonly route: string
}

/** Dedup subject plus the optional host-observed caller denials the root-mint selector reads. */
export interface RootMintSubject extends DedupSubject {
  readonly callerDenials?: readonly CallerDenial[] | null
  /** Host-observed `principal:<tenant>:<role>` per hop id (`evidence.hopPrincipals`); anchors unauthenticated root mints. */
  readonly hopPrincipals?: HopPrincipalMap | null
}

/** Hop ids reachable from `fromId` over `value_binding` edges only (the minted credential's lineage). */
function valueBindingDescendants(receipt: ReceiptLike, fromId: string): Set<string> {
  const out = new Set<string>(), queue = [fromId]
  while (queue.length > 0) {
    const id = queue.shift()!
    for (const e of causalEdgesOf(receipt)) {
      const to = text(e.toHopId)
      if (e.kind === 'value_binding' && text(e.fromHopId) === id && to && to !== fromId && !out.has(to)) { out.add(to); queue.push(to) }
    }
  }
  return out
}

/**
 * Earliest persona-originated privilege-crossing root mint: walking the terminal's causal ancestry earliest-first,
 * the first non-generic hop `H` that (R1) mints a capability, (R2) is called by a host persona (never a `cap:`
 * DAG-minted credential, so downstream signed-URL / secondary mints are skipped), and (R3) is the `value_binding`
 * ancestor of the terminal's credential with privilege-crossing evidence: (i) a verified `proofReceipt.vulnClass`,
 * (ii) a minted-credential consumer resolving to a different host principal, or (iii) a clean 401/403 for `H`'s
 * caller (or `'unauthenticated'`) on a downstream route the minted credential passes. A host-observed `'unauthenticated'` caller qualifies
 * under the same R1/R3 gates (a credentialless mint whose lineage crosses a boundary); an unauthenticated consumer
 * never counts as R3-ii crossing evidence. `null` when `hopActors` is absent or nothing qualifies.
 */
export function selectPersonaRootMintHop(rawReceipt: unknown, hopActors: HopActorsLike, callerDenials?: readonly CallerDenial[] | null): HopLike | null {
  const receipt = receiptOf({ origin: null, compositeReceipt: rawReceipt })
  if (!receipt || !hopActors || typeof hopActors !== 'object') return null
  const terminal = terminalHopOf(receipt)
  const ancestry = terminalAncestorHopIds(receipt, terminal)
  const { minted } = capabilitySourceHopIds(receipt)
  const byId = new Map(receipt.hops.filter(h => text(h?.hopId)).map(h => [text(h.hopId)!, h]))
  const termId = text(terminal?.hopId)
  for (const hop of receipt.hops) {
    const id = text(hop?.hopId)
    if (!id || hop === terminal || !ancestry.has(id) || !(minted.has(id) || hasProducedCapability(hop))) continue // R1
    const parsed = parseRoute(hop.target?.pathAndQuery, hop.target?.method)
    if (!parsed || isGenericSharedAuthOrUtilityEndpoint(parsed.route)) continue
    const caller = hostPrincipalOfActors(hopActors, hop)
    if (!caller) continue // R2 (a host persona, or the host-observed `'unauthenticated'` marker gated by R3 below)
    const lineage = valueBindingDescendants(receipt, id)
    if (!termId || !lineage.has(termId)) continue // R3: the terminal's credential descends from H
    if (text(hop.proofReceipt?.vulnClass)) return hop // R3-i
    const crossesPrincipal = causalEdgesOf(receipt).some(e => e.kind === 'value_binding' && text(e.fromHopId) === id && text(e.capabilityHandle)
      && (p => p !== null && p !== caller && !isUnauthenticatedActor(p))(hostPrincipalOfActors(hopActors, byId.get(text(e.toHopId) ?? ''))))
    if (crossesPrincipal) return hop // R3-ii
    const deniedDownstream = (callerDenials ?? []).some(d => {
      const dp = text(d?.principal)?.toLowerCase()
      return (dp === caller || isUnauthenticatedActor(dp)) && [...lineage].some(down => {
        const r = parseRoute(byId.get(down)?.target?.pathAndQuery, byId.get(down)?.target?.method)
        const dm = methodToken(d.method)
        return Boolean(r && r.route === normalizeEndpointTemplate(d.route) && (!dm || !r.method || dm === r.method))
      })
    })
    if (deniedDownstream) return hop // R3-iii
  }
  return null
}

const MAX_CALLER_DENIALS = 32

/** Host-bound identity fields a signed transcript request carries beyond `VerifyTranscriptLike` (read structurally). */
interface TranscriptRequestIdentityLike {
  readonly personaHandle?: string | null
  readonly consumedCapabilityId?: string | null
  readonly derivedFromCapabilityId?: string | null
  readonly actorRoleLabel?: string | null
  readonly actorTenant?: string | null
  readonly actorPrivilege?: string | null
  readonly headers?: Readonly<Record<string, string>> | null
}

/** Host principal of a transcript request: its persona handle, else `'unauthenticated'` when observed credentialless. */
function requestPrincipal(raw: unknown): string | null {
  const req = (raw && typeof raw === 'object' ? raw : {}) as TranscriptRequestIdentityLike
  const persona = text(req.personaHandle)?.toLowerCase()
  if (persona) return persona
  const headers = req.headers && typeof req.headers === 'object' ? Object.keys(req.headers) : null
  return isCredentiallessExchange([req.consumedCapabilityId, req.derivedFromCapabilityId, req.actorRoleLabel, req.actorTenant, req.actorPrivilege], headers)
    ? UNAUTHENTICATED_HOP_ACTOR
    : null
}

/**
 * Host-observed clean 401/403 responses per host persona (never `cap:` handles), deduplicated and bounded; a request
 * observed credentialless records principal `'unauthenticated'`.
 */
function callerDenialsFromTranscript(proof: VerifyTranscriptLike | null | undefined): CallerDenial[] {
  const out = new Map<string, CallerDenial>()
  for (const rec of proof?.transcriptRecords ?? []) {
    const principal = requestPrincipal(rec?.request)
    const parsed = parseRoute(rec?.request?.pathAndQuery, rec?.request?.method)
    if (!principal || /^cap:/i.test(principal) || !parsed || (rec?.response?.status !== 401 && rec?.response?.status !== 403)) continue
    out.set(`${principal} ${parsed.method ?? ''} ${parsed.route}`, Object.freeze({ principal, method: parsed.method, route: parsed.route }))
  }
  return [...out.entries()].sort(([a], [b]) => cmp(a, b)).slice(0, MAX_CALLER_DENIALS).map(([, d]) => d)
}

/** Host-observed principal key (`principal:<tenant>:<role>`) per hop id: the hop's first signed request carrying a host-bound tenant. */
export type HopPrincipalMap = Readonly<Record<string, string>>

/**
 * `principal:<tenant>:<role>` of every composite hop whose cited exchanges carry a host-bound tenant (`actorTenant`,
 * server-bound for capability-injected credentials); role is `*` when the host bound none. Empty without a receipt.
 */
function hopPrincipalsFromTranscript(evidence: Record<string, unknown>, proof: VerifyTranscriptLike | null | undefined): Record<string, string> {
  const receipt = receiptOf({ origin: null, compositeReceipt: evidence.compositeReceipt })
  const byExchange = new Map<string, TranscriptRequestIdentityLike>()
  for (const rec of proof?.transcriptRecords ?? []) {
    if (text(rec?.exchangeId) && rec?.request && typeof rec.request === 'object') byExchange.set(text(rec.exchangeId)!, rec.request as TranscriptRequestIdentityLike)
  }
  const out: Record<string, string> = {}
  for (const hop of receipt && byExchange.size > 0 ? receipt.hops : []) {
    const id = text(hop?.hopId)
    const ids = Array.isArray((hop as { exchangeIds?: unknown })?.exchangeIds) ? (hop as { exchangeIds: unknown[] }).exchangeIds : []
    const req = ids.map(x => byExchange.get(text(x) ?? '')).find(r => text(r?.actorTenant))
    if (id && req) out[id] = `principal:${snake(req.actorTenant)}:${snake(req.actorPrivilege) || '*'}`
  }
  return out
}

/**
 * `evidence` plus the proof transcript's host-observed root-anchor facts: caller denials (`evidence.callerDenials`,
 * R3-iii) and per-hop host principals (`evidence.hopPrincipals`) when any exist; the same reference otherwise.
 */
export function withCallerDenials<E extends Record<string, unknown>>(evidence: E, proof: VerifyTranscriptLike | null | undefined): E {
  const callerDenials = callerDenialsFromTranscript(proof)
  const hopPrincipals = hopPrincipalsFromTranscript(evidence, proof)
  if (callerDenials.length === 0 && Object.keys(hopPrincipals).length === 0) return evidence
  return { ...evidence, ...(callerDenials.length > 0 ? { callerDenials } : {}), ...(Object.keys(hopPrincipals).length > 0 ? { hopPrincipals } : {}) }
}

/**
 * Host-observed target authority of a root capability mint (`principal:<tenant>:<role>`):
 * for an unauthenticated root mint, the root hop's own host principal else the first (hop order)
 * `value_binding` descendant carrying one; for an authenticated caller, only a `value_binding`
 * descendant carrying one (never the root hop's own principal, which is the caller's tenant).
 */
function mintedTargetAuthority(
  receipt: ReceiptLike,
  root: HopLike,
  hopPrincipals: HopPrincipalMap | null | undefined,
  sourcePrincipal: string | null,
): string | null {
  const rootId = text(root.hopId)
  if (!rootId || !sourcePrincipal || !hopPrincipals || typeof hopPrincipals !== 'object') return null
  const principalOf = (id: string | null): string | null => (id ? text((hopPrincipals as Record<string, unknown>)[id]) : null)
  const lineage = valueBindingDescendants(receipt, rootId)
  const lineagePrincipal = receipt.hops.map(h => text(h?.hopId)).filter(id => id && lineage.has(id)).map(principalOf).find(Boolean) ?? null
  return isUnauthenticatedActor(sourcePrincipal) ? (principalOf(rootId) ?? lineagePrincipal) : lineagePrincipal
}

/**
 * Ids minted in-chain by a response (per-run): `entityId` of another hop listed before the root that mutates or
 * mints a capability and whose id does not appear in its own request path (so it came from the response).
 */
function inChainMintedIds(receipt: ReceiptLike, root: HopLike): Set<string> {
  const out = new Set<string>()
  for (const hop of receipt.hops.slice(0, Math.max(0, receipt.hops.indexOf(root)))) {
    const entity = text(hop?.entityId)?.toLowerCase()
    const parsed = parseRoute(hop?.target?.pathAndQuery, hop?.target?.method)
    if (!entity || !parsed || parsed.concrete.split('/').includes(entity)) continue
    if (MUTATING_METHODS.has(parsed.method ?? '') || hasProducedCapability(hop)) out.add(entity)
  }
  return out
}

/** Root target authority with in-chain response-minted ids scrubbed (route-template placeholders kept instead). */
function scrubbedTargetAuthority(hop: HopLike, parsed: { route: string; concrete: string }, minted: ReadonlySet<string>): string | null {
  const entity = text(hop.entityId)?.toLowerCase()
  if (entity && !minted.has(entity)) return entity
  if (parsed.concrete === parsed.route) return null
  const concrete = parsed.concrete.split('/'), route = parsed.route.split('/')
  const scrubbed = concrete.length === route.length ? concrete.map((seg, i) => (minted.has(seg) ? route[i]! : seg)).join('/') : parsed.concrete
  return scrubbed === parsed.route ? null : `path:${scrubbed}`
}

/** True when the hop minted any capability (including an opaque per-run `cap:*` handle). */
function hasProducedCapability(hop: HopLike): boolean {
  return Array.isArray(hop.producedCapabilities) && hop.producedCapabilities.some(c => Boolean(text(c)))
}

/** Normalize a semantic capability kind label, stripping per-run opaque `cap:*` handles. */
function normalizeCapabilityKind(raw: unknown): string | null {
  const val = text(raw)
  if (!val) return null
  const parts = val.split(',').map(p => p.trim()).filter(p => p.length > 0 && !OPAQUE_CAP_HANDLE_RE.test(p))
  return parts.length > 0 ? [...new Set(parts)].sort().join(',') : null
}

/** Semantic capability kind labels produced by `hop`; per-run opaque `cap:*` handles are filtered out. */
function producedCapabilityKind(hop: HopLike): string | null {
  const caps = Array.isArray(hop.producedCapabilities)
    ? hop.producedCapabilities.map(text).filter((c): c is string => c !== null && !OPAQUE_CAP_HANDLE_RE.test(c))
    : []
  return caps.length > 0 ? [...new Set(caps)].sort().join(',') : null
}

/** Normalize a `principal:<tenant>:<role>` authority token to its tenant scope `principal:<tenant>`; other tokens stay exact. */
function canonicalMintAuthority(authority: string | null | undefined): string | null {
  const raw = text(authority)
  if (!raw) return null
  const match = PRINCIPAL_TENANT_SCOPE_RE.exec(raw)
  return match ? `principal:${match[1]!.toLowerCase()}` : raw
}

/** Reject generic shared auth/utility roots unless they carry concrete credential-lineage identity. */
function finalizeEdge(edge: RootViolationEdge): RootViolationEdge | null {
  if (!edge.origin || !BOUNDARY_CLASSES.has(edge.boundaryClass)) return null
  if (isGenericSharedAuthOrUtilityEndpoint(edge.rootStepRouteTemplate)
    && !(CREDENTIAL_LINEAGE_CLASSES.has(edge.boundaryClass) && edge.identityEvidenceKey)) return null
  return Object.freeze(edge)
}

function normalizeExplicitEdge(edge: RootViolationEdge, subject: DedupSubject): RootViolationEdge | null {
  return finalizeEdge({
    origin: normalizeOrigin(text(edge.origin) ?? text(subject.origin) ?? ''),
    rootStepMethod: methodToken(edge.rootStepMethod),
    rootStepRouteTemplate: normalizeEndpointTemplate(edge.rootStepRouteTemplate),
    boundaryClass: edge.boundaryClass,
    sourcePrincipal: text(edge.sourcePrincipal),
    targetAuthority: text(edge.targetAuthority),
    acquiredCapabilityKind: normalizeCapabilityKind(edge.acquiredCapabilityKind),
    vulnFamily: canonicalVulnFamily(edge.vulnFamily),
    identityEvidenceKey: text(edge.identityEvidenceKey),
  })
}

/**
 * Extract the root boundary violation a subject's effect flows from: an explicit `rootViolationEdge`, else
 * the earliest persona-originated privilege-crossing mint, else the LAST non-generic capability-minting hop
 * in the terminal's causal ancestry (see `rootHopCandidates`). Null for plain single-hop findings and
 * receipts without a minting ancestor.
 */
export function extractRootViolationEdge(subject: RootMintSubject): RootViolationEdge | null {
  if (subject.rootViolationEdge) return normalizeExplicitEdge(subject.rootViolationEdge, subject)
  const receipt = receiptOf(subject)
  if (!receipt) return null
  for (const hop of rootHopCandidates(receipt, terminalHopOf(receipt), subject)) {
    const parsed = parseRoute(hop.target?.pathAndQuery, hop.target?.method)
    if (!parsed) continue
    const sourcePrincipal = hostPrincipalOf(subject, hop)
    const edge = finalizeEdge({
      origin: normalizeOrigin(text(hop.target?.origin) ?? text(subject.origin) ?? ''),
      rootStepMethod: parsed.method,
      rootStepRouteTemplate: parsed.route,
      boundaryClass: 'acquired_capability_lineage',
      sourcePrincipal,
      // Anchor on scrubbed root target entity/path, else the host-observed principal the minted credential resolved to.
      targetAuthority: scrubbedTargetAuthority(hop, parsed, inChainMintedIds(receipt, hop))
        ?? mintedTargetAuthority(receipt, hop, subject.hopPrincipals, sourcePrincipal),
      acquiredCapabilityKind: producedCapabilityKind(hop),
      vulnFamily: canonicalVulnFamily(hop.proofReceipt?.vulnClass),
      identityEvidenceKey: null,
    })
    if (edge) return edge
  }
  return null
}

/**
 * A root edge anchored to a host-verified root entity, principal, or credential identity (never a per-run handle).
 * The `'unauthenticated'` source marker alone never anchors: it names no principal, so two unanchored credentialless
 * mints on one route must not collide.
 */
export const isAnchoredRootEdge = (edge: RootViolationEdge | null | undefined): edge is RootViolationEdge =>
  Boolean(edge && (text(edge.targetAuthority) || text(edge.identityEvidenceKey)
    || (text(edge.sourcePrincipal) && !isUnauthenticatedActor(edge.sourcePrincipal))))

/**
 * Two root edges are the same root violation: strict D2=B root-hop origin, compatible root-hop family
 * (absent = wildcard), same boundary class + root route + method, and no conflicting identity anchors.
 *
 * On host-anchored credential/session mint roots (`acquired_capability_lineage`, `cross_tenant_mint`)
 * sharing the exact `(origin, method, rootStepRouteTemplate, boundaryClass)`:
 *  - any two callers (`sourcePrincipal`, whether `'unauthenticated'`, `'viewer_a'`, or `'member_b'`) are
 *    equivalent callers of the same broken mint root when both edges are host-anchored and target
 *    authorities are compatible; and
 *  - `principal:<tenant>:<role>` target authorities compare by their `principal:<tenant>` tenant scope so
 *    minting different roles inside the same target tenant collapses while distinct target tenants stay separate.
 */
export function rootViolationEdgesEquivalent(a: RootViolationEdge, b: RootViolationEdge, policy: DedupPolicy): boolean {
  const compatible = (x: string | null | undefined, y: string | null | undefined): boolean => !text(x) || !text(y) || text(x) === text(y)
  const isMint = MINT_BOUNDARY_CLASSES.has(a.boundaryClass)
  const sourceCompatible = (): boolean => {
    const sa = text(a.sourcePrincipal), sb = text(b.sourcePrincipal)
    if (!sa || !sb || sa === sb) return true
    return isMint && isAnchoredRootEdge(a) && isAnchoredRootEdge(b)
  }
  const targetCompatible = (): boolean => {
    const ta = isMint ? canonicalMintAuthority(a.targetAuthority) : text(a.targetAuthority)
    const tb = isMint ? canonicalMintAuthority(b.targetAuthority) : text(b.targetAuthority)
    return !ta || !tb || ta === tb
  }
  const ma = methodToken(a.rootStepMethod)
  const mb = methodToken(b.rootStepMethod)
  return policy.origin.equivalent(a.origin, b.origin)
    && compatible(canonicalVulnFamily(a.vulnFamily), canonicalVulnFamily(b.vulnFamily))
    && a.boundaryClass === b.boundaryClass
    && (!ma || !mb || ma === mb)
    && normalizeEndpointTemplate(a.rootStepRouteTemplate) === normalizeEndpointTemplate(b.rootStepRouteTemplate)
    && sourceCompatible()
    && targetCompatible()
    && compatible(normalizeCapabilityKind(a.acquiredCapabilityKind), normalizeCapabilityKind(b.acquiredCapabilityKind))
    && compatible(a.identityEvidenceKey, b.identityEvidenceKey)
}

/** Taxonomy OWASP category of a subject's terminal class (`null` when unknown). */
function terminalTaxonomyOf(subject: DedupSubject): { family: string | null; owasp: string | null } {
  const label = text(subject.vulnClass) ?? text(receiptOf(subject)?.terminalVulnClass)
  const tax = label ? lookupVulnTaxonomy(label) : null
  return { family: canonicalVulnFamily(label, subject.cwe), owasp: tax?.owaspCategory ?? null }
}

/**
 * Input-handling terminals (taxonomy `injection-input`) are defects local to the terminal, never a lateral
 * effect of an upstream boundary: they share a root only with a terminal of the same canonical family.
 */
function terminalsLaterallyCompatible(a: DedupSubject, b: DedupSubject): boolean {
  const ta = terminalTaxonomyOf(a), tb = terminalTaxonomyOf(b)
  if (ta.owasp !== 'injection-input' && tb.owasp !== 'injection-input') return true
  return Boolean(ta.family && ta.family === tb.family)
}

/**
 * The single authoritative quotient predicate shared by the dedup SPI, the store chokepoint, the chain-merge
 * rollup, and composite supersession: both subjects extract a host-ANCHORED root edge, the edges are
 * equivalent under `policy`, and the terminals are laterally compatible.
 */
export function rootViolationQuotientMatches(a: DedupSubject, b: DedupSubject, policy: DedupPolicy): boolean {
  const ea = extractRootViolationEdge(a)
  if (!isAnchoredRootEdge(ea)) return false
  const eb = extractRootViolationEdge(b)
  return isAnchoredRootEdge(eb) && rootViolationEdgesEquivalent(ea, eb, policy) && terminalsLaterallyCompatible(a, b)
}

/**
 * Deterministic serialized key of an anchored root edge for live frontier closure (`FrontierPort`), or
 * `null` when the edge is absent / unanchored. Stable across terminals that share the root.
 */
export function rootViolationEdgeKey(edge: RootViolationEdge | null | undefined): string | null {
  if (!isAnchoredRootEdge(edge)) return null
  const part = (v: string | null | undefined): string => (text(v) ?? '*').toLowerCase().replace(/[\s|]+/g, '_')
  const isMint = MINT_BOUNDARY_CLASSES.has(edge.boundaryClass)
  const target = isMint ? canonicalMintAuthority(edge.targetAuthority) : edge.targetAuthority
  const source = isMint ? null : edge.sourcePrincipal
  return ['rve', part(normalizeOrigin(edge.origin)), part(methodToken(edge.rootStepMethod)), part(normalizeEndpointTemplate(edge.rootStepRouteTemplate)),
    part(edge.boundaryClass), part(target), part(source), part(edge.identityEvidenceKey)].join('|')
}

function terminalOf(subject: DedupSubject): { origin: string; method: string | null; route: string } {
  const receipt = receiptOf(subject)
  const hop = receipt ? terminalHopOf(receipt) : undefined
  const parsed = parseRoute(subject.endpoint, subject.method) ?? parseRoute(hop?.target?.pathAndQuery, hop?.target?.method)
  return {
    origin: normalizeOrigin(text(subject.origin) ?? text(hop?.target?.origin) ?? ''),
    method: methodToken(subject.method) ?? parsed?.method ?? null,
    route: parsed?.route ?? '/',
  }
}

const oracleFamilyOf = (subject: DedupSubject): string | null =>
  text(subject.terminalOracleFamily) ?? text(receiptOf(subject)?.terminalOracleFamily)

/**
 * Structural terminal impact tier: 4 = exec / privileged / state mutation, 3 = secret or credential read,
 * 2 = cross-tenant or private data read, 1 = generic read / metadata, 0 = unknown.
 */
export function computeSubjectImpactRank(subject: DedupSubject): number {
  if (subject.impactTier && TIER_RANK[subject.impactTier]) return TIER_RANK[subject.impactTier]!
  const labels = [subject.terminalOracleFamily, subject.vulnClass, receiptOf(subject)?.terminalOracleFamily, receiptOf(subject)?.terminalVulnClass]
    .map(snake).filter(Boolean)
  const method = terminalOf(subject).method ?? ''
  if (labels.some(l => EXEC_OR_MUTATION_LABEL_RE.test(l)) || MUTATING_METHODS.has(method)) return 4
  if (labels.some(l => SECRET_LABEL_RE.test(l))) return 3
  if (labels.some(l => DATA_LABEL_RE.test(l))) return 2
  return READ_METHODS.has(method) ? 1 : 0
}

const severityRankOf = (subject: DedupSubject): number => SEVERITY_RANK[subject.severity ?? ''] ?? 0

/**
 * `> 0` when `a` strictly outranks `b`, `< 0` when `b` outranks `a`, `0` on a full tie. Ordering: terminal
 * impact tier, then hop count, verified causal-edge count, verified oracle family presence, then severity.
 */
export function compareImpactDepth(a: DedupSubject, b: DedupSubject): number {
  const ra = receiptOf(a)
  const rb = receiptOf(b)
  const edges = (r: ReceiptLike | null): number => (Array.isArray(r?.causalEdges) ? r.causalEdges.length : 0)
  const diffs = [
    computeSubjectImpactRank(a) - computeSubjectImpactRank(b),
    (ra?.hops.length ?? 0) - (rb?.hops.length ?? 0),
    edges(ra) - edges(rb),
    Number(Boolean(oracleFamilyOf(a))) - Number(Boolean(oracleFamilyOf(b))),
    severityRankOf(a) - severityRankOf(b),
  ]
  return diffs.find(d => d !== 0) ?? 0
}

/** Project a subject's terminal effect onto a blast-radius entry (`impactRank` = tier * 10 + severity rank). */
export function toBlastRadiusImpact(subject: DedupSubject): BlastRadiusImpact {
  const terminal = terminalOf(subject)
  const findingId = text(subject.findingId)
  return Object.freeze({
    origin: terminal.origin,
    method: terminal.method,
    routeTemplate: terminal.route,
    terminalOracleFamily: oracleFamilyOf(subject),
    impactRank: computeSubjectImpactRank(subject) * 10 + severityRankOf(subject),
    ...(findingId ? { findingId } : {}),
  })
}

function normalizeImpact(entry: BlastRadiusImpact): BlastRadiusImpact {
  const findingId = text(entry.findingId)
  return Object.freeze({
    origin: normalizeOrigin(entry.origin ?? ''),
    method: methodToken(entry.method),
    routeTemplate: normalizeEndpointTemplate(entry.routeTemplate),
    terminalOracleFamily: text(entry.terminalOracleFamily),
    impactRank: Number.isFinite(entry.impactRank) ? entry.impactRank : 0,
    ...(findingId ? { findingId } : {}),
  })
}

/** Same lateral effect: policy-equivalent origin, same normalized route + method, same terminal oracle family. */
export function blastRadiusImpactsEquivalent(a: BlastRadiusImpact, b: BlastRadiusImpact, policy: DedupPolicy): boolean {
  const na = normalizeImpact(a)
  const nb = normalizeImpact(b)
  return (na.origin === nb.origin || policy.origin.equivalent(na.origin, nb.origin))
    && na.routeTemplate === nb.routeTemplate
    && na.method === nb.method
    && (na.terminalOracleFamily ?? null) === (nb.terminalOracleFamily ?? null)
}

/**
 * Fold `incoming` into a blast radius: deduplicate equivalent lateral effects (keeping the higher
 * `impactRank` and any known `findingId`), sort by descending rank then origin/route/method, and bound
 * the result to `maxEntries`. Returns a new frozen array; inputs are never mutated.
 */
export function rollupBlastRadius(
  existing: readonly BlastRadiusImpact[],
  incoming: BlastRadiusImpact,
  policy: DedupPolicy,
  maxEntries = 16,
): readonly BlastRadiusImpact[] {
  const out: BlastRadiusImpact[] = []
  for (const raw of [...existing, incoming]) {
    if (!raw || typeof raw !== 'object') continue
    const entry = normalizeImpact(raw)
    const index = out.findIndex(e => blastRadiusImpactsEquivalent(e, entry, policy))
    if (index < 0) {
      out.push(entry)
      continue
    }
    const prev = out[index]!
    const winner = entry.impactRank > prev.impactRank ? entry : prev
    const findingId = winner.findingId ?? (winner === entry ? prev.findingId : entry.findingId)
    out[index] = Object.freeze({ ...winner, ...(findingId ? { findingId } : {}) })
  }
  out.sort((x, y) => (y.impactRank - x.impactRank) || cmp(x.origin, y.origin) || cmp(x.routeTemplate, y.routeTemplate) || cmp(x.method ?? '', y.method ?? ''))
  const cap = Number.isFinite(maxEntries) ? Math.max(0, Math.floor(maxEntries)) : 16
  return Object.freeze(out.slice(0, cap))
}

// ---------------------------------------------------------------------------------------------
// Live frontier closure: chain-step tags carrying an anchored root-violation edge key
// ---------------------------------------------------------------------------------------------

/** Chain-step `skills[]` tag naming the anchored root-violation edge key a step investigates. */
const ROOT_VIOLATION_STEP_TAG_PREFIX = 'kovo:root_violation:'
/** Marker stamped on a step once its root-violation edge closed on the run's live `FrontierPort`. */
const ROOT_VIOLATION_CLOSED_STEP_TAG = 'kovo:root_violation_closed'

/** The root-violation edge key a chain step carries (`kovo:root_violation:<key>` skill tag), or `null`. */
export function stepRootViolationKey(step: { readonly skills?: readonly string[] | null }): string | null {
  const tag = (step.skills ?? []).find(s => typeof s === 'string' && s.startsWith(ROOT_VIOLATION_STEP_TAG_PREFIX))
  return tag ? text(tag.slice(ROOT_VIOLATION_STEP_TAG_PREFIX.length)) : null
}

/** `skills` carrying exactly one root-violation key tag (replacing any prior key), plus the closed marker when `closed`. */
export function withRootViolationStepTags(skills: readonly string[], key: string, closed: boolean): string[] {
  const kept = skills.filter(s => !s.startsWith(ROOT_VIOLATION_STEP_TAG_PREFIX) && s !== ROOT_VIOLATION_CLOSED_STEP_TAG)
  return [...kept, `${ROOT_VIOLATION_STEP_TAG_PREFIX}${key}`, ...(closed ? [ROOT_VIOLATION_CLOSED_STEP_TAG] : [])]
}

/**
 * True when a step investigates an already-closed root-violation edge: it carries the persisted closed marker,
 * or its key is closed on the live frontier (`isClosed`, e.g. `FrontierPort.isRootViolationEdgeClosed`).
 */
export function isClosedRootViolationStep(
  step: { readonly skills?: readonly string[] | null },
  isClosed?: ((key: string) => boolean) | null,
): boolean {
  if ((step.skills ?? []).includes(ROOT_VIOLATION_CLOSED_STEP_TAG)) return true
  const key = isClosed ? stepRootViolationKey(step) : null
  return Boolean(key && isClosed!(key))
}

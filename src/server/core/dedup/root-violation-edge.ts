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
 * Root-hop identity is terminal-independent: the root is the LAST capability-minting hop in the terminal's
 * causal ancestry, its family comes from that hop's own `proofReceipt.vulnClass` (wildcard when absent),
 * and its anchors are host-verified only (`hopActors` principal, hop `entityId`, concrete root target) —
 * never per-run opaque capability handles or digests.
 *
 * Pure: zero I/O, zero module-level mutable state, no app- or route-specific knowledge.
 */
import { dedupeCweFamiliesFor, lookupVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import { normalizeEndpointTemplate, normalizeOrigin } from './finding-fingerprint.ts'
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
 * Root-hop candidates, most authoritative first: the LAST capability-minting hop in the terminal's causal
 * ancestry wins over earlier hops, and a hop that only sources a `derived_crypto_binding` (a prerequisite
 * key/material lookup) ranks behind every real capability/session mint.
 */
function rootHopCandidates(receipt: ReceiptLike, terminal: HopLike | undefined): HopLike[] {
  const ancestry = terminalAncestorHopIds(receipt, terminal)
  const { minted, derivedOnly } = capabilitySourceHopIds(receipt)
  const mints: HopLike[] = [], lookups: HopLike[] = []
  for (const hop of receipt.hops) {
    if (!hop || typeof hop !== 'object' || hop === terminal) continue
    const id = text(hop.hopId) ?? ''
    if (!ancestry.has(id)) continue
    if (producedCapabilityKind(hop) !== null || minted.has(id)) mints.push(hop)
    else if (derivedOnly.has(id)) lookups.push(hop)
  }
  return [...mints.reverse(), ...lookups.reverse()]
}

/** Host-resolved persona of a hop; per-run opaque capability handles (`cap:*`) are never an identity anchor. */
function hostPrincipalOf(subject: DedupSubject, hop: HopLike): string | null {
  const id = text(hop.hopId)
  const actors = subject.hopActors
  const raw = id && actors && typeof actors === 'object' ? text((actors as Record<string, unknown>)[id]) : null
  return raw && !/^cap:/i.test(raw) ? raw.toLowerCase() : null
}

function producedCapabilityKind(hop: HopLike): string | null {
  const caps = Array.isArray(hop.producedCapabilities) ? hop.producedCapabilities.map(text).filter((c): c is string => Boolean(c)) : []
  return caps.length > 0 ? [...new Set(caps)].sort().join(',') : null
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
    acquiredCapabilityKind: text(edge.acquiredCapabilityKind),
    vulnFamily: canonicalVulnFamily(edge.vulnFamily),
    identityEvidenceKey: text(edge.identityEvidenceKey),
  })
}

/**
 * Extract the root boundary violation a subject's effect flows from: an explicit `rootViolationEdge`, else
 * the LAST non-generic capability-minting hop in the terminal's causal ancestry (see `rootHopCandidates`).
 * Null for plain single-hop findings and receipts without a minting ancestor.
 */
export function extractRootViolationEdge(subject: DedupSubject): RootViolationEdge | null {
  if (subject.rootViolationEdge) return normalizeExplicitEdge(subject.rootViolationEdge, subject)
  const receipt = receiptOf(subject)
  if (!receipt) return null
  for (const hop of rootHopCandidates(receipt, terminalHopOf(receipt))) {
    const parsed = parseRoute(hop.target?.pathAndQuery, hop.target?.method)
    if (!parsed) continue
    const entity = text(hop.entityId)?.toLowerCase() ?? (parsed.concrete !== parsed.route ? `path:${parsed.concrete}` : null)
    const edge = finalizeEdge({
      origin: normalizeOrigin(text(hop.target?.origin) ?? text(subject.origin) ?? ''),
      rootStepMethod: parsed.method,
      rootStepRouteTemplate: parsed.route,
      boundaryClass: 'acquired_capability_lineage',
      sourcePrincipal: hostPrincipalOf(subject, hop),
      targetAuthority: entity,
      acquiredCapabilityKind: producedCapabilityKind(hop),
      vulnFamily: canonicalVulnFamily(hop.proofReceipt?.vulnClass),
      identityEvidenceKey: null,
    })
    if (edge) return edge
  }
  return null
}

/** A root edge anchored to a host-verified root entity, principal, or credential identity (never a per-run handle). */
export const isAnchoredRootEdge = (edge: RootViolationEdge | null | undefined): edge is RootViolationEdge =>
  Boolean(edge && (text(edge.targetAuthority) || text(edge.sourcePrincipal) || text(edge.identityEvidenceKey)))

/**
 * Two root edges are the same root violation: strict D2=B root-hop origin, compatible root-hop family
 * (absent = wildcard), same boundary class + root route + method, and no conflicting identity anchors.
 */
export function rootViolationEdgesEquivalent(a: RootViolationEdge, b: RootViolationEdge, policy: DedupPolicy): boolean {
  const compatible = (x: string | null | undefined, y: string | null | undefined): boolean => !text(x) || !text(y) || text(x) === text(y)
  const ma = methodToken(a.rootStepMethod)
  const mb = methodToken(b.rootStepMethod)
  return policy.origin.equivalent(a.origin, b.origin)
    && compatible(canonicalVulnFamily(a.vulnFamily), canonicalVulnFamily(b.vulnFamily))
    && a.boundaryClass === b.boundaryClass
    && (!ma || !mb || ma === mb)
    && normalizeEndpointTemplate(a.rootStepRouteTemplate) === normalizeEndpointTemplate(b.rootStepRouteTemplate)
    && compatible(a.sourcePrincipal, b.sourcePrincipal)
    && compatible(a.targetAuthority, b.targetAuthority)
    && compatible(a.acquiredCapabilityKind, b.acquiredCapabilityKind)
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
  return ['rve', part(normalizeOrigin(edge.origin)), part(methodToken(edge.rootStepMethod)), part(normalizeEndpointTemplate(edge.rootStepRouteTemplate)),
    part(edge.boundaryClass), part(edge.targetAuthority), part(edge.sourcePrincipal), part(edge.identityEvidenceKey)].join('|')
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

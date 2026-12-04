/**
 * Pure multi-step composite chain DAG deduplication & upstream-overlap helpers shared by
 * `src/server/store-findings.ts` and `src/server/exec-verify.ts`.
 *
 * Extracted from the oversized repository/verifier files to satisfy the monotone size ratchet
 * (`R3-10`) without altering any confirmation semantics or introducing import cycles.
 */
import type { Finding } from '../../../domain.ts'
import { mergeChainFindings } from '../../../report-summary.ts'
import { mintOperationKey, type CanonicalOperationKey } from '../../protocol/operation-key.ts'
import { normalizeEndpointTemplate, normalizeOrigin } from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY, effectiveUrlPort, isLoopbackHostname } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import {
  blastRadiusImpactsEquivalent, compareImpactDepth, extractRootViolationEdge, isGenericSharedAuthOrUtilityEndpoint, rollupBlastRadius, rootViolationEdgeKey, selectPersonaRootMintHop, toBlastRadiusImpact,
} from './root-violation-edge.ts'
import type { BlastRadiusImpact, CallerDenial, HopPrincipalMap, RootMintSubject } from './root-violation-edge.ts'
import { dedupe, rootViolationQuotient } from './spi.ts'
import type { DedupPolicy, DedupSubject } from './spi.ts'

export { isGenericSharedAuthOrUtilityEndpoint } from './root-violation-edge.ts'
export { brokerOriginExchangesOf, canonicalAliasOrigin, originPolicyFromBrokerExchanges, originPolicyFromVerifyTranscript } from './origin-policy.ts'
export type { BrokerExchangeOriginLike, OriginPolicy } from './origin-policy.ts'

const LEADING_VERB_RE = /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE)\s+(.+)$/i
const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

function normalizeCompositeMethod(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const upper = raw.trim().toUpperCase()
  return upper && upper !== 'ANY' ? upper : null
}

function parseCompositeEndpoint(raw: unknown): { endpoint: string; method: string | null } | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  const match = LEADING_VERB_RE.exec(trimmed)
  if (match?.[1] && match[2]?.trim()) {
    return { endpoint: match[2].trim(), method: match[1].toUpperCase() }
  }
  return { endpoint: trimmed, method: null }
}

function compositeMethodsCompatible(a: string | null | undefined, b: string | null | undefined): boolean {
  const ma = normalizeCompositeMethod(a)
  const mb = normalizeCompositeMethod(b)
  return !ma || !mb || ma === mb
}

/**
 * Exact scheme + port match; allows loopback hostname aliasing (`127.0.0.1` <-> `localhost` <-> `::1`)
 * ONLY on the exact same port so distinct local apps/twins on different ports never collapse.
 * This is the D2=B `OriginPolicy` with no declared topology aliases (`./origin-policy.ts`).
 */
export function compositeChainOriginsEquivalent(
  originA: string | null | undefined,
  originB: string | null | undefined,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): boolean {
  return policy.equivalent(originA, originB)
}

const PRIVATE_IPV4_RE = /^(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}$/

/** Local-lab host alias: loopback, single-label (container/service) names, `.localhost`/`.local`/`.internal`, or private IPv4. */
function isLocalAliasHostname(host: string): boolean {
  return isLoopbackHostname(host) || /^[a-z0-9-]+$/i.test(host) || /\.(?:localhost|local|internal)$/i.test(host) || PRIVATE_IPV4_RE.test(host)
}

/**
 * Host-alias origin equivalence for shared-root-cause dedup: exact/loopback equivalence, or the same scheme +
 * effective port where both hostnames are local-lab aliases. Distinct ports NEVER alias (distinct apps/twins).
 */
export function compositeOriginsHostAliasEquivalent(originA: string | null | undefined, originB: string | null | undefined, policy: OriginPolicy = DEFAULT_ORIGIN_POLICY): boolean {
  if (compositeChainOriginsEquivalent(originA, originB, policy)) return true
  try {
    const uA = new URL(normalizeOrigin(originA ?? '')), uB = new URL(normalizeOrigin(originB ?? ''))
    return uA.protocol === uB.protocol && effectiveUrlPort(uA) === effectiveUrlPort(uB)
      && isLocalAliasHostname(uA.hostname.toLowerCase()) && isLocalAliasHostname(uB.hostname.toLowerCase())
  } catch {
    return false
  }
}

export interface CompositeChainDedupSignature {
  chainId: string | null
  hopCount: number
  verifiedEdgeCount: number
  isModeA: boolean
  origin: string | null
  terminalMethod: string | null
  terminalNormalizedEndpoint: string | null
  terminalKey: string | null
  effectiveActionTerminalKey: string | null
  nonGenericHopKeys: ReadonlySet<string>
  upstreamNonGenericKeys: ReadonlySet<string>
}

interface RawCompositeHopLike {
  hopId?: unknown
  entityId?: unknown
  target?: { origin?: unknown; method?: unknown; pathAndQuery?: unknown } | null
  exchangeIds?: unknown
  producedCapabilities?: unknown
}

interface RawCompositeReceiptLike {
  chainId?: unknown
  terminalVulnClass?: unknown
  replayMode?: unknown
  hops?: RawCompositeHopLike[]
  causalEdges?: unknown[]
  terminalImpact?: { terminalHopId?: unknown; terminalExchangeId?: unknown } | null
}

export function extractCompositeChainDedupSignature(input: {
  origin?: string | null
  evidence?: Record<string, unknown> | null
  compositeReceipt?: unknown
  compositeVerification?: unknown
  hostExchanges?: ReadonlyMap<string, { origin?: string; method?: string | null; pathAndQuery?: string }>
}): CompositeChainDedupSignature | null {
  const ev = input.evidence && typeof input.evidence === 'object' ? input.evidence : undefined
  const receipt = (input.compositeReceipt ?? ev?.compositeReceipt) as RawCompositeReceiptLike | undefined
  if (!receipt || typeof receipt !== 'object' || !Array.isArray(receipt.hops) || !receipt.hops.length) return null
  const ver = (input.compositeVerification ?? ev?.compositeVerification) as
    | { terminalEndpoint?: unknown; verifiedEdges?: unknown[] }
    | undefined
  const chainId = typeof receipt.chainId === 'string' && receipt.chainId.trim() ? receipt.chainId.trim() : null
  const hopCount = receipt.hops.length
  const verifiedEdgeCount = Array.isArray(ver?.verifiedEdges)
    ? ver.verifiedEdges.length
    : (Array.isArray(receipt.causalEdges) ? receipt.causalEdges.length : 0)

  const resolvedHops: Array<{ method: string | null; normalizedEndpoint: string; key: CanonicalOperationKey; generic: boolean }> = []
  const nonGenericHopKeys = new Set<CanonicalOperationKey>()
  for (const hop of receipt.hops) {
    let rawPath: unknown = hop?.target?.pathAndQuery
    let rawMethod: unknown = hop?.target?.method
    if (input.hostExchanges && Array.isArray(hop?.exchangeIds)) {
      for (const exId of hop.exchangeIds) {
        const ex = typeof exId === 'string' ? input.hostExchanges.get(exId) : undefined
        if (ex?.pathAndQuery) {
          rawPath = ex.pathAndQuery
          rawMethod = ex.method ?? rawMethod
          break
        }
      }
    }
    const parsed = parseCompositeEndpoint(rawPath)
    if (!parsed) continue
    const normalizedEndpoint = normalizeEndpointTemplate(parsed.endpoint)
    const method = parsed.method ?? normalizeCompositeMethod(rawMethod)
    const key = mintOperationKey({ method, endpoint: normalizedEndpoint })
    const generic = isGenericSharedAuthOrUtilityEndpoint(normalizedEndpoint)
    resolvedHops.push({ method, normalizedEndpoint, key, generic })
    if (!generic) nonGenericHopKeys.add(key)
  }

  const termHopId = typeof receipt.terminalImpact?.terminalHopId === 'string'
    ? receipt.terminalImpact.terminalHopId
    : null
  const termHop = (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined)
    ?? receipt.hops[receipt.hops.length - 1]
  const termEx = typeof receipt.terminalImpact?.terminalExchangeId === 'string' && input.hostExchanges
    ? input.hostExchanges.get(receipt.terminalImpact.terminalExchangeId)
    : undefined
  const termParsed = parseCompositeEndpoint(ver?.terminalEndpoint)
    ?? parseCompositeEndpoint(ev?.terminalEndpoint)
    ?? parseCompositeEndpoint(termEx?.pathAndQuery)
    ?? parseCompositeEndpoint(termHop?.target?.pathAndQuery)
  const terminalNormalizedEndpoint = termParsed ? normalizeEndpointTemplate(termParsed.endpoint) : null
  const terminalMethod = termParsed?.method
    ?? normalizeCompositeMethod(termEx?.method)
    ?? normalizeCompositeMethod(termHop?.target?.method)
    ?? null
  const terminalKey = terminalNormalizedEndpoint ? mintOperationKey({ method: terminalMethod, endpoint: terminalNormalizedEndpoint }) : null
  if (terminalKey && terminalNormalizedEndpoint && !isGenericSharedAuthOrUtilityEndpoint(terminalNormalizedEndpoint)) {
    nonGenericHopKeys.add(terminalKey)
  }
  const upstreamNonGenericKeys = new Set<CanonicalOperationKey>([...nonGenericHopKeys].filter(k => k !== terminalKey))

  let effectiveActionTerminalKey = terminalKey
  if (resolvedHops.length >= 2) {
    const pen = resolvedHops[resolvedHops.length - 2]
    if (
      resolvedHops.length >= 3
      && terminalMethod === 'GET'
      && pen && !pen.generic
      && pen.method && MUTATING_HTTP_METHODS.has(pen.method)
    ) {
      effectiveActionTerminalKey = pen.key
    } else if (terminalNormalizedEndpoint && isGenericSharedAuthOrUtilityEndpoint(terminalNormalizedEndpoint)) {
      const lastNonGen = [...resolvedHops].reverse().find(h => !h.generic)
      if (lastNonGen) effectiveActionTerminalKey = lastNonGen.key
    } else if (!terminalKey) {
      effectiveActionTerminalKey = resolvedHops[resolvedHops.length - 1]?.key ?? null
    }
  }

  return {
    chainId,
    hopCount,
    verifiedEdgeCount,
    isModeA: receipt.replayMode === 'fresh_clean_replay',
    origin: input.origin?.trim() || null,
    terminalMethod,
    terminalNormalizedEndpoint,
    terminalKey,
    effectiveActionTerminalKey,
    nonGenericHopKeys,
    upstreamNonGenericKeys,
  }
}

export function compositeChainRichnessScore(sig: CompositeChainDedupSignature | null | undefined): number {
  return sig ? (sig.hopCount * 100) + (sig.verifiedEdgeCount * 10) + (sig.isModeA ? 5 : 0) : 0
}

function setIntersectionCount(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
  let count = 0
  const [sm, lg] = a.size <= b.size ? [a, b] : [b, a]
  for (const item of sm) if (lg.has(item)) count += 1
  return count
}

export type CompositeChainOverlapDecision = 'none' | 'collapse_in_place' | 'defer_to_supersession'

export function classifyCompositeChainOverlap(
  incoming: CompositeChainDedupSignature,
  existing: CompositeChainDedupSignature,
  options: { originsEquivalent: boolean; vulnClassesEquivalent: boolean },
): CompositeChainOverlapDecision {
  if (!options.originsEquivalent || incoming.hopCount < 2 || existing.hopCount < 2) return 'none'

  const sameTerminal = Boolean(
    incoming.terminalNormalizedEndpoint
    && existing.terminalNormalizedEndpoint
    && incoming.terminalNormalizedEndpoint === existing.terminalNormalizedEndpoint
    && compositeMethodsCompatible(incoming.terminalMethod, existing.terminalMethod),
  )
  const sameChainId = Boolean(incoming.chainId && existing.chainId && incoming.chainId === existing.chainId)
  if (sameTerminal) {
    if (options.vulnClassesEquivalent || sameChainId) return 'collapse_in_place'
    const upOverlap = setIntersectionCount(incoming.upstreamNonGenericKeys, existing.upstreamNonGenericKeys)
    return upOverlap >= 1 ? 'collapse_in_place' : 'none'
  }

  const inHops = incoming.nonGenericHopKeys
  const exHops = existing.nonGenericHopKeys
  const overlap = setIntersectionCount(inHops, exHops)
  if (
    incoming.effectiveActionTerminalKey
    && existing.effectiveActionTerminalKey
    && incoming.effectiveActionTerminalKey === existing.effectiveActionTerminalKey
    && overlap >= 1
  ) {
    return 'collapse_in_place'
  }
  if (!inHops.size || !exHops.size || !overlap) return 'none'

  const inSub = overlap === inHops.size
  const exSub = overlap === exHops.size
  const substantial = overlap >= 2 || overlap * 2 >= Math.min(inHops.size, exHops.size)
  const inTermInEx = Boolean(incoming.terminalKey && exHops.has(incoming.terminalKey))
  const exTermInIn = Boolean(existing.terminalKey && inHops.has(existing.terminalKey))

  if (incoming.hopCount > existing.hopCount && exSub && exTermInIn) return 'defer_to_supersession'
  if (inSub && incoming.hopCount <= existing.hopCount) return 'collapse_in_place'
  if (substantial && (inTermInEx || exTermInIn)) {
    return (incoming.hopCount > existing.hopCount && exTermInIn && !inTermInEx)
      ? 'defer_to_supersession'
      : 'collapse_in_place'
  }
  return 'none'
}

export function extractRowCompositeSignature(
  row: { finding: Finding },
  specRow?: { proofReceipt?: unknown; spec?: unknown } | null,
): CompositeChainDedupSignature | null {
  const ev = (row.finding as Finding & { evidence?: Record<string, unknown> }).evidence
  const pr = specRow?.proofReceipt && typeof specRow.proofReceipt === 'object'
    ? specRow.proofReceipt as Record<string, unknown>
    : undefined
  const specObj = specRow?.spec && typeof specRow.spec === 'object'
    ? specRow.spec as Record<string, unknown>
    : undefined
  return extractCompositeChainDedupSignature({
    origin: row.finding.origin,
    evidence: ev,
    compositeReceipt: ev?.compositeReceipt ?? pr?.compositeReceipt ?? specObj?.compositeReceipt,
    compositeVerification: ev?.compositeVerification ?? pr?.compositeVerification ?? specObj?.compositeVerification,
  })
}

/** Minimal finding shape the root-violation quotient reads (persisted rows and pre-persistence candidates alike). */
export type RootViolationFindingLike = Pick<Finding, 'origin'> & Partial<Pick<Finding, 'id' | 'cwe' | 'severity' | 'status'>> & {
  evidence?: Record<string, unknown> | null
}

type HopActorMap = Readonly<Record<string, string | null>>
const hopActorsOf = (ev: Record<string, unknown> | null | undefined): HopActorMap | null =>
  ev?.hopActors && typeof ev.hopActors === 'object' && !Array.isArray(ev.hopActors) ? ev.hopActors as HopActorMap : null
const evidenceOf = (f: RootViolationFindingLike | null | undefined): Record<string, unknown> | undefined =>
  f && typeof (f as { evidence?: unknown }).evidence === 'object' && f.evidence ? f.evidence : undefined

/** Host-resolved per-hop personas (`evidence.hopActors`) recorded on a chain finding, or `null`. */
export function chainFindingHopActors(f: RootViolationFindingLike | null | undefined): HopActorMap | null {
  return hopActorsOf(evidenceOf(f))
}

/** Host-observed caller denials (`evidence.callerDenials`) recorded on a chain finding, or `null`. */
export function chainFindingCallerDenials(f: RootViolationFindingLike | null | undefined): readonly CallerDenial[] | null {
  return callerDenialsOf(evidenceOf(f))
}

/** Host-observed per-hop principals (`evidence.hopPrincipals`) recorded on a chain finding, or `null`. */
export function chainFindingHopPrincipals(f: RootViolationFindingLike | null | undefined): HopPrincipalMap | null {
  return hopPrincipalsOf(evidenceOf(f))
}

/** Dedup subject for a chain finding (root-violation quotient + blast-radius projection), threading host `hopActors`. */
function chainFindingSubject(f: RootViolationFindingLike): RootMintSubject {
  const ev = f.evidence ?? undefined
  const receipt = ev?.compositeReceipt as { terminalVulnClass?: unknown } | undefined
  const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)
  return {
    origin: f.origin, findingId: f.id ?? null, cwe: f.cwe ?? null, severity: f.severity ?? null, compositeReceipt: ev?.compositeReceipt,
    hopActors: hopActorsOf(ev), vulnClass: str(receipt?.terminalVulnClass), terminalOracleFamily: str(ev?.terminalOracleFamily),
    endpoint: str(ev?.terminalEndpoint), blastRadius: Array.isArray(ev?.blastRadius) ? ev.blastRadius as BlastRadiusImpact[] : null,
    callerDenials: callerDenialsOf(ev), hopPrincipals: hopPrincipalsOf(ev),
  }
}
const callerDenialsOf = (ev: Record<string, unknown> | null | undefined): CallerDenial[] | null =>
  Array.isArray(ev?.callerDenials) ? ev.callerDenials as CallerDenial[] : null
const hopPrincipalsOf = (ev: Record<string, unknown> | null | undefined): HopPrincipalMap | null =>
  ev?.hopPrincipals && typeof ev.hopPrincipals === 'object' && !Array.isArray(ev.hopPrincipals) ? ev.hopPrincipals as HopPrincipalMap : null

/**
 * Store-chokepoint quotient classification of a candidate against an existing chain finding: `none` when they
 * do not share one equivalent host-anchored root edge, `same_terminal` when they also share the terminal effect,
 * `lateral` when the candidate is a distinct lateral effect of the same root (blast-radius rollup).
 */
export function classifyRootViolationQuotientPair(
  candidate: RootViolationFindingLike,
  existing: RootViolationFindingLike,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): 'none' | 'same_terminal' | 'lateral' {
  const a = chainFindingSubject(candidate), b = chainFindingSubject(existing)
  const dedupPolicy: DedupPolicy = { origin: policy }
  if (!rootViolationQuotient.matches(a, b, dedupPolicy)) return 'none'
  return blastRadiusImpactsEquivalent(toBlastRadiusImpact(a), toBlastRadiusImpact(b), dedupPolicy) ? 'same_terminal' : 'lateral'
}

/** Serialized anchored root-edge key of a chain finding for live frontier closure (`null` when unanchored). */
export function chainFindingRootViolationKey(f: RootViolationFindingLike): string | null {
  return rootViolationEdgeKey(extractRootViolationEdge(chainFindingSubject(f)))
}

/**
 * Fold `lateral`'s terminal (plus both blast radii) into `primary`'s `evidence.blastRadius[]`: deduplicated,
 * deterministic, never listing the primary's own terminal. Returns the primary's new evidence object.
 */
export function rollupRootViolationBlastRadius(
  primary: RootViolationFindingLike,
  lateral: RootViolationFindingLike,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): Record<string, unknown> {
  const p = chainFindingSubject(primary), l = chainFindingSubject(lateral)
  const dedupPolicy: DedupPolicy = { origin: policy }
  const primaryImpact = toBlastRadiusImpact(p)
  const blastRadius = [...(p.blastRadius ?? []), ...(l.blastRadius ?? []), toBlastRadiusImpact(l)]
    .reduce<readonly BlastRadiusImpact[]>((acc, entry) => rollupBlastRadius(acc, entry, dedupPolicy), [])
    .filter(entry => !blastRadiusImpactsEquivalent(entry, primaryImpact, dedupPolicy))
  return { ...(primary.evidence ?? {}), blastRadius }
}

/**
 * Finding-level W2-P2 supersession fallback: run `matchRootViolationQuotientComposite` over two persisted chain
 * findings (receipts default to `evidence.compositeReceipt`). Returns the supersession direction, or `null`.
 */
export function matchRootViolationQuotientFindings(
  incoming: RootViolationFindingLike,
  earlier: RootViolationFindingLike,
  receipts: { incoming?: RawCompositeReceiptLike | null; earlier?: RawCompositeReceiptLike | null } = {},
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming' | null {
  const inEv = evidenceOf(incoming), exEv = evidenceOf(earlier)
  const inReceipt = receipts.incoming ?? (inEv?.compositeReceipt as RawCompositeReceiptLike | undefined)
  const exReceipt = receipts.earlier ?? (exEv?.compositeReceipt as RawCompositeReceiptLike | undefined)
  if (!inReceipt) return null
  const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)
  const res = matchRootViolationQuotientComposite<UpstreamSupersessionEndpointLike>({
    incomingReceipt: inReceipt, incomingOrigin: incoming.origin, incomingTerminalEndpoint: str(inEv?.terminalEndpoint), incomingOracleFamily: str(inEv?.terminalOracleFamily),
    incomingVulnClass: str(inReceipt.terminalVulnClass), incomingCwe: incoming.cwe ?? null, incomingHopActors: hopActorsOf(inEv),
    earlierCompReceipt: exReceipt, earlierOrigin: earlier.origin, earlierTerminalEndpoint: str(exEv?.terminalEndpoint), earlierOracleFamily: str(exEv?.terminalOracleFamily),
    earlierVulnClass: str(exReceipt?.terminalVulnClass), earlierCwe: earlier.cwe ?? null, earlierHopActors: hopActorsOf(exEv),
    incomingCallerDenials: callerDenialsOf(inEv), earlierCallerDenials: callerDenialsOf(exEv), originPolicy: policy,
    incomingHopPrincipals: hopPrincipalsOf(inEv), earlierHopPrincipals: hopPrincipalsOf(exEv),
  })
  return res.direction === 'none' ? null : res.direction
}

/**
 * Re-dedup plan for a chain row restored by `restoreSupersededDependents`: when the store chokepoint found a
 * different, still-confirmed canonical finding, the restored row re-collapses onto it; a lateral terminal of the
 * same anchored root also yields the canonical finding's rolled-up evidence. `null` keeps the row restored.
 */
export function planRestoredChainRededup(
  restored: RootViolationFindingLike,
  canonical: (RootViolationFindingLike & { id: string }) | null | undefined,
  demotedFindingId: string,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): { canonicalId: string; canonicalEvidence: Record<string, unknown> | null } | null {
  if (!canonical || canonical.id === demotedFindingId || canonical.status !== 'confirmed') return null
  const lateral = classifyRootViolationQuotientPair(restored, canonical, policy) === 'lateral'
  return { canonicalId: canonical.id, canonicalEvidence: lateral ? rollupRootViolationBlastRadius(canonical, restored, policy) : null }
}

/**
 * Chain-finding merge. When both confirmed findings flow from one equivalent host-anchored `RootViolationEdge`,
 * the higher-impact terminal is promoted (`compareImpactDepth`) and the other terminal is rolled into the
 * primary's `evidence.blastRadius`; otherwise a strictly richer incoming composite upgrades the evidence.
 */
export function mergeChainFindingWithCompositeUpgrade(existing: Finding, incoming: Finding, policy: OriginPolicy = DEFAULT_ORIGIN_POLICY): Finding {
  const merged = mergeChainFindings(existing, incoming)
  if (existing.status !== 'confirmed' || incoming.status !== 'confirmed') return merged
  const inEv = (incoming as Finding & { evidence?: Record<string, unknown> }).evidence
  const exEv = (existing as Finding & { evidence?: Record<string, unknown> }).evidence
  const inSubject = chainFindingSubject(incoming), exSubject = chainFindingSubject(existing)
  const sharedRoot = rootViolationQuotient.matches(inSubject, exSubject, { origin: policy })
  const inScore = compositeChainRichnessScore(extractCompositeChainDedupSignature({ origin: incoming.origin, evidence: inEv }))
  const exScore = compositeChainRichnessScore(extractCompositeChainDedupSignature({ origin: existing.origin, evidence: exEv }))
  const promote = sharedRoot ? compareImpactDepth(inSubject, exSubject) > 0 : inScore > exScore
  const base = !promote ? merged : {
    ...merged,
    replaySpecId: incoming.replaySpecId ?? merged.replaySpecId,
    verification: incoming.verification,
    reason: incoming.reason,
    impact: incoming.impact,
    ...(inEv ? { evidence: inEv } : {}),
  } as Finding
  const baseEv = (base as Finding & { evidence?: Record<string, unknown> }).evidence
  // F8: secondary confirmed composite receipts preserved on either side survive the merge (never silently dropped).
  const secondaryEv = mergeSecondaryCompositeReceipts(baseEv, [inEv, exEv], null)
  if (!sharedRoot) return secondaryEv === baseEv ? base : { ...base, evidence: secondaryEv } as Finding
  const [primary, lateral] = promote ? [incoming, existing] : [existing, incoming]
  const evidence = rollupRootViolationBlastRadius({ ...primary, evidence: secondaryEv ?? null } as RootViolationFindingLike, lateral as RootViolationFindingLike, policy)
  return { ...base, evidence } as Finding
}

/** A distinct confirmed composite proof preserved on the surviving finding (`evidence.secondaryCompositeReceipts[]`). */
export interface SecondaryCompositeReceipt {
  readonly chainSignature: string
  readonly chainId: string | null
  readonly hopCount: number
  readonly compositeReceipt: unknown
  readonly compositeVerification?: unknown
  readonly hopActors?: HopActorMap | null
  readonly terminalEndpoint?: string | null
  readonly terminalOracleFamily?: string | null
}

/** Bound on preserved secondary composite receipts per finding (mirrors the blast-radius rollup bound). */
const MAX_SECONDARY_COMPOSITE_RECEIPTS = 16

/**
 * Origin- and run-agnostic chain signature of a composite evidence object (hop count + terminal key + sorted
 * non-generic hop keys; never the per-run chainId); `null` without a >=2-hop composite receipt.
 */
export function compositeChainSignatureKey(evidence: Record<string, unknown> | null | undefined): string | null {
  const sig = extractCompositeChainDedupSignature({ origin: null, evidence: evidence ?? null })
  if (!sig || sig.hopCount < 2 || !sig.terminalKey) return null
  return [sig.hopCount, sig.terminalKey, [...sig.nonGenericHopKeys].sort().join(',')].join('|')
}

const secondaryReceiptsOf = (ev: Record<string, unknown> | null | undefined): SecondaryCompositeReceipt[] =>
  Array.isArray(ev?.secondaryCompositeReceipts) ? (ev.secondaryCompositeReceipts as SecondaryCompositeReceipt[]).filter(r => r && typeof r.chainSignature === 'string') : []

function toSecondaryCompositeReceipt(ev: Record<string, unknown> | null | undefined): SecondaryCompositeReceipt | null {
  const chainSignature = compositeChainSignatureKey(ev)
  if (!ev || !chainSignature) return null
  const receipt = ev.compositeReceipt as { chainId?: unknown; hops?: unknown[] }
  const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)
  return Object.freeze({
    chainSignature, chainId: str(receipt?.chainId), hopCount: Array.isArray(receipt?.hops) ? receipt.hops.length : 0,
    compositeReceipt: ev.compositeReceipt, ...(ev.compositeVerification ? { compositeVerification: ev.compositeVerification } : {}),
    hopActors: hopActorsOf(ev), terminalEndpoint: str(ev.terminalEndpoint), terminalOracleFamily: str(ev.terminalOracleFamily),
  })
}

/**
 * Union the secondary composite receipts of `sources` (plus `extra`'s own primary composite) into `target`, keyed by
 * chain signature: never duplicating `target`'s primary chain or an already-preserved signature. Returns `target`
 * unchanged (same reference) when nothing new is preserved.
 */
function mergeSecondaryCompositeReceipts(
  target: Record<string, unknown> | undefined,
  sources: ReadonlyArray<Record<string, unknown> | null | undefined>,
  extra: Record<string, unknown> | null | undefined,
): Record<string, unknown> | undefined {
  const primarySig = compositeChainSignatureKey(target)
  const current = secondaryReceiptsOf(target)
  const seen = new Set([primarySig, ...current.map(r => r.chainSignature)])
  const added: SecondaryCompositeReceipt[] = []
  const extraReceipt = toSecondaryCompositeReceipt(extra)
  for (const r of [...sources.flatMap(secondaryReceiptsOf), ...(extraReceipt ? [extraReceipt] : [])]) {
    if (seen.has(r.chainSignature)) continue
    seen.add(r.chainSignature)
    added.push(r)
  }
  if (added.length === 0) return target
  const secondaryCompositeReceipts = [...current, ...added]
    .sort((a, b) => (b.hopCount - a.hopCount) || (a.chainSignature < b.chainSignature ? -1 : a.chainSignature > b.chainSignature ? 1 : 0))
    .slice(0, MAX_SECONDARY_COMPOSITE_RECEIPTS)
  return { ...(target ?? {}), secondaryCompositeReceipts }
}

/**
 * F8: when a distinct confirmed composite deduplicates onto an existing confirmed finding whose spec is reused,
 * preserve the incoming composite as a secondary receipt on the surviving finding's evidence. Identical chain
 * signatures (incl. the primary's own) are never duplicated; returns the existing evidence otherwise.
 */
export function withSecondaryConfirmedCompositeReceipt(
  existingEvidence: Record<string, unknown> | null | undefined,
  incomingEvidence: Record<string, unknown> | null | undefined,
): Record<string, unknown> | undefined {
  return mergeSecondaryCompositeReceipts(existingEvidence ?? undefined, [], incomingEvidence)
}

export function matchesSameClassCompositeDuplicateRow(
  candidateOrigin: string,
  candidateSig: CompositeChainDedupSignature | null,
  row: { finding: Finding; sourceOrigins?: readonly string[] | null },
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): { matched: boolean; rowSig: CompositeChainDedupSignature | null } {
  if (!candidateSig || candidateSig.hopCount < 2) return { matched: false, rowSig: null }
  const rowSig = extractRowCompositeSignature(row)
  if (!rowSig || rowSig.hopCount < 2) return { matched: false, rowSig }
  const originsEquivalent = dedupe(
    { origin: candidateOrigin },
    { origin: row.finding.origin, sourceOrigins: row.sourceOrigins },
    { origin: policy },
  ).duplicate
  const decision = classifyCompositeChainOverlap(candidateSig, rowSig, {
    originsEquivalent,
    vulnClassesEquivalent: true,
  })
  return { matched: decision === 'collapse_in_place', rowSig }
}

/**
 * Same-terminal cross-class composite duplicate (store chokepoint): two >=2-hop composites with DIFFERENT CWEs collapse
 * only when both CWEs are same-terminal compatible (`isSameTerminalCompositeClassCompatible`: authz / privesc /
 * economic / integrity forgery; injection-class CWEs never), the terminals are the exact same route + method on
 * policy-equivalent origins, and the two chains SHARE a real (non-generic) upstream hop. Different classes reaching one
 * terminal over fully disjoint upstream routes are distinct defects and never collapse.
 */
export function matchesSameTerminalCrossClassCompositeRow(
  candidate: { origin: string; cwe?: string | null },
  candidateSig: CompositeChainDedupSignature | null,
  row: { finding: Finding; sourceOrigins?: readonly string[] | null },
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): { matched: boolean; rowSig: CompositeChainDedupSignature | null } {
  if (!candidateSig || candidateSig.hopCount < 2) return { matched: false, rowSig: null }
  if (!isSameTerminalCompositeClassCompatible({ cwe: row.finding.cwe }, { cwe: candidate.cwe })) return { matched: false, rowSig: null }
  const rowSig = extractRowCompositeSignature(row)
  const sameTerminal = Boolean(rowSig && rowSig.hopCount >= 2
    && candidateSig.terminalNormalizedEndpoint && candidateSig.terminalNormalizedEndpoint === rowSig.terminalNormalizedEndpoint
    && !isGenericSharedAuthOrUtilityEndpoint(candidateSig.terminalNormalizedEndpoint)
    && compositeMethodsCompatible(candidateSig.terminalMethod, rowSig.terminalMethod))
  if (!rowSig || !sameTerminal || setIntersectionCount(candidateSig.upstreamNonGenericKeys, rowSig.upstreamNonGenericKeys) === 0) return { matched: false, rowSig }
  const originsEquivalent = dedupe(
    { origin: candidate.origin },
    { origin: row.finding.origin, sourceOrigins: row.sourceOrigins },
    { origin: policy },
  ).duplicate
  return { matched: originsEquivalent, rowSig }
}

export function sortChainDuplicateRows<T extends { id: string; finding: Finding }>(
  matches: T[],
  statusOrder: Readonly<Record<Finding['status'], number>>,
  sigLookup: (row: T) => CompositeChainDedupSignature | null,
): T[] {
  return matches.sort((a, b) =>
    (statusOrder[a.finding.status] - statusOrder[b.finding.status])
    || (compositeChainRichnessScore(sigLookup(b)) - compositeChainRichnessScore(sigLookup(a))),
  )
}

export interface UpstreamSupersessionEndpointLike {
  origin: string
  method: string | null
  normalizedEndpoint: string
  preconditionVulnClass?: string | null
}

/**
 * Substantial host-signed UPSTREAM overlap for shallower >=2-hop composite chains:
 * requires the earlier composite's terminal endpoint to appear in the deeper chain's non-generic
 * host-signed UPSTREAM set (exact origin + exact HTTP method), plus >=2 or >=50% hop overlap.
 */
export function matchSubstantialUpstreamCompositeOverlap<T extends UpstreamSupersessionEndpointLike>(input: {
  earlierCompReceipt: RawCompositeReceiptLike | undefined
  incomingHopCount: number
  earlierOrigin: string
  earlierEndpoints: readonly T[]
  upstreamNonGeneric: readonly T[]
  endpointsMatchExact: (earlier: T, upstream: T) => boolean
}): T[] {
  const { earlierCompReceipt, incomingHopCount, earlierOrigin, earlierEndpoints, upstreamNonGeneric, endpointsMatchExact } = input
  if (
    !earlierCompReceipt
    || !Array.isArray(earlierCompReceipt.hops)
    || earlierCompReceipt.hops.length < 2
    || incomingHopCount <= earlierCompReceipt.hops.length
    || earlierEndpoints.length < 2
    || !upstreamNonGeneric.length
  ) {
    return []
  }
  const earlierNonGeneric = earlierEndpoints.filter(ep => !isGenericSharedAuthOrUtilityEndpoint(ep.normalizedEndpoint))
  if (!earlierNonGeneric.length) return []
  const termHopId = typeof earlierCompReceipt.terminalImpact?.terminalHopId === 'string'
    ? earlierCompReceipt.terminalImpact.terminalHopId
    : null
  const termHop = (termHopId ? earlierCompReceipt.hops.find(h => h?.hopId === termHopId) : undefined)
    ?? earlierCompReceipt.hops[earlierCompReceipt.hops.length - 1]
  const parsedTerm = parseCompositeEndpoint(termHop?.target?.pathAndQuery)
  if (!parsedTerm) return []
  const termSpec = {
    origin: (typeof termHop?.target?.origin === 'string' && termHop.target.origin.trim()) || earlierOrigin,
    method: parsedTerm.method ?? normalizeCompositeMethod(termHop?.target?.method),
    normalizedEndpoint: normalizeEndpointTemplate(parsedTerm.endpoint),
  } as T
  if (isGenericSharedAuthOrUtilityEndpoint(termSpec.normalizedEndpoint)) return []
  if (!upstreamNonGeneric.some(up => endpointsMatchExact(termSpec, up))) return []

  const overlapSpecs: T[] = []
  let matchedCount = 0
  for (const ep of earlierNonGeneric) {
    const hits = upstreamNonGeneric.filter(up => endpointsMatchExact(ep, up))
    if (hits.length > 0) {
      matchedCount += 1
      overlapSpecs.push(...hits)
    }
  }
  return (matchedCount >= 2 || matchedCount * 2 >= earlierNonGeneric.length) ? overlapSpecs : []
}

const AUTHZ_PRIVESC_CWE_SET = new Set([
  'CWE-269', 'CWE-284', 'CWE-285', 'CWE-287', 'CWE-639', 'CWE-862', 'CWE-863',
])
const AUTHZ_PRIVESC_CLASS_SET = new Set([
  'broken_access_control', 'bola', 'bfla', 'idor', 'privilege_escalation', 'privesc',
  'auth_bypass', 'authentication_bypass', 'broken_auth', 'cross_tenant_read',
  'cross_tenant_write', 'cross_tenant_export', 'cross_tenant_exfiltration',
  'dual_tenant_abac', 'self_approved_payout', 'stale_privilege_use', 'temporal_revocation',
])
const ECONOMIC_LOGIC_CWE_SET = new Set(['CWE-362', 'CWE-840', 'CWE-841'])
/** Data-authenticity / signature-verification failures (forged webhooks, settlements, signed payloads). */
const INTEGRITY_FORGERY_CWE_SET = new Set(['CWE-345', 'CWE-347'])
const ECONOMIC_LOGIC_CLASS_SET = new Set([
  'economic_conservation', 'business_logic', 'race_condition', 'double_spend',
  'workflow_bypass', 'workflow_skip', 'invariant_violation', 'toctou',
  'webhook_forgery', 'forged_settlement', 'cryptographic_scope_replay', 'parser_cache_differential',
])
const SAME_TERMINAL_ORACLE_FAMILIES = new Set([
  'dual_tenant_abac', 'temporal_revocation', 'economic_conservation',
  'cryptographic_scope_replay', 'parser_cache_differential', 'cross_surface_pivot',
])
const VERSION_SEG_RE = /^(?:api|rest|v\d+)$/i
const TENANT_SCOPE_SEG_RE = /^(?:orgs?|organizations?|tenants?|workspaces?)$/i
const PARAM_SEG_RE = /^(?::[a-z0-9_]+|<[^>]+>|\{[^}]+\})$/i

/**
 * R6: Compatible authz / privilege-escalation / access-control class check for causal-prefix
 * supersession. Strictly excludes injection/XSS/SSRF/economic classes so distinct-class findings
 * are never hidden behind a deeper chain.
 */
export function isAuthzPrivescClassSupersessionCompatible(
  earlier: { cwe: string; vulnClass: string },
  composite: { vulnClasses: readonly string[] },
): boolean {
  const norm = (s: string) => s.trim().toLowerCase().replace(/[\s-]+/g, '_')
  const hasConcreteEarlierCwe = /^CWE-\d{1,5}$/.test(earlier.cwe)
  if (hasConcreteEarlierCwe && !AUTHZ_PRIVESC_CWE_SET.has(earlier.cwe)) return false
  const earlierInFamily = (hasConcreteEarlierCwe && AUTHZ_PRIVESC_CWE_SET.has(earlier.cwe))
    || (Boolean(earlier.vulnClass) && AUTHZ_PRIVESC_CLASS_SET.has(norm(earlier.vulnClass)))
  if (!earlierInFamily) return false
  return composite.vulnClasses.some(cls => AUTHZ_PRIVESC_CLASS_SET.has(norm(cls)))
}

/**
 * R6-nx: Exact-same-terminal multi-hop composite class compatibility (`authz`/`privesc`/`economic`/integrity
 * forgery `CWE-345`/`CWE-347`). Strictly rejects concrete injection/XSS/SSRF/XXE/RCE/traversal/redirect CWEs so
 * unrelated classes on the same endpoint are never merged. An integrity-forgery side pairs only with another
 * integrity-forgery or economic-logic side (forged settlement / webhook), never with an authz / tenant-isolation one.
 */
export function isSameTerminalCompositeClassCompatible(
  earlier: { cwe?: string | null; vulnClass?: string | null; terminalOracleFamily?: string | null },
  composite: { cwe?: string | null; vulnClass?: string | null; terminalOracleFamily?: string | null },
): boolean {
  const norm = (s: string | null | undefined) => (s ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_')
  const inScope = (side: { cwe?: string | null; vulnClass?: string | null; terminalOracleFamily?: string | null }): boolean => {
    const cwe = (side.cwe ?? '').trim().toUpperCase()
    const hasCwe = /^CWE-\d{1,5}$/.test(cwe)
    const cweInScope = AUTHZ_PRIVESC_CWE_SET.has(cwe) || ECONOMIC_LOGIC_CWE_SET.has(cwe) || INTEGRITY_FORGERY_CWE_SET.has(cwe)
    if (hasCwe && !cweInScope) return false
    const cls = norm(side.vulnClass)
    const fam = norm(side.terminalOracleFamily)
    return (hasCwe && cweInScope)
      || Boolean(cls && (AUTHZ_PRIVESC_CLASS_SET.has(cls) || ECONOMIC_LOGIC_CLASS_SET.has(cls)))
      || Boolean(fam && SAME_TERMINAL_ORACLE_FAMILIES.has(fam))
  }
  type Side = { cwe?: string | null; vulnClass?: string | null }
  const cweOf = (side: Side): string => (side.cwe ?? '').trim().toUpperCase()
  const isIntegrity = (side: Side): boolean => INTEGRITY_FORGERY_CWE_SET.has(cweOf(side))
  const isEconomicOrIntegrity = (side: Side): boolean => (/^CWE-\d{1,5}$/.test(cweOf(side))
    ? ECONOMIC_LOGIC_CWE_SET.has(cweOf(side)) || isIntegrity(side)
    : ECONOMIC_LOGIC_CLASS_SET.has(norm(side.vulnClass)))
  if ((isIntegrity(earlier) && !isEconomicOrIntegrity(composite)) || (isIntegrity(composite) && !isEconomicOrIntegrity(earlier))) return false
  return inScope(earlier) && inScope(composite)
}

function normalizedResourceFamilyRoot(normalizedEndpoint: string): string | null {
  const raw = normalizedEndpoint.split('?', 1)[0] ?? ''
  const segs = raw.split('/').filter(Boolean).map(s => s.toLowerCase())
  let i = 0
  while (i < segs.length && VERSION_SEG_RE.test(segs[i]!)) i += 1
  if (i + 1 < segs.length && TENANT_SCOPE_SEG_RE.test(segs[i]!) && PARAM_SEG_RE.test(segs[i + 1]!)) i += 2
  const root: string[] = []
  while (i < segs.length && !PARAM_SEG_RE.test(segs[i]!) && root.length < 2) {
    root.push(segs[i]!)
    i += 1
  }
  return root.length > 0 ? root.join('/') : null
}

function extractCompositeTerminalSpec<T extends UpstreamSupersessionEndpointLike>(
  receipt: RawCompositeReceiptLike | undefined,
  fallbackOrigin: string,
  overrideEndpoint?: string | null,
): T | null {
  if (!receipt || !Array.isArray(receipt.hops) || receipt.hops.length === 0) return null
  const termHopId = typeof receipt.terminalImpact?.terminalHopId === 'string'
    ? receipt.terminalImpact.terminalHopId
    : null
  const termHop = (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined)
    ?? receipt.hops[receipt.hops.length - 1]
  const parsedTerm = parseCompositeEndpoint(overrideEndpoint) ?? parseCompositeEndpoint(termHop?.target?.pathAndQuery)
  if (!parsedTerm) return null
  const method = parsedTerm.method ?? normalizeCompositeMethod(termHop?.target?.method)
  const origin = (typeof termHop?.target?.origin === 'string' && termHop.target.origin.trim()) || fallbackOrigin
  if (!method || !origin) return null
  return {
    origin,
    method,
    normalizedEndpoint: normalizeEndpointTemplate(parsedTerm.endpoint),
  } as T
}

/** Canonical operation identity of a terminal/upstream spec (multiplexed `#<opId>` suffix kept; REST: `METHOD /template`). */
function compositeTerminalOperationKey(spec: UpstreamSupersessionEndpointLike): CanonicalOperationKey {
  return mintOperationKey({ method: spec.method, endpoint: spec.normalizedEndpoint })
}

function extractCompositeNonGenericUpstreamFromReceipt<T extends UpstreamSupersessionEndpointLike>(
  receipt: RawCompositeReceiptLike | undefined,
  fallbackOrigin: string,
): T[] {
  if (!receipt || !Array.isArray(receipt.hops) || receipt.hops.length < 2) return []
  const termHopId = typeof receipt.terminalImpact?.terminalHopId === 'string'
    ? receipt.terminalImpact.terminalHopId
    : null
  const termHop = (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined)
    ?? receipt.hops[receipt.hops.length - 1]
  const out: T[] = []
  for (const hop of receipt.hops) {
    if (hop === termHop) continue
    const parsed = parseCompositeEndpoint(hop?.target?.pathAndQuery)
    if (!parsed) continue
    const method = parsed.method ?? normalizeCompositeMethod(hop?.target?.method)
    const origin = (typeof hop?.target?.origin === 'string' && hop.target.origin.trim()) || fallbackOrigin
    const normalizedEndpoint = normalizeEndpointTemplate(parsed.endpoint)
    if (!method || !origin || isGenericSharedAuthOrUtilityEndpoint(normalizedEndpoint)) continue
    out.push({ origin, method, normalizedEndpoint } as T)
  }
  return out
}

/**
 * R6: Generic causal-prefix partial-chain supersession.
 * Returns matched upstream specs when `winner` strictly dominates `partial` on the exact same
 * origin: both are >=2-hop composite chains sharing >=1 non-generic upstream causal hop AND the
 * same terminal resource family root, where `winner` executes a mutating terminal action while
 * `partial` stops at either a read-only terminal action or a strictly shallower intermediate hop.
 */
export function matchCausalPrefixPartialChainSupersession<T extends UpstreamSupersessionEndpointLike>(input: {
  winnerReceipt: RawCompositeReceiptLike | undefined
  winnerOrigin: string
  winnerUpstreamNonGeneric: readonly T[]
  winnerTerminalEndpoint?: string | null
  partialReceipt: RawCompositeReceiptLike | undefined
  partialOrigin: string
  partialUpstreamNonGeneric?: readonly T[]
  partialTerminalEndpoint?: string | null
  endpointsMatchExact: (a: T, b: T) => boolean
  originPolicy?: OriginPolicy
}): T[] {
  const {
    winnerReceipt, winnerOrigin, winnerUpstreamNonGeneric, winnerTerminalEndpoint,
    partialReceipt, partialOrigin, partialUpstreamNonGeneric, partialTerminalEndpoint,
    endpointsMatchExact,
  } = input
  if (
    !winnerReceipt || !partialReceipt
    || !Array.isArray(winnerReceipt.hops) || winnerReceipt.hops.length < 2
    || !Array.isArray(partialReceipt.hops) || partialReceipt.hops.length < 2
    || !winnerUpstreamNonGeneric.length
  ) {
    return []
  }
  if (normalizeOrigin(winnerOrigin) !== normalizeOrigin(partialOrigin) && input.originPolicy?.explain(winnerOrigin, partialOrigin).reason !== 'declared_alias') return []
  const winnerTerm = extractCompositeTerminalSpec<T>(winnerReceipt, winnerOrigin, winnerTerminalEndpoint)
  const partialTerm = extractCompositeTerminalSpec<T>(partialReceipt, partialOrigin, partialTerminalEndpoint)
  if (!winnerTerm || !partialTerm) return []
  if (
    isGenericSharedAuthOrUtilityEndpoint(winnerTerm.normalizedEndpoint)
    || isGenericSharedAuthOrUtilityEndpoint(partialTerm.normalizedEndpoint)
  ) {
    return []
  }
  if (endpointsMatchExact(winnerTerm, partialTerm)) return []

  const winnerMut = Boolean(winnerTerm.method && MUTATING_HTTP_METHODS.has(winnerTerm.method))
  const partialReadOnly = partialTerm.method === 'GET' || partialTerm.method === 'HEAD'
  const winnerStrictlyDeeper = winnerReceipt.hops.length > partialReceipt.hops.length
  const partialTermInWinnerUpstream = winnerUpstreamNonGeneric.some(wup => endpointsMatchExact(partialTerm, wup))
  if (winnerMut) {
    if (!partialReadOnly && !winnerStrictlyDeeper) return []
  } else if (!winnerStrictlyDeeper || (!partialReadOnly && !partialTermInWinnerUpstream)) {
    return []
  }

  if (!partialTermInWinnerUpstream) {
    const winnerRoot = normalizedResourceFamilyRoot(winnerTerm.normalizedEndpoint)
    const partialRoot = normalizedResourceFamilyRoot(partialTerm.normalizedEndpoint)
    if (!winnerRoot || !partialRoot || winnerRoot !== partialRoot) return []
  }

  const partialUpstream = (partialUpstreamNonGeneric && partialUpstreamNonGeneric.length > 0)
    ? partialUpstreamNonGeneric
    : extractCompositeNonGenericUpstreamFromReceipt<T>(partialReceipt, partialOrigin)
  if (!partialUpstream.length) return []

  const shared: T[] = []
  for (const pup of partialUpstream) {
    for (const wup of winnerUpstreamNonGeneric) {
      if (endpointsMatchExact(pup, wup)) shared.push(wup)
    }
  }
  return shared
}

/**
 * R6-nx: Exact same-terminal multi-hop composite deduplication.
 * When two confirmed >=2-hop composites hit the exact same non-generic normalized terminal
 * endpoint + method on equivalent origins, supersedes the shallower finding (fewer hops, then
 * verified v8 oracle family presence, then more causal edges, then later-created tie-break).
 */
export function matchSameTerminalCompositeDedup<T extends UpstreamSupersessionEndpointLike>(input: {
  incomingReceipt: RawCompositeReceiptLike
  incomingOrigin: string
  incomingTerminalEndpoint?: string | null
  incomingOracleFamily?: string | null
  earlierCompReceipt: RawCompositeReceiptLike | undefined
  earlierOrigin: string
  earlierTerminalEndpoint?: string | null
  earlierOracleFamily?: string | null
  endpointsMatchExact: (a: T, b: T) => boolean
  originPolicy?: OriginPolicy
}): { direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'; matched: T[] } {
  const {
    incomingReceipt, incomingOrigin, incomingTerminalEndpoint, incomingOracleFamily,
    earlierCompReceipt, earlierOrigin, earlierTerminalEndpoint, earlierOracleFamily,
    endpointsMatchExact, originPolicy,
  } = input
  if (
    !earlierCompReceipt
    || !Array.isArray(incomingReceipt.hops) || incomingReceipt.hops.length < 2
    || !Array.isArray(earlierCompReceipt.hops) || earlierCompReceipt.hops.length < 2
  ) {
    return { direction: 'none', matched: [] }
  }
  if (!compositeChainOriginsEquivalent(incomingOrigin, earlierOrigin, originPolicy)) {
    return { direction: 'none', matched: [] }
  }
  const inTerm = extractCompositeTerminalSpec<T>(incomingReceipt, incomingOrigin, incomingTerminalEndpoint)
  const exTerm = extractCompositeTerminalSpec<T>(earlierCompReceipt, earlierOrigin, earlierTerminalEndpoint)
  if (!inTerm || !exTerm) return { direction: 'none', matched: [] }
  if (
    isGenericSharedAuthOrUtilityEndpoint(inTerm.normalizedEndpoint)
    || isGenericSharedAuthOrUtilityEndpoint(exTerm.normalizedEndpoint)
  ) {
    return { direction: 'none', matched: [] }
  }
  if (!endpointsMatchExact(inTerm, exTerm)) return { direction: 'none', matched: [] }
  // Different canonical classes may only merge when BOTH sides carry real (non-generic) multi-hop upstream causal routes.
  const clsKey = (r: RawCompositeReceiptLike): string => String((r as { terminalVulnClass?: string | null }).terminalVulnClass ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (clsKey(incomingReceipt) !== clsKey(earlierCompReceipt)
    && (extractCompositeNonGenericUpstreamFromReceipt<T>(incomingReceipt, incomingOrigin).length === 0
      || extractCompositeNonGenericUpstreamFromReceipt<T>(earlierCompReceipt, earlierOrigin).length === 0)) {
    return { direction: 'none', matched: [] }
  }

  return { direction: rankCompositeSupersession(incomingReceipt, incomingOracleFamily, earlierCompReceipt, earlierOracleFamily), matched: [inTerm] }
}

/** Deeper chain wins, then verified v8 oracle family presence, then more causal edges; the earlier finding wins full ties. */
function rankCompositeSupersession(
  incoming: RawCompositeReceiptLike, incomingOracleFamily: string | null | undefined,
  earlier: RawCompositeReceiptLike, earlierOracleFamily: string | null | undefined,
): 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming' {
  const inHops = incoming.hops?.length ?? 0
  const exHops = earlier.hops?.length ?? 0
  if (inHops !== exHops) return inHops > exHops ? 'incoming_supersedes_earlier' : 'earlier_supersedes_incoming'
  const inHasOracle = Boolean(incomingOracleFamily?.trim())
  const exHasOracle = Boolean(earlierOracleFamily?.trim())
  if (inHasOracle !== exHasOracle) return inHasOracle ? 'incoming_supersedes_earlier' : 'earlier_supersedes_incoming'
  const inEdges = Array.isArray(incoming.causalEdges) ? incoming.causalEdges.length : 0
  const exEdges = Array.isArray(earlier.causalEdges) ? earlier.causalEdges.length : 0
  if (inEdges !== exEdges) return inEdges > exEdges ? 'incoming_supersedes_earlier' : 'earlier_supersedes_incoming'
  return 'earlier_supersedes_incoming'
}

/**
 * Origin-agnostic upstream capability-mint lineage (hop order): `METHOD /template` of every non-terminal hop that
 * mints a capability (declares `producedCapabilities` or sources a capability-carrying causal edge), flagged generic
 * when the hop is a shared auth/utility endpoint.
 */
function compositeMintLineageHops(receipt: RawCompositeReceiptLike): Array<{ hop: RawCompositeHopLike; key: CanonicalOperationKey; generic: boolean; lookupOnly: boolean }> {
  const out: Array<{ hop: RawCompositeHopLike; key: CanonicalOperationKey; generic: boolean; lookupOnly: boolean }> = []
  if (!Array.isArray(receipt.hops) || receipt.hops.length < 2) return out
  const termHopId = typeof receipt.terminalImpact?.terminalHopId === 'string' ? receipt.terminalImpact.terminalHopId : null
  const termHop = (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined) ?? receipt.hops[receipt.hops.length - 1]
  const capSourceHopIds = new Set<string>(), valueSourceHopIds = new Set<string>()
  for (const raw of Array.isArray(receipt.causalEdges) ? receipt.causalEdges : []) {
    const e = raw as { kind?: unknown; fromHopId?: unknown; capabilityHandle?: unknown; sourceCapabilityId?: unknown } | null
    if (typeof e?.fromHopId !== 'string') continue
    if (e.kind === 'value_binding' && typeof e.capabilityHandle === 'string') valueSourceHopIds.add(e.fromHopId)
    if ((e.kind === 'value_binding' && typeof e.capabilityHandle === 'string') || (e.kind === 'derived_crypto_binding' && typeof e.sourceCapabilityId === 'string')) capSourceHopIds.add(e.fromHopId)
  }
  for (const hop of receipt.hops) {
    if (!hop || hop === termHop) continue
    const produces = Array.isArray(hop.producedCapabilities) && hop.producedCapabilities.some(c => typeof c === 'string' && c.trim())
    const mints = produces || (typeof hop.hopId === 'string' && capSourceHopIds.has(hop.hopId))
    const parsed = mints ? parseCompositeEndpoint(hop.target?.pathAndQuery) : null
    const method = parsed ? (parsed.method ?? normalizeCompositeMethod(hop.target?.method)) : null
    if (!parsed || !method) continue
    const normalizedEndpoint = normalizeEndpointTemplate(parsed.endpoint)
    // A hop that only sources a `derived_crypto_binding` (key / material lookup) is not itself a capability mint.
    const lookupOnly = !produces && !(typeof hop.hopId === 'string' && valueSourceHopIds.has(hop.hopId))
    out.push({ hop, key: mintOperationKey({ method, endpoint: normalizedEndpoint }), generic: isGenericSharedAuthOrUtilityEndpoint(normalizedEndpoint), lookupOnly })
  }
  return out
}

/** Non-generic upstream capability-mint lineage keys (`METHOD /template`). */
function compositeMintLineageKeys(receipt: RawCompositeReceiptLike): Set<CanonicalOperationKey> {
  return new Set(compositeMintLineageHops(receipt).filter(h => !h.generic).map(h => h.key))
}

/**
 * Root mint spec: the EARLIEST non-generic capability-mint hop (exact `METHOD /template`, plus its concrete path) and its
 * root evidence — the hop's `entityId` and every `value_binding` capabilityHandle / valueDigest sourced FROM that root hop.
 * Aligned with `rootHopCandidates`: a hop that only feeds a `derived_crypto_binding` (prerequisite lookup) ranks strictly
 * below every real capability mint. Null when the lineage holds only generic shared auth/utility mints.
 */
function rootMintSpec(
  receipt: RawCompositeReceiptLike, hopActors?: HopActorMap | null, callerDenials?: readonly CallerDenial[] | null,
): { key: string; concretePath: string; entityId: string | null; evidence: Set<string> } | null {
  const lineage = compositeMintLineageHops(receipt)
  // Same selector as `extractRootViolationEdge`: the earliest persona-originated privilege-crossing mint wins; else the
  // earliest non-generic mint (legacy fallback when `hopActors` is absent or no hop qualifies).
  const persona = selectPersonaRootMintHop(receipt, hopActors, callerDenials)
  const root = (persona ? lineage.find(h => h.hop === persona && !h.generic) : undefined)
    ?? lineage.find(h => !h.generic && !h.lookupOnly) ?? lineage.find(h => !h.generic)
  if (!root) return null
  const evidence = new Set<string>()
  for (const raw of Array.isArray(receipt.causalEdges) ? receipt.causalEdges : []) {
    const e = raw as { kind?: unknown; fromHopId?: unknown; capabilityHandle?: unknown; valueDigest?: unknown } | null
    if (e?.kind !== 'value_binding' || typeof root.hop.hopId !== 'string' || e.fromHopId !== root.hop.hopId) continue
    if (typeof e.capabilityHandle === 'string' && e.capabilityHandle.trim()) evidence.add(`cap:${e.capabilityHandle.trim()}`)
    if (typeof e.valueDigest === 'string' && e.valueDigest.trim()) evidence.add(`digest:${e.valueDigest.trim().toLowerCase()}`)
  }
  const entityId = typeof root.hop.entityId === 'string' && root.hop.entityId.trim() ? root.hop.entityId.trim().toLowerCase() : null
  const concretePath = (parseCompositeEndpoint(root.hop.target?.pathAndQuery)?.endpoint ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '').toLowerCase()
  return { key: root.key, concretePath, entityId, evidence }
}

/**
 * Shared-root-cause composite dedup: two confirmed >=2-hop composites collapse when they share the same
 * non-generic terminal path family + method on host-alias-equivalent terminal origins AND an upstream
 * capability-mint lineage, regardless of the finding-row origin alias or worker class label. The deeper
 * composite supersedes the shallower one; distinct ports never collapse.
 */
export function matchSharedRootCauseCompositeDedup<T extends UpstreamSupersessionEndpointLike>(input: {
  incomingReceipt: RawCompositeReceiptLike
  incomingOrigin: string
  incomingTerminalEndpoint?: string | null
  incomingOracleFamily?: string | null
  earlierCompReceipt: RawCompositeReceiptLike | undefined
  earlierOrigin: string
  earlierTerminalEndpoint?: string | null
  earlierOracleFamily?: string | null
  originPolicy?: OriginPolicy
}): { direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'; matched: T[] } {
  const { incomingReceipt, earlierCompReceipt } = input
  if (!earlierCompReceipt || (incomingReceipt.hops?.length ?? 0) < 2 || (earlierCompReceipt.hops?.length ?? 0) < 2) return { direction: 'none', matched: [] }
  const inTerm = extractCompositeTerminalSpec<T>(incomingReceipt, input.incomingOrigin, input.incomingTerminalEndpoint)
  const exTerm = extractCompositeTerminalSpec<T>(earlierCompReceipt, input.earlierOrigin, input.earlierTerminalEndpoint)
  if (!inTerm || !exTerm || compositeTerminalOperationKey(inTerm) !== compositeTerminalOperationKey(exTerm) || !compositeOriginsHostAliasEquivalent(inTerm.origin, exTerm.origin, input.originPolicy)) return { direction: 'none', matched: [] }
  if (isGenericSharedAuthOrUtilityEndpoint(inTerm.normalizedEndpoint)) return { direction: 'none', matched: [] }
  const exLineage = compositeMintLineageKeys(earlierCompReceipt)
  if (![...compositeMintLineageKeys(incomingReceipt)].some(k => exLineage.has(k))) return { direction: 'none', matched: [] }
  return { direction: rankCompositeSupersession(incomingReceipt, input.incomingOracleFamily, earlierCompReceipt, input.earlierOracleFamily), matched: [inTerm] }
}

const READ_HTTP_METHODS = new Set(['GET', 'HEAD'])
const normClassLabel = (v: unknown): string => (typeof v === 'string' ? v : '').trim().toLowerCase().replace(/[\s-]+/g, '_')

/**
 * Shared-mint-root read-vs-mutation dedup: a confirmed downstream READ-only composite (GET/HEAD terminal) collapses into
 * a confirmed state-mutating/privileged composite of the same root cause when ALL guards hold:
 *  1. both receipts have >= 2 hops and host-alias-equivalent terminal origins;
 *  2. exactly one terminal is a read (GET/HEAD) and the other mutates (POST/PUT/PATCH/DELETE);
 *  3. the EARLIEST non-generic mint hop (`rootMintSpec`) is exactly equal (method + normalized template) — sharing only an
 *     intermediate or later hop is a distinct root;
 *  4. root evidence is shared: equal root `entityId`, or a shared root-sourced value_binding valueDigest, or a shared root-sourced
 *     capabilityHandle on the identical concrete root target (conflicting root entityIds never collapse);
 *  5. the root is never a generic shared auth/utility endpoint;
 *  6. both classes are authz/privesc-compatible (`isAuthzPrivescClassSupersessionCompatible`) and neither oracle family is economic;
 *  7. the mutating/privileged side ALWAYS supersedes the read side regardless of hop depth (guard 2 leaves no equally-qualified
 *     tie for `rankCompositeSupersession` to break).
 */
export function matchSharedMintRootDownstreamRead<T extends UpstreamSupersessionEndpointLike>(input: {
  incomingReceipt: RawCompositeReceiptLike
  incomingOrigin: string
  incomingTerminalEndpoint?: string | null
  incomingOracleFamily?: string | null
  incomingVulnClass?: string | null
  incomingCwe?: string | null
  earlierCompReceipt: RawCompositeReceiptLike | undefined
  earlierOrigin: string
  earlierTerminalEndpoint?: string | null
  earlierOracleFamily?: string | null
  earlierVulnClass?: string | null
  earlierCwe?: string | null
  incomingHopActors?: HopActorMap | null
  earlierHopActors?: HopActorMap | null
  incomingCallerDenials?: readonly CallerDenial[] | null
  earlierCallerDenials?: readonly CallerDenial[] | null
  originPolicy?: OriginPolicy
}): { direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'; matched: T[] } {
  const none = { direction: 'none' as const, matched: [] as T[] }, { incomingReceipt, earlierCompReceipt } = input
  if (!earlierCompReceipt || (incomingReceipt.hops?.length ?? 0) < 2 || (earlierCompReceipt.hops?.length ?? 0) < 2) return none
  const inTerm = extractCompositeTerminalSpec<T>(incomingReceipt, input.incomingOrigin, input.incomingTerminalEndpoint)
  const exTerm = extractCompositeTerminalSpec<T>(earlierCompReceipt, input.earlierOrigin, input.earlierTerminalEndpoint)
  if (!inTerm || !exTerm || !compositeOriginsHostAliasEquivalent(inTerm.origin, exTerm.origin, input.originPolicy)) return none
  const inRead = READ_HTTP_METHODS.has(inTerm.method ?? ''), exRead = READ_HTTP_METHODS.has(exTerm.method ?? '')
  const inMut = MUTATING_HTTP_METHODS.has(inTerm.method ?? ''), exMut = MUTATING_HTTP_METHODS.has(exTerm.method ?? '')
  if (!((inRead && exMut) || (inMut && exRead))) return none
  const inRoot = rootMintSpec(incomingReceipt, input.incomingHopActors, input.incomingCallerDenials), exRoot = rootMintSpec(earlierCompReceipt, input.earlierHopActors, input.earlierCallerDenials)
  if (!inRoot || !exRoot || inRoot.key !== exRoot.key) return none
  if (isGenericSharedAuthOrUtilityEndpoint(inRoot.key.slice(inRoot.key.indexOf(' ') + 1))) return none
  if (isGenericSharedAuthOrUtilityEndpoint((inMut ? inTerm : exTerm).normalizedEndpoint)) return none
  // Value-level identity (equal root entityId or a shared root valueDigest) always qualifies; a shared capabilityHandle LABEL
  // qualifies only when both roots hit the identical concrete target. Distinct root entities never collapse.
  if (inRoot.entityId && exRoot.entityId && inRoot.entityId !== exRoot.entityId) return none
  const shared = [...inRoot.evidence].filter(v => exRoot.evidence.has(v))
  if (!(inRoot.entityId && inRoot.entityId === exRoot.entityId) && !shared.some(v => v.startsWith('digest:'))
    && !(shared.length > 0 && inRoot.concretePath !== '' && inRoot.concretePath === exRoot.concretePath)) return none
  const inCls = normClassLabel(input.incomingVulnClass ?? incomingReceipt.terminalVulnClass), exCls = normClassLabel(input.earlierVulnClass ?? earlierCompReceipt.terminalVulnClass)
  if (!inCls || !exCls || [input.incomingOracleFamily, input.earlierOracleFamily].some(f => ECONOMIC_LOGIC_CLASS_SET.has(normClassLabel(f)))) return none
  if (!isAuthzPrivescClassSupersessionCompatible({ cwe: (input.earlierCwe ?? '').trim().toUpperCase(), vulnClass: exCls }, { vulnClasses: [inCls] })
    || !isAuthzPrivescClassSupersessionCompatible({ cwe: (input.incomingCwe ?? '').trim().toUpperCase(), vulnClass: inCls }, { vulnClasses: [exCls] })) return none
  return inMut ? { direction: 'incoming_supersedes_earlier', matched: [exTerm] } : { direction: 'earlier_supersedes_incoming', matched: [inTerm] }
}

/**
 * `endpointsMatchExact` widened by declared origin aliases only: two endpoints on declared-alias origins match when
 * the exact matcher accepts them with the origin rewritten (method + endpoint stay exact). Identity without aliases.
 */
function aliasAwareEndpointsMatch<T extends UpstreamSupersessionEndpointLike>(exact: (a: T, b: T) => boolean, policy: OriginPolicy | undefined): (a: T, b: T) => boolean {
  if (!policy?.declaredAliases.length) return exact
  return (a, b) => exact(a, b) || (policy.explain(a.origin, b.origin).reason === 'declared_alias' && exact(a, { ...b, origin: a.origin }))
}

/**
 * R6: Resolve bidirectional same-terminal / shared-root-cause / shared-mint-root / causal-prefix / upstream composite
 * supersession between a newly persisted composite receipt and an existing confirmed finding row. A shared-mint-root
 * match reports `sameTerminal: false, sharedMintRoot: true` so callers keep the authz/privesc class gate.
 */
export function resolveCompositeSupersessionMatch<T extends UpstreamSupersessionEndpointLike>(input: {
  incomingReceipt: RawCompositeReceiptLike
  incomingOrigin: string
  incomingTerminalEndpoint?: string | null
  incomingOracleFamily?: string | null
  incomingUpstreamNonGeneric: readonly T[]
  earlierCompReceipt: RawCompositeReceiptLike | undefined
  earlierOrigin: string
  earlierTerminalEndpoint?: string | null
  earlierOracleFamily?: string | null
  earlierEndpoints: readonly T[]
  endpointsMatchExact: (a: T, b: T) => boolean
  incomingVulnClass?: string | null
  incomingCwe?: string | null
  incomingHopActors?: Readonly<Record<string, string | null>> | null
  earlierVulnClass?: string | null
  earlierCwe?: string | null
  earlierHopActors?: Readonly<Record<string, string | null>> | null
  incomingCallerDenials?: readonly CallerDenial[] | null
  earlierCallerDenials?: readonly CallerDenial[] | null
  incomingHopPrincipals?: HopPrincipalMap | null
  earlierHopPrincipals?: HopPrincipalMap | null
  /** Transcript-witnessed origin policy (default: D2=B, no declared aliases). */
  originPolicy?: OriginPolicy
}): { direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'; matched: T[]; sameTerminal?: boolean; sharedMintRoot?: boolean; rootViolationQuotient?: boolean } {
  input = { ...input, endpointsMatchExact: aliasAwareEndpointsMatch(input.endpointsMatchExact, input.originPolicy) }
  const sameTerm = matchSameTerminalCompositeDedup({
    incomingReceipt: input.incomingReceipt,
    incomingOrigin: input.incomingOrigin,
    incomingTerminalEndpoint: input.incomingTerminalEndpoint,
    incomingOracleFamily: input.incomingOracleFamily,
    earlierCompReceipt: input.earlierCompReceipt,
    earlierOrigin: input.earlierOrigin,
    earlierTerminalEndpoint: input.earlierTerminalEndpoint,
    earlierOracleFamily: input.earlierOracleFamily,
    endpointsMatchExact: input.endpointsMatchExact,
    originPolicy: input.originPolicy,
  })
  if (sameTerm.direction !== 'none') return { ...sameTerm, sameTerminal: true }
  const rootCause = matchSharedRootCauseCompositeDedup<T>(input)
  if (rootCause.direction !== 'none') return { ...rootCause, sameTerminal: true }
  const mintRoot = matchSharedMintRootDownstreamRead<T>(input)
  if (mintRoot.direction !== 'none') return { ...mintRoot, sameTerminal: false, sharedMintRoot: true }

  const sub = matchSubstantialUpstreamCompositeOverlap({
    earlierCompReceipt: input.earlierCompReceipt,
    incomingHopCount: input.incomingReceipt.hops?.length ?? 0,
    earlierOrigin: input.earlierOrigin,
    earlierEndpoints: input.earlierEndpoints,
    upstreamNonGeneric: input.incomingUpstreamNonGeneric,
    endpointsMatchExact: input.endpointsMatchExact,
  })
  if (sub.length > 0) return { direction: 'incoming_supersedes_earlier', matched: sub }

  const earlierUpstream = extractCompositeNonGenericUpstreamFromReceipt<T>(input.earlierCompReceipt, input.earlierOrigin)
  const inTerm = extractCompositeTerminalSpec<T>(input.incomingReceipt, input.incomingOrigin, input.incomingTerminalEndpoint)
  const incomingEndpoints = inTerm ? [...input.incomingUpstreamNonGeneric, inTerm] : [...input.incomingUpstreamNonGeneric]
  const revSub = matchSubstantialUpstreamCompositeOverlap({
    earlierCompReceipt: input.incomingReceipt,
    incomingHopCount: input.earlierCompReceipt?.hops?.length ?? 0,
    earlierOrigin: input.incomingOrigin,
    earlierEndpoints: incomingEndpoints,
    upstreamNonGeneric: earlierUpstream,
    endpointsMatchExact: input.endpointsMatchExact,
  })
  if (revSub.length > 0) return { direction: 'earlier_supersedes_incoming', matched: revSub }

  const fwd = matchCausalPrefixPartialChainSupersession({
    winnerReceipt: input.incomingReceipt,
    winnerOrigin: input.incomingOrigin,
    winnerUpstreamNonGeneric: input.incomingUpstreamNonGeneric,
    winnerTerminalEndpoint: input.incomingTerminalEndpoint,
    partialReceipt: input.earlierCompReceipt,
    partialOrigin: input.earlierOrigin,
    endpointsMatchExact: input.endpointsMatchExact,
    originPolicy: input.originPolicy,
  })
  if (fwd.length > 0) return { direction: 'incoming_supersedes_earlier', matched: fwd }

  const rev = matchCausalPrefixPartialChainSupersession({
    winnerReceipt: input.earlierCompReceipt,
    winnerOrigin: input.earlierOrigin,
    winnerUpstreamNonGeneric: earlierUpstream,
    partialReceipt: input.incomingReceipt,
    partialOrigin: input.incomingOrigin,
    partialUpstreamNonGeneric: input.incomingUpstreamNonGeneric,
    partialTerminalEndpoint: input.incomingTerminalEndpoint,
    endpointsMatchExact: input.endpointsMatchExact,
    originPolicy: input.originPolicy,
  })
  if (rev.length > 0) return { direction: 'earlier_supersedes_incoming', matched: rev }

  return matchRootViolationQuotientComposite<T>(input)
}

/**
 * Final W2-P2 fallback: two >=2-hop composites whose terminals differ but which flow from one equivalent,
 * host-anchored `RootViolationEdge` (shared `rootViolationQuotient` predicate: strict D2=B on the ROOT-HOP
 * origin, root-hop family, anchors from host `hopActors` / root entity) collapse; the higher-impact terminal
 * (`compareImpactDepth`) supersedes, the earlier finding winning full ties. Reports `rootViolationQuotient`
 * (never `sameTerminal`); callers exempt it from the terminal-class gate because the root, not the terminal
 * class, is the shared violation.
 */
export function matchRootViolationQuotientComposite<T extends UpstreamSupersessionEndpointLike>(input: {
  incomingReceipt: RawCompositeReceiptLike; incomingOrigin: string; incomingTerminalEndpoint?: string | null; incomingOracleFamily?: string | null
  earlierCompReceipt: RawCompositeReceiptLike | undefined; earlierOrigin: string; earlierTerminalEndpoint?: string | null; earlierOracleFamily?: string | null
  incomingVulnClass?: string | null; incomingCwe?: string | null; incomingHopActors?: Readonly<Record<string, string | null>> | null
  earlierVulnClass?: string | null; earlierCwe?: string | null; earlierHopActors?: Readonly<Record<string, string | null>> | null
  incomingCallerDenials?: readonly CallerDenial[] | null; earlierCallerDenials?: readonly CallerDenial[] | null; originPolicy?: OriginPolicy
  incomingHopPrincipals?: HopPrincipalMap | null; earlierHopPrincipals?: HopPrincipalMap | null
}): { direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'; matched: T[]; rootViolationQuotient?: boolean } {
  const none = { direction: 'none' as const, matched: [] as T[] }
  if (!input.earlierCompReceipt || (input.incomingReceipt.hops?.length ?? 0) < 2 || (input.earlierCompReceipt.hops?.length ?? 0) < 2) return none
  const inTerm = extractCompositeTerminalSpec<T>(input.incomingReceipt, input.incomingOrigin, input.incomingTerminalEndpoint)
  const exTerm = extractCompositeTerminalSpec<T>(input.earlierCompReceipt, input.earlierOrigin, input.earlierTerminalEndpoint)
  if (!inTerm || !exTerm) return none
  const inSubject: RootMintSubject = {
    origin: input.incomingOrigin, method: inTerm.method, endpoint: inTerm.normalizedEndpoint, compositeReceipt: input.incomingReceipt,
    vulnClass: input.incomingVulnClass ?? null, cwe: input.incomingCwe ?? null, terminalOracleFamily: input.incomingOracleFamily ?? null,
    hopActors: input.incomingHopActors ?? null, callerDenials: input.incomingCallerDenials ?? null, hopPrincipals: input.incomingHopPrincipals ?? null,
  }
  const exSubject: RootMintSubject = {
    origin: input.earlierOrigin, method: exTerm.method, endpoint: exTerm.normalizedEndpoint, compositeReceipt: input.earlierCompReceipt,
    vulnClass: input.earlierVulnClass ?? null, cwe: input.earlierCwe ?? null, terminalOracleFamily: input.earlierOracleFamily ?? null,
    hopActors: input.earlierHopActors ?? null, callerDenials: input.earlierCallerDenials ?? null, hopPrincipals: input.earlierHopPrincipals ?? null,
  }
  if (!rootViolationQuotient.matches(inSubject, exSubject, { origin: input.originPolicy ?? DEFAULT_ORIGIN_POLICY })) return none
  return compareImpactDepth(inSubject, exSubject) > 0
    ? { direction: 'incoming_supersedes_earlier', matched: [exTerm], rootViolationQuotient: true }
    : { direction: 'earlier_supersedes_incoming', matched: [inTerm], rootViolationQuotient: true }
}

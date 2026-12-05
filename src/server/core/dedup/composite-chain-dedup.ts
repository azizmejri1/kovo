/**
 * Pure multi-step composite chain DAG deduplication & upstream-overlap helpers shared by
 * `src/server/store-findings.ts` and `src/server/exec-verify.ts`.
 *
 * Extracted from the oversized repository/verifier files to satisfy the monotone size ratchet
 * (`R3-10`) without altering any confirmation semantics or introducing import cycles.
 */
import type { Finding } from '../../../domain.ts'
import { mergeChainFindings } from '../../../report-summary.ts'
import { normalizeOrigin } from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import { compareImpactDepth, extractRootViolationEdge, isGenericSharedAuthOrUtilityEndpoint, rootViolationEdgeKey } from './root-violation-edge.ts'
import type { CallerDenial, HopPrincipalMap } from './root-violation-edge.ts'
import { dedupe, rootViolationQuotient } from './spi.ts'
import { isSameTerminalCompositeClassCompatible } from './composite-chain-dedup-class-compat.ts'
import {
  callerDenialsOf, chainFindingSubject, evidenceOf, hopActorsOf, hopPrincipalsOf, rollupRootViolationBlastRadius,
} from './composite-chain-dedup-root-violation.ts'
import type { HopActorMap, RootViolationFindingLike } from './composite-chain-dedup-root-violation.ts'
import {
  MUTATING_HTTP_METHODS, compositeChainRichnessScore, compositeMethodsCompatible, extractCompositeChainDedupSignature,
  extractRowCompositeSignature, setIntersectionCount, classifyCompositeChainOverlap,
} from './composite-chain-dedup-signature.ts'
import type { CompositeChainDedupSignature, RawCompositeReceiptLike } from './composite-chain-dedup-signature.ts'
import {
  matchRootViolationQuotientComposite, matchSharedMintRootDownstreamRead, matchSharedRootCauseCompositeDedup,
} from './composite-chain-dedup-supersession.ts'
import {
  aliasAwareEndpointsMatch, extractCompositeNonGenericUpstreamFromReceipt, extractCompositeTerminalSpec,
  matchSameTerminalCompositeDedup, matchSubstantialUpstreamCompositeOverlap,
} from './composite-chain-dedup-terminal.ts'
import type { UpstreamSupersessionEndpointLike } from './composite-chain-dedup-terminal.ts'

export { isGenericSharedAuthOrUtilityEndpoint } from './root-violation-edge.ts'
export { brokerOriginExchangesOf, canonicalAliasOrigin, originPolicyFromBrokerExchanges, originPolicyFromVerifyTranscript } from './origin-policy.ts'
export type { BrokerExchangeOriginLike, OriginPolicy } from './origin-policy.ts'
export {
  classifyCompositeChainOverlap, compositeChainOriginsEquivalent, compositeChainRichnessScore, compositeOriginsHostAliasEquivalent,
  extractCompositeChainDedupSignature, extractRowCompositeSignature,
} from './composite-chain-dedup-signature.ts'
export type { CompositeChainDedupSignature, CompositeChainOverlapDecision } from './composite-chain-dedup-signature.ts'
export { classifyRootViolationQuotientPair, planRestoredChainRededup, rollupRootViolationBlastRadius } from './composite-chain-dedup-root-violation.ts'
export type { RootViolationFindingLike } from './composite-chain-dedup-root-violation.ts'
export { isAuthzPrivescClassSupersessionCompatible, isSameTerminalCompositeClassCompatible } from './composite-chain-dedup-class-compat.ts'
export {
  matchRootViolationQuotientComposite, matchSharedMintRootDownstreamRead, matchSharedRootCauseCompositeDedup,
} from './composite-chain-dedup-supersession.ts'
export { matchSameTerminalCompositeDedup, matchSubstantialUpstreamCompositeOverlap } from './composite-chain-dedup-terminal.ts'
export type { UpstreamSupersessionEndpointLike } from './composite-chain-dedup-terminal.ts'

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

/** Serialized anchored root-edge key of a chain finding for live frontier closure (`null` when unanchored). */
export function chainFindingRootViolationKey(f: RootViolationFindingLike): string | null {
  return rootViolationEdgeKey(extractRootViolationEdge(chainFindingSubject(f)))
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


const VERSION_SEG_RE = /^(?:api|rest|v\d+)$/i
const TENANT_SCOPE_SEG_RE = /^(?:orgs?|organizations?|tenants?|workspaces?)$/i
const PARAM_SEG_RE = /^(?::[a-z0-9_]+|<[^>]+>|\{[^}]+\})$/i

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

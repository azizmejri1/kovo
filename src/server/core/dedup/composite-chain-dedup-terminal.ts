/** Composite terminal / upstream specs, same-terminal dedup, upstream-overlap supersession, and alias-aware endpoint matching (split from `composite-chain-dedup.ts`). */
import { mintOperationKey, type CanonicalOperationKey } from '../../protocol/operation-key.ts'
import { normalizeEndpointTemplate } from './finding-fingerprint.ts'
import type { OriginPolicy } from './origin-policy.ts'
import { isGenericSharedAuthOrUtilityEndpoint } from './root-violation-edge.ts'
import {
  compositeChainOriginsEquivalent,
  normalizeCompositeMethod,
  parseCompositeEndpoint,
} from './composite-chain-dedup-signature.ts'
import type { RawCompositeReceiptLike } from './composite-chain-dedup-signature.ts'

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
export function matchSubstantialUpstreamCompositeOverlap<
  T extends UpstreamSupersessionEndpointLike,
>(input: {
  earlierCompReceipt: RawCompositeReceiptLike | undefined
  incomingHopCount: number
  earlierOrigin: string
  earlierEndpoints: readonly T[]
  upstreamNonGeneric: readonly T[]
  endpointsMatchExact: (earlier: T, upstream: T) => boolean
}): T[] {
  const {
    earlierCompReceipt,
    incomingHopCount,
    earlierOrigin,
    earlierEndpoints,
    upstreamNonGeneric,
    endpointsMatchExact,
  } = input
  if (
    !earlierCompReceipt ||
    !Array.isArray(earlierCompReceipt.hops) ||
    earlierCompReceipt.hops.length < 2 ||
    incomingHopCount <= earlierCompReceipt.hops.length ||
    earlierEndpoints.length < 2 ||
    !upstreamNonGeneric.length
  ) {
    return []
  }
  const earlierNonGeneric = earlierEndpoints.filter(
    ep => !isGenericSharedAuthOrUtilityEndpoint(ep.normalizedEndpoint),
  )
  if (!earlierNonGeneric.length) return []
  const termHopId =
    typeof earlierCompReceipt.terminalImpact?.terminalHopId === 'string'
      ? earlierCompReceipt.terminalImpact.terminalHopId
      : null
  const termHop =
    (termHopId ? earlierCompReceipt.hops.find(h => h?.hopId === termHopId) : undefined) ??
    earlierCompReceipt.hops[earlierCompReceipt.hops.length - 1]
  const parsedTerm = parseCompositeEndpoint(termHop?.target?.pathAndQuery)
  if (!parsedTerm) return []
  const termSpec = {
    origin:
      (typeof termHop?.target?.origin === 'string' && termHop.target.origin.trim()) ||
      earlierOrigin,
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
  return matchedCount >= 2 || matchedCount * 2 >= earlierNonGeneric.length ? overlapSpecs : []
}

export function extractCompositeTerminalSpec<T extends UpstreamSupersessionEndpointLike>(
  receipt: RawCompositeReceiptLike | undefined,
  fallbackOrigin: string,
  overrideEndpoint?: string | null,
): T | null {
  if (!receipt || !Array.isArray(receipt.hops) || receipt.hops.length === 0) return null
  const termHopId =
    typeof receipt.terminalImpact?.terminalHopId === 'string'
      ? receipt.terminalImpact.terminalHopId
      : null
  const termHop =
    (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined) ??
    receipt.hops[receipt.hops.length - 1]
  const parsedTerm =
    parseCompositeEndpoint(overrideEndpoint) ??
    parseCompositeEndpoint(termHop?.target?.pathAndQuery)
  if (!parsedTerm) return null
  const method = parsedTerm.method ?? normalizeCompositeMethod(termHop?.target?.method)
  const origin =
    (typeof termHop?.target?.origin === 'string' && termHop.target.origin.trim()) || fallbackOrigin
  if (!method || !origin) return null
  return {
    origin,
    method,
    normalizedEndpoint: normalizeEndpointTemplate(parsedTerm.endpoint),
  } as T
}

/** Canonical operation identity of a terminal/upstream spec (multiplexed `#<opId>` suffix kept; REST: `METHOD /template`). */
export function compositeTerminalOperationKey(
  spec: UpstreamSupersessionEndpointLike,
): CanonicalOperationKey {
  return mintOperationKey({ method: spec.method, endpoint: spec.normalizedEndpoint })
}

export function extractCompositeNonGenericUpstreamFromReceipt<
  T extends UpstreamSupersessionEndpointLike,
>(receipt: RawCompositeReceiptLike | undefined, fallbackOrigin: string): T[] {
  if (!receipt || !Array.isArray(receipt.hops) || receipt.hops.length < 2) return []
  const termHopId =
    typeof receipt.terminalImpact?.terminalHopId === 'string'
      ? receipt.terminalImpact.terminalHopId
      : null
  const termHop =
    (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined) ??
    receipt.hops[receipt.hops.length - 1]
  const out: T[] = []
  for (const hop of receipt.hops) {
    if (hop === termHop) continue
    const parsed = parseCompositeEndpoint(hop?.target?.pathAndQuery)
    if (!parsed) continue
    const method = parsed.method ?? normalizeCompositeMethod(hop?.target?.method)
    const origin =
      (typeof hop?.target?.origin === 'string' && hop.target.origin.trim()) || fallbackOrigin
    const normalizedEndpoint = normalizeEndpointTemplate(parsed.endpoint)
    if (!method || !origin || isGenericSharedAuthOrUtilityEndpoint(normalizedEndpoint)) continue
    out.push({ origin, method, normalizedEndpoint } as T)
  }
  return out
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
}): {
  direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'
  matched: T[]
} {
  const {
    incomingReceipt,
    incomingOrigin,
    incomingTerminalEndpoint,
    incomingOracleFamily,
    earlierCompReceipt,
    earlierOrigin,
    earlierTerminalEndpoint,
    earlierOracleFamily,
    endpointsMatchExact,
    originPolicy,
  } = input
  if (
    !earlierCompReceipt ||
    !Array.isArray(incomingReceipt.hops) ||
    incomingReceipt.hops.length < 2 ||
    !Array.isArray(earlierCompReceipt.hops) ||
    earlierCompReceipt.hops.length < 2
  ) {
    return { direction: 'none', matched: [] }
  }
  if (!compositeChainOriginsEquivalent(incomingOrigin, earlierOrigin, originPolicy)) {
    return { direction: 'none', matched: [] }
  }
  const inTerm = extractCompositeTerminalSpec<T>(
    incomingReceipt,
    incomingOrigin,
    incomingTerminalEndpoint,
  )
  const exTerm = extractCompositeTerminalSpec<T>(
    earlierCompReceipt,
    earlierOrigin,
    earlierTerminalEndpoint,
  )
  if (!inTerm || !exTerm) return { direction: 'none', matched: [] }
  if (
    isGenericSharedAuthOrUtilityEndpoint(inTerm.normalizedEndpoint) ||
    isGenericSharedAuthOrUtilityEndpoint(exTerm.normalizedEndpoint)
  ) {
    return { direction: 'none', matched: [] }
  }
  if (!endpointsMatchExact(inTerm, exTerm)) return { direction: 'none', matched: [] }
  // Different canonical classes may only merge when BOTH sides carry real (non-generic) multi-hop upstream causal routes.
  const clsKey = (r: RawCompositeReceiptLike): string =>
    String((r as { terminalVulnClass?: string | null }).terminalVulnClass ?? '')
      .trim()
      .toLowerCase()
      .replace(/[\s-]+/g, '_')
  if (
    clsKey(incomingReceipt) !== clsKey(earlierCompReceipt) &&
    (extractCompositeNonGenericUpstreamFromReceipt<T>(incomingReceipt, incomingOrigin).length ===
      0 ||
      extractCompositeNonGenericUpstreamFromReceipt<T>(earlierCompReceipt, earlierOrigin).length ===
        0)
  ) {
    return { direction: 'none', matched: [] }
  }

  return {
    direction: rankCompositeSupersession(
      incomingReceipt,
      incomingOracleFamily,
      earlierCompReceipt,
      earlierOracleFamily,
    ),
    matched: [inTerm],
  }
}

/** Deeper chain wins, then verified v8 oracle family presence, then more causal edges; the earlier finding wins full ties. */
export function rankCompositeSupersession(
  incoming: RawCompositeReceiptLike,
  incomingOracleFamily: string | null | undefined,
  earlier: RawCompositeReceiptLike,
  earlierOracleFamily: string | null | undefined,
): 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming' {
  const inHops = incoming.hops?.length ?? 0
  const exHops = earlier.hops?.length ?? 0
  if (inHops !== exHops)
    return inHops > exHops ? 'incoming_supersedes_earlier' : 'earlier_supersedes_incoming'
  const inHasOracle = Boolean(incomingOracleFamily?.trim())
  const exHasOracle = Boolean(earlierOracleFamily?.trim())
  if (inHasOracle !== exHasOracle)
    return inHasOracle ? 'incoming_supersedes_earlier' : 'earlier_supersedes_incoming'
  const inEdges = Array.isArray(incoming.causalEdges) ? incoming.causalEdges.length : 0
  const exEdges = Array.isArray(earlier.causalEdges) ? earlier.causalEdges.length : 0
  if (inEdges !== exEdges)
    return inEdges > exEdges ? 'incoming_supersedes_earlier' : 'earlier_supersedes_incoming'
  return 'earlier_supersedes_incoming'
}

/**
 * `endpointsMatchExact` widened by declared origin aliases only: two endpoints on declared-alias origins match when
 * the exact matcher accepts them with the origin rewritten (method + endpoint stay exact). Identity without aliases.
 */
export function aliasAwareEndpointsMatch<T extends UpstreamSupersessionEndpointLike>(
  exact: (a: T, b: T) => boolean,
  policy: OriginPolicy | undefined,
): (a: T, b: T) => boolean {
  if (!policy?.declaredAliases.length) return exact
  return (a, b) =>
    exact(a, b) ||
    (policy.explain(a.origin, b.origin).reason === 'declared_alias' &&
      exact(a, { ...b, origin: a.origin }))
}

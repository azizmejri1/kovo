/** Composite chain dedup signature extraction, endpoint/method parsing, and origin equivalence (split from `composite-chain-dedup.ts`). */
import type { Finding } from '../../../domain.ts'
import { mintOperationKey, type CanonicalOperationKey } from '../../protocol/operation-key.ts'
import { normalizeEndpointTemplate, normalizeOrigin } from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY, effectiveUrlPort, isLoopbackHostname } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import { isGenericSharedAuthOrUtilityEndpoint } from './root-violation-edge.ts'

const LEADING_VERB_RE = /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE)\s+(.+)$/i
export const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export function normalizeCompositeMethod(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const upper = raw.trim().toUpperCase()
  return upper && upper !== 'ANY' ? upper : null
}

export function parseCompositeEndpoint(
  raw: unknown,
): { endpoint: string; method: string | null } | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  const match = LEADING_VERB_RE.exec(trimmed)
  if (match?.[1] && match[2]?.trim()) {
    return { endpoint: match[2].trim(), method: match[1].toUpperCase() }
  }
  return { endpoint: trimmed, method: null }
}

export function compositeMethodsCompatible(
  a: string | null | undefined,
  b: string | null | undefined,
): boolean {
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
  return (
    isLoopbackHostname(host) ||
    /^[a-z0-9-]+$/i.test(host) ||
    /\.(?:localhost|local|internal)$/i.test(host) ||
    PRIVATE_IPV4_RE.test(host)
  )
}

/**
 * Host-alias origin equivalence for shared-root-cause dedup: exact/loopback equivalence, or the same scheme +
 * effective port where both hostnames are local-lab aliases. Distinct ports NEVER alias (distinct apps/twins).
 */
export function compositeOriginsHostAliasEquivalent(
  originA: string | null | undefined,
  originB: string | null | undefined,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): boolean {
  if (compositeChainOriginsEquivalent(originA, originB, policy)) return true
  try {
    const uA = new URL(normalizeOrigin(originA ?? '')),
      uB = new URL(normalizeOrigin(originB ?? ''))
    return (
      uA.protocol === uB.protocol &&
      effectiveUrlPort(uA) === effectiveUrlPort(uB) &&
      isLocalAliasHostname(uA.hostname.toLowerCase()) &&
      isLocalAliasHostname(uB.hostname.toLowerCase())
    )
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

export interface RawCompositeHopLike {
  hopId?: unknown
  entityId?: unknown
  target?: { origin?: unknown; method?: unknown; pathAndQuery?: unknown } | null
  exchangeIds?: unknown
  producedCapabilities?: unknown
}

export interface RawCompositeReceiptLike {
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
  hostExchanges?: ReadonlyMap<
    string,
    { origin?: string; method?: string | null; pathAndQuery?: string }
  >
}): CompositeChainDedupSignature | null {
  const ev = input.evidence && typeof input.evidence === 'object' ? input.evidence : undefined
  const receipt = (input.compositeReceipt ?? ev?.compositeReceipt) as
    | RawCompositeReceiptLike
    | undefined
  if (
    !receipt ||
    typeof receipt !== 'object' ||
    !Array.isArray(receipt.hops) ||
    !receipt.hops.length
  )
    return null
  const ver = (input.compositeVerification ?? ev?.compositeVerification) as
    | { terminalEndpoint?: unknown; verifiedEdges?: unknown[] }
    | undefined
  const chainId =
    typeof receipt.chainId === 'string' && receipt.chainId.trim() ? receipt.chainId.trim() : null
  const hopCount = receipt.hops.length
  const verifiedEdgeCount = Array.isArray(ver?.verifiedEdges)
    ? ver.verifiedEdges.length
    : Array.isArray(receipt.causalEdges)
      ? receipt.causalEdges.length
      : 0

  const resolvedHops: Array<{
    method: string | null
    normalizedEndpoint: string
    key: CanonicalOperationKey
    generic: boolean
  }> = []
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

  const termHopId =
    typeof receipt.terminalImpact?.terminalHopId === 'string'
      ? receipt.terminalImpact.terminalHopId
      : null
  const termHop =
    (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined) ??
    receipt.hops[receipt.hops.length - 1]
  const termEx =
    typeof receipt.terminalImpact?.terminalExchangeId === 'string' && input.hostExchanges
      ? input.hostExchanges.get(receipt.terminalImpact.terminalExchangeId)
      : undefined
  const termParsed =
    parseCompositeEndpoint(ver?.terminalEndpoint) ??
    parseCompositeEndpoint(ev?.terminalEndpoint) ??
    parseCompositeEndpoint(termEx?.pathAndQuery) ??
    parseCompositeEndpoint(termHop?.target?.pathAndQuery)
  const terminalNormalizedEndpoint = termParsed
    ? normalizeEndpointTemplate(termParsed.endpoint)
    : null
  const terminalMethod =
    termParsed?.method ??
    normalizeCompositeMethod(termEx?.method) ??
    normalizeCompositeMethod(termHop?.target?.method) ??
    null
  const terminalKey = terminalNormalizedEndpoint
    ? mintOperationKey({ method: terminalMethod, endpoint: terminalNormalizedEndpoint })
    : null
  if (
    terminalKey &&
    terminalNormalizedEndpoint &&
    !isGenericSharedAuthOrUtilityEndpoint(terminalNormalizedEndpoint)
  ) {
    nonGenericHopKeys.add(terminalKey)
  }
  const upstreamNonGenericKeys = new Set<CanonicalOperationKey>(
    [...nonGenericHopKeys].filter(k => k !== terminalKey),
  )

  let effectiveActionTerminalKey = terminalKey
  if (resolvedHops.length >= 2) {
    const pen = resolvedHops[resolvedHops.length - 2]
    if (
      resolvedHops.length >= 3 &&
      terminalMethod === 'GET' &&
      pen &&
      !pen.generic &&
      pen.method &&
      MUTATING_HTTP_METHODS.has(pen.method)
    ) {
      effectiveActionTerminalKey = pen.key
    } else if (
      terminalNormalizedEndpoint &&
      isGenericSharedAuthOrUtilityEndpoint(terminalNormalizedEndpoint)
    ) {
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

export function compositeChainRichnessScore(
  sig: CompositeChainDedupSignature | null | undefined,
): number {
  return sig ? sig.hopCount * 100 + sig.verifiedEdgeCount * 10 + (sig.isModeA ? 5 : 0) : 0
}

export function setIntersectionCount(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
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
    incoming.terminalNormalizedEndpoint &&
    existing.terminalNormalizedEndpoint &&
    incoming.terminalNormalizedEndpoint === existing.terminalNormalizedEndpoint &&
    compositeMethodsCompatible(incoming.terminalMethod, existing.terminalMethod),
  )
  const sameChainId = Boolean(
    incoming.chainId && existing.chainId && incoming.chainId === existing.chainId,
  )
  if (sameTerminal) {
    if (options.vulnClassesEquivalent || sameChainId) return 'collapse_in_place'
    const upOverlap = setIntersectionCount(
      incoming.upstreamNonGenericKeys,
      existing.upstreamNonGenericKeys,
    )
    return upOverlap >= 1 ? 'collapse_in_place' : 'none'
  }

  const inHops = incoming.nonGenericHopKeys
  const exHops = existing.nonGenericHopKeys
  const overlap = setIntersectionCount(inHops, exHops)
  if (
    incoming.effectiveActionTerminalKey &&
    existing.effectiveActionTerminalKey &&
    incoming.effectiveActionTerminalKey === existing.effectiveActionTerminalKey &&
    overlap >= 1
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
    return incoming.hopCount > existing.hopCount && exTermInIn && !inTermInEx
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
  const pr =
    specRow?.proofReceipt && typeof specRow.proofReceipt === 'object'
      ? (specRow.proofReceipt as Record<string, unknown>)
      : undefined
  const specObj =
    specRow?.spec && typeof specRow.spec === 'object'
      ? (specRow.spec as Record<string, unknown>)
      : undefined
  return extractCompositeChainDedupSignature({
    origin: row.finding.origin,
    evidence: ev,
    compositeReceipt: ev?.compositeReceipt ?? pr?.compositeReceipt ?? specObj?.compositeReceipt,
    compositeVerification:
      ev?.compositeVerification ?? pr?.compositeVerification ?? specObj?.compositeVerification,
  })
}

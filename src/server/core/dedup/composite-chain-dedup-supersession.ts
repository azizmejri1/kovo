/** Shared-root-cause, shared-mint-root, and root-violation-quotient composite supersession matchers (split from `composite-chain-dedup.ts`). */
import { mintOperationKey, type CanonicalOperationKey } from '../../protocol/operation-key.ts'
import { normalizeEndpointTemplate } from './finding-fingerprint.ts'
import { DEFAULT_ORIGIN_POLICY } from './origin-policy.ts'
import type { OriginPolicy } from './origin-policy.ts'
import {
  compareImpactDepth,
  isGenericSharedAuthOrUtilityEndpoint,
  selectPersonaRootMintHop,
} from './root-violation-edge.ts'
import type { CallerDenial, HopPrincipalMap, RootMintSubject } from './root-violation-edge.ts'
import { rootViolationQuotient } from './spi.ts'
import {
  ECONOMIC_LOGIC_CLASS_SET,
  isAuthzPrivescClassSupersessionCompatible,
} from './composite-chain-dedup-class-compat.ts'
import type { HopActorMap } from './composite-chain-dedup-root-violation.ts'
import {
  MUTATING_HTTP_METHODS,
  compositeOriginsHostAliasEquivalent,
  normalizeCompositeMethod,
  parseCompositeEndpoint,
} from './composite-chain-dedup-signature.ts'
import type {
  RawCompositeHopLike,
  RawCompositeReceiptLike,
} from './composite-chain-dedup-signature.ts'
import {
  compositeTerminalOperationKey,
  extractCompositeTerminalSpec,
  rankCompositeSupersession,
} from './composite-chain-dedup-terminal.ts'
import type { UpstreamSupersessionEndpointLike } from './composite-chain-dedup-terminal.ts'

/**
 * Origin-agnostic upstream capability-mint lineage (hop order): `METHOD /template` of every non-terminal hop that
 * mints a capability (declares `producedCapabilities` or sources a capability-carrying causal edge), flagged generic
 * when the hop is a shared auth/utility endpoint.
 */
function compositeMintLineageHops(receipt: RawCompositeReceiptLike): Array<{
  hop: RawCompositeHopLike
  key: CanonicalOperationKey
  generic: boolean
  lookupOnly: boolean
}> {
  const out: Array<{
    hop: RawCompositeHopLike
    key: CanonicalOperationKey
    generic: boolean
    lookupOnly: boolean
  }> = []
  if (!Array.isArray(receipt.hops) || receipt.hops.length < 2) return out
  const termHopId =
    typeof receipt.terminalImpact?.terminalHopId === 'string'
      ? receipt.terminalImpact.terminalHopId
      : null
  const termHop =
    (termHopId ? receipt.hops.find(h => h?.hopId === termHopId) : undefined) ??
    receipt.hops[receipt.hops.length - 1]
  const capSourceHopIds = new Set<string>(),
    valueSourceHopIds = new Set<string>()
  for (const raw of Array.isArray(receipt.causalEdges) ? receipt.causalEdges : []) {
    const e = raw as {
      kind?: unknown
      fromHopId?: unknown
      capabilityHandle?: unknown
      sourceCapabilityId?: unknown
    } | null
    if (typeof e?.fromHopId !== 'string') continue
    if (e.kind === 'value_binding' && typeof e.capabilityHandle === 'string')
      valueSourceHopIds.add(e.fromHopId)
    if (
      (e.kind === 'value_binding' && typeof e.capabilityHandle === 'string') ||
      (e.kind === 'derived_crypto_binding' && typeof e.sourceCapabilityId === 'string')
    )
      capSourceHopIds.add(e.fromHopId)
  }
  for (const hop of receipt.hops) {
    if (!hop || hop === termHop) continue
    const produces =
      Array.isArray(hop.producedCapabilities) &&
      hop.producedCapabilities.some(c => typeof c === 'string' && c.trim())
    const mints = produces || (typeof hop.hopId === 'string' && capSourceHopIds.has(hop.hopId))
    const parsed = mints ? parseCompositeEndpoint(hop.target?.pathAndQuery) : null
    const method = parsed ? (parsed.method ?? normalizeCompositeMethod(hop.target?.method)) : null
    if (!parsed || !method) continue
    const normalizedEndpoint = normalizeEndpointTemplate(parsed.endpoint)
    // A hop that only sources a `derived_crypto_binding` (key / material lookup) is not itself a capability mint.
    const lookupOnly =
      !produces && !(typeof hop.hopId === 'string' && valueSourceHopIds.has(hop.hopId))
    out.push({
      hop,
      key: mintOperationKey({ method, endpoint: normalizedEndpoint }),
      generic: isGenericSharedAuthOrUtilityEndpoint(normalizedEndpoint),
      lookupOnly,
    })
  }
  return out
}

/** Non-generic upstream capability-mint lineage keys (`METHOD /template`). */
function compositeMintLineageKeys(receipt: RawCompositeReceiptLike): Set<CanonicalOperationKey> {
  return new Set(
    compositeMintLineageHops(receipt)
      .filter(h => !h.generic)
      .map(h => h.key),
  )
}

/**
 * Root mint spec: the EARLIEST non-generic capability-mint hop (exact `METHOD /template`, plus its concrete path) and its
 * root evidence — the hop's `entityId` and every `value_binding` capabilityHandle / valueDigest sourced FROM that root hop.
 * Aligned with `rootHopCandidates`: a hop that only feeds a `derived_crypto_binding` (prerequisite lookup) ranks strictly
 * below every real capability mint. Null when the lineage holds only generic shared auth/utility mints.
 */
function rootMintSpec(
  receipt: RawCompositeReceiptLike,
  hopActors?: HopActorMap | null,
  callerDenials?: readonly CallerDenial[] | null,
): { key: string; concretePath: string; entityId: string | null; evidence: Set<string> } | null {
  const lineage = compositeMintLineageHops(receipt)
  // Same selector as `extractRootViolationEdge`: the earliest persona-originated privilege-crossing mint wins; else the
  // earliest non-generic mint (legacy fallback when `hopActors` is absent or no hop qualifies).
  const persona = selectPersonaRootMintHop(receipt, hopActors, callerDenials)
  const root =
    (persona ? lineage.find(h => h.hop === persona && !h.generic) : undefined) ??
    lineage.find(h => !h.generic && !h.lookupOnly) ??
    lineage.find(h => !h.generic)
  if (!root) return null
  const evidence = new Set<string>()
  for (const raw of Array.isArray(receipt.causalEdges) ? receipt.causalEdges : []) {
    const e = raw as {
      kind?: unknown
      fromHopId?: unknown
      capabilityHandle?: unknown
      valueDigest?: unknown
    } | null
    if (
      e?.kind !== 'value_binding' ||
      typeof root.hop.hopId !== 'string' ||
      e.fromHopId !== root.hop.hopId
    )
      continue
    if (typeof e.capabilityHandle === 'string' && e.capabilityHandle.trim())
      evidence.add(`cap:${e.capabilityHandle.trim()}`)
    if (typeof e.valueDigest === 'string' && e.valueDigest.trim())
      evidence.add(`digest:${e.valueDigest.trim().toLowerCase()}`)
  }
  const entityId =
    typeof root.hop.entityId === 'string' && root.hop.entityId.trim()
      ? root.hop.entityId.trim().toLowerCase()
      : null
  const concretePath = (parseCompositeEndpoint(root.hop.target?.pathAndQuery)?.endpoint ?? '')
    .split(/[?#]/, 1)[0]!
    .replace(/\/+$/, '')
    .toLowerCase()
  return { key: root.key, concretePath, entityId, evidence }
}

/**
 * Shared-root-cause composite dedup: two confirmed >=2-hop composites collapse when they share the same
 * non-generic terminal path family + method on host-alias-equivalent terminal origins AND an upstream
 * capability-mint lineage, regardless of the finding-row origin alias or worker class label. The deeper
 * composite supersedes the shallower one; distinct ports never collapse.
 */
export function matchSharedRootCauseCompositeDedup<
  T extends UpstreamSupersessionEndpointLike,
>(input: {
  incomingReceipt: RawCompositeReceiptLike
  incomingOrigin: string
  incomingTerminalEndpoint?: string | null
  incomingOracleFamily?: string | null
  earlierCompReceipt: RawCompositeReceiptLike | undefined
  earlierOrigin: string
  earlierTerminalEndpoint?: string | null
  earlierOracleFamily?: string | null
  originPolicy?: OriginPolicy
}): {
  direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'
  matched: T[]
} {
  const { incomingReceipt, earlierCompReceipt } = input
  if (
    !earlierCompReceipt ||
    (incomingReceipt.hops?.length ?? 0) < 2 ||
    (earlierCompReceipt.hops?.length ?? 0) < 2
  )
    return { direction: 'none', matched: [] }
  const inTerm = extractCompositeTerminalSpec<T>(
    incomingReceipt,
    input.incomingOrigin,
    input.incomingTerminalEndpoint,
  )
  const exTerm = extractCompositeTerminalSpec<T>(
    earlierCompReceipt,
    input.earlierOrigin,
    input.earlierTerminalEndpoint,
  )
  if (
    !inTerm ||
    !exTerm ||
    compositeTerminalOperationKey(inTerm) !== compositeTerminalOperationKey(exTerm) ||
    !compositeOriginsHostAliasEquivalent(inTerm.origin, exTerm.origin, input.originPolicy)
  )
    return { direction: 'none', matched: [] }
  if (isGenericSharedAuthOrUtilityEndpoint(inTerm.normalizedEndpoint))
    return { direction: 'none', matched: [] }
  const exLineage = compositeMintLineageKeys(earlierCompReceipt)
  if (![...compositeMintLineageKeys(incomingReceipt)].some(k => exLineage.has(k)))
    return { direction: 'none', matched: [] }
  return {
    direction: rankCompositeSupersession(
      incomingReceipt,
      input.incomingOracleFamily,
      earlierCompReceipt,
      input.earlierOracleFamily,
    ),
    matched: [inTerm],
  }
}

const READ_HTTP_METHODS = new Set(['GET', 'HEAD'])
const normClassLabel = (v: unknown): string =>
  (typeof v === 'string' ? v : '')
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')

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
export function matchSharedMintRootDownstreamRead<
  T extends UpstreamSupersessionEndpointLike,
>(input: {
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
}): {
  direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'
  matched: T[]
} {
  const none = { direction: 'none' as const, matched: [] as T[] },
    { incomingReceipt, earlierCompReceipt } = input
  if (
    !earlierCompReceipt ||
    (incomingReceipt.hops?.length ?? 0) < 2 ||
    (earlierCompReceipt.hops?.length ?? 0) < 2
  )
    return none
  const inTerm = extractCompositeTerminalSpec<T>(
    incomingReceipt,
    input.incomingOrigin,
    input.incomingTerminalEndpoint,
  )
  const exTerm = extractCompositeTerminalSpec<T>(
    earlierCompReceipt,
    input.earlierOrigin,
    input.earlierTerminalEndpoint,
  )
  if (
    !inTerm ||
    !exTerm ||
    !compositeOriginsHostAliasEquivalent(inTerm.origin, exTerm.origin, input.originPolicy)
  )
    return none
  const inRead = READ_HTTP_METHODS.has(inTerm.method ?? ''),
    exRead = READ_HTTP_METHODS.has(exTerm.method ?? '')
  const inMut = MUTATING_HTTP_METHODS.has(inTerm.method ?? ''),
    exMut = MUTATING_HTTP_METHODS.has(exTerm.method ?? '')
  if (!((inRead && exMut) || (inMut && exRead))) return none
  const inRoot = rootMintSpec(
      incomingReceipt,
      input.incomingHopActors,
      input.incomingCallerDenials,
    ),
    exRoot = rootMintSpec(earlierCompReceipt, input.earlierHopActors, input.earlierCallerDenials)
  if (!inRoot || !exRoot || inRoot.key !== exRoot.key) return none
  if (isGenericSharedAuthOrUtilityEndpoint(inRoot.key.slice(inRoot.key.indexOf(' ') + 1)))
    return none
  if (isGenericSharedAuthOrUtilityEndpoint((inMut ? inTerm : exTerm).normalizedEndpoint))
    return none
  // Value-level identity (equal root entityId or a shared root valueDigest) always qualifies; a shared capabilityHandle LABEL
  // qualifies only when both roots hit the identical concrete target. Distinct root entities never collapse.
  if (inRoot.entityId && exRoot.entityId && inRoot.entityId !== exRoot.entityId) return none
  const shared = [...inRoot.evidence].filter(v => exRoot.evidence.has(v))
  if (
    !(inRoot.entityId && inRoot.entityId === exRoot.entityId) &&
    !shared.some(v => v.startsWith('digest:')) &&
    !(
      shared.length > 0 &&
      inRoot.concretePath !== '' &&
      inRoot.concretePath === exRoot.concretePath
    )
  )
    return none
  const inCls = normClassLabel(input.incomingVulnClass ?? incomingReceipt.terminalVulnClass),
    exCls = normClassLabel(input.earlierVulnClass ?? earlierCompReceipt.terminalVulnClass)
  if (
    !inCls ||
    !exCls ||
    [input.incomingOracleFamily, input.earlierOracleFamily].some(f =>
      ECONOMIC_LOGIC_CLASS_SET.has(normClassLabel(f)),
    )
  )
    return none
  if (
    !isAuthzPrivescClassSupersessionCompatible(
      { cwe: (input.earlierCwe ?? '').trim().toUpperCase(), vulnClass: exCls },
      { vulnClasses: [inCls] },
    ) ||
    !isAuthzPrivescClassSupersessionCompatible(
      { cwe: (input.incomingCwe ?? '').trim().toUpperCase(), vulnClass: inCls },
      { vulnClasses: [exCls] },
    )
  )
    return none
  return inMut
    ? { direction: 'incoming_supersedes_earlier', matched: [exTerm] }
    : { direction: 'earlier_supersedes_incoming', matched: [inTerm] }
}

/**
 * Final W2-P2 fallback: two >=2-hop composites whose terminals differ but which flow from one equivalent,
 * host-anchored `RootViolationEdge` (shared `rootViolationQuotient` predicate: strict D2=B on the ROOT-HOP
 * origin, root-hop family, anchors from host `hopActors` / root entity) collapse; the higher-impact terminal
 * (`compareImpactDepth`) supersedes, the earlier finding winning full ties. Reports `rootViolationQuotient`
 * (never `sameTerminal`); callers exempt it from the terminal-class gate because the root, not the terminal
 * class, is the shared violation.
 */
export function matchRootViolationQuotientComposite<
  T extends UpstreamSupersessionEndpointLike,
>(input: {
  incomingReceipt: RawCompositeReceiptLike
  incomingOrigin: string
  incomingTerminalEndpoint?: string | null
  incomingOracleFamily?: string | null
  earlierCompReceipt: RawCompositeReceiptLike | undefined
  earlierOrigin: string
  earlierTerminalEndpoint?: string | null
  earlierOracleFamily?: string | null
  incomingVulnClass?: string | null
  incomingCwe?: string | null
  incomingHopActors?: Readonly<Record<string, string | null>> | null
  earlierVulnClass?: string | null
  earlierCwe?: string | null
  earlierHopActors?: Readonly<Record<string, string | null>> | null
  incomingCallerDenials?: readonly CallerDenial[] | null
  earlierCallerDenials?: readonly CallerDenial[] | null
  originPolicy?: OriginPolicy
  incomingHopPrincipals?: HopPrincipalMap | null
  earlierHopPrincipals?: HopPrincipalMap | null
}): {
  direction: 'none' | 'incoming_supersedes_earlier' | 'earlier_supersedes_incoming'
  matched: T[]
  rootViolationQuotient?: boolean
} {
  const none = { direction: 'none' as const, matched: [] as T[] }
  if (
    !input.earlierCompReceipt ||
    (input.incomingReceipt.hops?.length ?? 0) < 2 ||
    (input.earlierCompReceipt.hops?.length ?? 0) < 2
  )
    return none
  const inTerm = extractCompositeTerminalSpec<T>(
    input.incomingReceipt,
    input.incomingOrigin,
    input.incomingTerminalEndpoint,
  )
  const exTerm = extractCompositeTerminalSpec<T>(
    input.earlierCompReceipt,
    input.earlierOrigin,
    input.earlierTerminalEndpoint,
  )
  if (!inTerm || !exTerm) return none
  const inSubject: RootMintSubject = {
    origin: input.incomingOrigin,
    method: inTerm.method,
    endpoint: inTerm.normalizedEndpoint,
    compositeReceipt: input.incomingReceipt,
    vulnClass: input.incomingVulnClass ?? null,
    cwe: input.incomingCwe ?? null,
    terminalOracleFamily: input.incomingOracleFamily ?? null,
    hopActors: input.incomingHopActors ?? null,
    callerDenials: input.incomingCallerDenials ?? null,
    hopPrincipals: input.incomingHopPrincipals ?? null,
  }
  const exSubject: RootMintSubject = {
    origin: input.earlierOrigin,
    method: exTerm.method,
    endpoint: exTerm.normalizedEndpoint,
    compositeReceipt: input.earlierCompReceipt,
    vulnClass: input.earlierVulnClass ?? null,
    cwe: input.earlierCwe ?? null,
    terminalOracleFamily: input.earlierOracleFamily ?? null,
    hopActors: input.earlierHopActors ?? null,
    callerDenials: input.earlierCallerDenials ?? null,
    hopPrincipals: input.earlierHopPrincipals ?? null,
  }
  if (
    !rootViolationQuotient.matches(inSubject, exSubject, {
      origin: input.originPolicy ?? DEFAULT_ORIGIN_POLICY,
    })
  )
    return none
  return compareImpactDepth(inSubject, exSubject) > 0
    ? { direction: 'incoming_supersedes_earlier', matched: [exTerm], rootViolationQuotient: true }
    : { direction: 'earlier_supersedes_incoming', matched: [inTerm], rootViolationQuotient: true }
}

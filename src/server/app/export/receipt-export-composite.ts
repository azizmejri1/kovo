/**
 * Portable ProofReceipt export — deterministic DAG hop ordering and redacted, digested
 * `PortableCompositeReceiptRecord` construction for multi-hop composite receipts.
 */
import { CAUSAL_EDGE_KINDS, REPLAY_MODES } from '../../composite-receipt.ts'
import type {
  CausalEdgeBinding,
  CompositeProofReceipt,
  HopReceipt,
} from '../../composite-receipt.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  compositeRecordDigest,
  scrubBodyPreview,
  scrubHeaders,
  scrubText,
} from './receipt-export-common.ts'
import {
  isKnownCompositeVerdict,
  mapCompositeVerdictToRetestVerdict,
} from './receipt-export-retest.ts'
import type {
  BuildPortableCompositeContext,
  CompositeReceiptExportInput,
  PortableCompositeEdgeBinding,
  PortableCompositeHopSummary,
  PortableCompositeReceiptRecord,
  PortableTranscriptSlice,
} from './receipt-export-types.ts'

export const VALID_EDGE_KINDS = new Set<string>(CAUSAL_EDGE_KINDS)
export const VALID_REPLAY_MODES = new Set<string>(REPLAY_MODES)

/** Deterministic topological hop ordering for DAG export, Markdown, and SARIF codeFlows. */
export function orderCompositeHops(receipt: CompositeProofReceipt): HopReceipt[] {
  const indexById = new Map<string, number>()
  const hopsById = new Map<string, HopReceipt>()
  for (let i = 0; i < receipt.hops.length; i += 1) {
    const hop = receipt.hops[i]!
    indexById.set(hop.hopId, i)
    hopsById.set(hop.hopId, hop)
  }
  const inDeg = new Map<string, number>(receipt.hops.map(h => [h.hopId, 0]))
  const outAdj = new Map<string, string[]>(receipt.hops.map(h => [h.hopId, []]))
  for (const edge of receipt.causalEdges) {
    if (
      !hopsById.has(edge.fromHopId) ||
      !hopsById.has(edge.toHopId) ||
      edge.fromHopId === edge.toHopId
    )
      continue
    outAdj.get(edge.fromHopId)!.push(edge.toHopId)
    inDeg.set(edge.toHopId, (inDeg.get(edge.toHopId) ?? 0) + 1)
  }

  const ready = receipt.hops.filter(h => (inDeg.get(h.hopId) ?? 0) === 0).map(h => h.hopId)
  const ordered: HopReceipt[] = []
  const visited = new Set<string>()
  while (ready.length > 0) {
    ready.sort((a, b) => (indexById.get(a) ?? 0) - (indexById.get(b) ?? 0))
    const id = ready.shift()!
    if (visited.has(id)) continue
    visited.add(id)
    const hop = hopsById.get(id)
    if (hop) ordered.push(hop)
    for (const next of outAdj.get(id) ?? []) {
      const rem = (inDeg.get(next) ?? 0) - 1
      inDeg.set(next, rem)
      if (rem === 0 && !visited.has(next)) ready.push(next)
    }
  }
  for (const hop of receipt.hops) {
    if (!visited.has(hop.hopId)) ordered.push(hop)
  }
  return ordered
}

export function isPortableCompositeReceiptRecord(
  value: unknown,
): value is PortableCompositeReceiptRecord {
  if (!value || typeof value !== 'object') return false
  const obj = value as Record<string, unknown>
  return (
    typeof obj.chainId === 'string' &&
    typeof obj.terminalVulnClass === 'string' &&
    typeof obj.recordSha256 === 'string' &&
    Array.isArray(obj.hops) &&
    Array.isArray(obj.causalEdges) &&
    !!obj.terminalImpact &&
    typeof obj.terminalImpact === 'object'
  )
}

function scrubCausalEdgeBinding(
  edge: CausalEdgeBinding,
  verified: boolean | null,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): PortableCompositeEdgeBinding {
  if (edge.kind === 'value_binding') {
    return {
      kind: edge.kind,
      fromHopId: edge.fromHopId,
      toHopId: edge.toHopId,
      verified,
      bindingDetail: {
        ...(edge.capabilityHandle
          ? { capabilityHandle: scrubText(edge.capabilityHandle, secrets, zdr) }
          : {}),
        ...(edge.valueDigest ? { valueDigest: edge.valueDigest.toLowerCase() } : {}),
        ...(edge.sourceExchangeId ? { sourceExchangeId: edge.sourceExchangeId } : {}),
        ...(edge.targetExchangeId ? { targetExchangeId: edge.targetExchangeId } : {}),
      },
    }
  }
  if (edge.kind === 'derived_crypto_binding') {
    return {
      kind: edge.kind,
      fromHopId: edge.fromHopId,
      toHopId: edge.toHopId,
      verified,
      bindingDetail: {
        sourceCapabilityId: scrubText(edge.sourceCapabilityId, secrets, zdr),
        ...(edge.derivedCapabilityId
          ? { derivedCapabilityId: scrubText(edge.derivedCapabilityId, secrets, zdr) }
          : {}),
        ...(edge.alg ? { alg: scrubText(edge.alg, secrets, zdr) } : {}),
      },
    }
  }
  if (edge.kind === 'state_transition_binding') {
    return {
      kind: edge.kind,
      fromHopId: edge.fromHopId,
      toHopId: edge.toHopId,
      verified,
      bindingDetail: {
        entityId: scrubText(edge.entityId, secrets, zdr),
        ablationExchangeIds: [...edge.ablationExchangeIds],
        ...(edge.mutationKind ? { mutationKind: scrubText(edge.mutationKind, secrets, zdr) } : {}),
      },
    }
  }
  return {
    kind: edge.kind,
    fromHopId: edge.fromHopId,
    toHopId: edge.toHopId,
    verified,
    bindingDetail: {
      correlationId: scrubText(edge.correlationId, secrets, zdr),
      channel: edge.channel,
      ...(edge.oobEventId ? { oobEventId: edge.oobEventId } : {}),
      ...(edge.browserTraceId ? { browserTraceId: edge.browserTraceId } : {}),
      ...(edge.pollRecordId ? { pollRecordId: edge.pollRecordId } : {}),
    },
  }
}

/**
 * Normalize, redact (with optional ZDR/PII scrubbing), and digest a `CompositeProofReceipt`
 * into a self-contained `PortableCompositeReceiptRecord`.
 */
export function buildPortableCompositeReceiptRecord(
  input: CompositeReceiptExportInput,
  ctx: BuildPortableCompositeContext = {},
): PortableCompositeReceiptRecord {
  const secrets = ctx.secrets ?? []
  const zdr = ctx.zdr === true
  const exchangesById = ctx.exchangesById
  const receipt = input.receipt
  const orderedHops = orderCompositeHops(receipt)

  const verifiedEdgeByKey = new Map<string, boolean>()
  for (const ve of input.verification?.verifiedEdges ?? []) {
    verifiedEdgeByKey.set(`${ve.fromHopId}->${ve.toHopId}:${ve.kind}`, ve.verified)
  }

  const citedExchangeIds = new Set<string>()
  const hops: PortableCompositeHopSummary[] = orderedHops.map((hop, idx) => {
    for (const exId of hop.exchangeIds) citedExchangeIds.add(exId)
    let rawActor: string | null = input.hopActors?.[hop.hopId] ?? null
    if (rawActor === null && exchangesById) {
      for (const exId of hop.exchangeIds) {
        const ex = exchangesById.get(exId)
        if (ex?.personaHandle) {
          rawActor = ex.personaHandle
          break
        }
      }
    }
    return {
      hopId: hop.hopId,
      order: idx + 1,
      surface: hop.surface,
      actor: rawActor !== null ? scrubText(rawActor, secrets, zdr) : null,
      origin: hop.target.origin,
      method: hop.target.method ?? null,
      pathAndQuery: hop.target.pathAndQuery
        ? scrubText(hop.target.pathAndQuery, secrets, zdr)
        : null,
      param: hop.target.param ? scrubText(hop.target.param, secrets, zdr) : null,
      claimedDelta: scrubText(hop.claimedDelta, secrets, zdr),
      exchangeIds: [...hop.exchangeIds],
      oobEventIds: [...hop.oobEventIds],
      browserTraceIds: [...hop.browserTraceIds],
      producedCapabilities: hop.producedCapabilities.map(c => scrubText(c, secrets, zdr)),
      consumedCapabilities: hop.consumedCapabilities.map(c => scrubText(c, secrets, zdr)),
      entityId: hop.entityId ? scrubText(hop.entityId, secrets, zdr) : null,
    }
  })

  const causalEdges: PortableCompositeEdgeBinding[] = receipt.causalEdges.map(edge => {
    if (edge.kind === 'state_transition_binding') {
      for (const abId of edge.ablationExchangeIds) citedExchangeIds.add(abId)
    }
    const key = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
    const verified = verifiedEdgeByKey.has(key) ? (verifiedEdgeByKey.get(key) ?? null) : null
    return scrubCausalEdgeBinding(edge, verified, secrets, zdr)
  })

  for (const exId of receipt.terminalImpact.preChainControlExchangeIds) citedExchangeIds.add(exId)
  for (const exId of receipt.terminalImpact.postChainReadbackExchangeIds) citedExchangeIds.add(exId)
  if (receipt.terminalImpact.modeAFailureExchangeId)
    citedExchangeIds.add(receipt.terminalImpact.modeAFailureExchangeId)

  const transcriptSlices: PortableTranscriptSlice[] = []
  if (exchangesById) {
    for (const exId of citedExchangeIds) {
      const ex = exchangesById.get(exId)
      if (!ex) continue
      transcriptSlices.push({
        exchangeId: ex.id,
        origin: ex.origin,
        finalOrigin: ex.finalOrigin,
        method: ex.method,
        pathAndQuery: scrubText(ex.pathAndQuery, secrets, zdr),
        personaHandle: ex.personaHandle ? scrubText(ex.personaHandle, secrets, zdr) : null,
        status: ex.status,
        mediaType: ex.mediaType,
        reqHeaders: scrubHeaders(ex.reqHeaders, secrets, zdr),
        respHeaders: scrubHeaders(ex.respHeaders, secrets, zdr),
        bodyPreview: scrubBodyPreview(ex.bodyPreview, secrets, zdr),
        bodySha256: ex.bodySha256,
        durationMs: ex.durationMs,
        capturedAt: new Date(ex.createdAt).toISOString(),
      })
    }
  }

  const resolvedCompositeVerdict = isKnownCompositeVerdict(input.compositeVerdict)
    ? input.compositeVerdict
    : null
  const effectiveRetestVerdict: 'reproduced' | 'fixed' | 'inconclusive' | null =
    resolvedCompositeVerdict
      ? mapCompositeVerdictToRetestVerdict(resolvedCompositeVerdict)
      : (input.patchRetestVerdict ?? null)
  const effectivePatchBrokeHopId =
    resolvedCompositeVerdict && resolvedCompositeVerdict !== 'fixed'
      ? null
      : effectiveRetestVerdict && effectiveRetestVerdict !== 'fixed'
        ? null
        : input.patchBrokeHopId
          ? scrubText(input.patchBrokeHopId, secrets, zdr)
          : null

  const baseRecord: Omit<PortableCompositeReceiptRecord, 'recordSha256'> = {
    chainId: receipt.chainId,
    findingId: input.findingId ?? null,
    title: input.title ? scrubText(input.title, secrets, zdr) : null,
    severity: input.severity ?? null,
    cwe: input.cwe ?? null,
    terminalVulnClass: receipt.terminalVulnClass,
    replayMode: receipt.replayMode,
    confirmed: input.verification?.confirmed ?? false,
    modeBVerified:
      input.verification?.modeBVerified ?? receipt.replayMode === 'one_shot_transcript',
    verificationReason: input.verification?.reason
      ? scrubText(input.verification.reason, secrets, zdr)
      : null,
    hopCount: hops.length,
    hops,
    causalEdges,
    terminalImpact: {
      terminalHopId: receipt.terminalImpact.terminalHopId,
      claimedImpact: scrubText(receipt.terminalImpact.claimedImpact, secrets, zdr),
      preChainControlExchangeIds: [...receipt.terminalImpact.preChainControlExchangeIds],
      postChainReadbackExchangeIds: [...receipt.terminalImpact.postChainReadbackExchangeIds],
      modeAFailureExchangeId: receipt.terminalImpact.modeAFailureExchangeId ?? null,
    },
    patchBrokeHopId: effectivePatchBrokeHopId,
    patchRetestVerdict: effectiveRetestVerdict,
    ...(resolvedCompositeVerdict ? { compositeVerdict: resolvedCompositeVerdict } : {}),
    transcriptSlices,
  }

  return {
    ...baseRecord,
    recordSha256: compositeRecordDigest(baseRecord),
  }
}

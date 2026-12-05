/**
 * Composite hop replay targets: faithful rebuilding of a hop's HTTP replay requests from the host factLog
 * or stored exchanges (re-binding fresh producer values and OOB canaries), and their broker execution
 * with fail-closed status classification and host-signed transcript evidence.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import type { BrokerExchangeResult, BrokerHttpRequest } from '../boundary/transport/broker.ts'
import type {
  CausalEdgeBinding,
  HostAsyncPollRecord,
  HostBrowserTrace,
  HostOobEvent,
  HostTranscriptEntry,
} from '../composite-receipt.ts'
import type { HostExchangeFact } from '../host-fact-log.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import type { BrokerExchange } from '../storage/store-session.ts'
import { personaForHopActor } from '../verify/script/agent-script-proof.ts'
import {
  findReplaySpecStepBody,
  inferEmittedCapabilitiesForHop,
  normalizeReplayHttpMethod,
  normalizeSlotName,
  readSlotValueFromResponse,
  rebuildStoredReplayHeaders,
  replaceAllToken,
  tryParseJsonBody,
} from './patch-workflow-context.ts'
import { errCodeOf, is2xx, isTransportOr5xx } from './patch-workflow-git.ts'
import type { BrokerReplayRunnerState } from './patch-workflow-replay-state.ts'
import {
  detectHttpPreconditionDrift,
  hasVaultScrubbedToken,
  sha256Hex,
  type BrokerCompositeReplayContext,
  type CompositeHopReplayContext,
  type CompositeHopReplayResult,
  type LiveReboundValue,
} from './patch-workflow-types.ts'

/** Host evidence accumulated while replaying one composite hop. */
export interface HopReplayAccumulator {
  entries: HostTranscriptEntry[]
  oobEvents: HostOobEvent[]
  browserTraces: HostBrowserTrace[]
  replayedExchangeIds: string[]
  replayedOobEventIds: string[]
  replayedBrowserTraceIds: string[]
  asyncPollRecords: HostAsyncPollRecord[]
  ablationByEdge: Record<string, string[]>
  pollByEdge: Record<string, string>
  reboundValueDigests: Record<string, string>
}

/** Per-hop replay scope shared by every hop-replay stage. */
export interface HopReplayScope {
  s: BrokerReplayRunnerState
  hopCtx: CompositeHopReplayContext
  override: Partial<BrokerHttpRequest> | undefined
  isTerminalHop: boolean
  edgeCorrIds: string[]
  acc: HopReplayAccumulator
}

export interface FaithfulHopTarget {
  req: BrokerHttpRequest
  originalStatus: number | null
  arm: ImpactStep['arm']
  persona: string | null
  bodyUnsealed: boolean
  injectedDigests: string[]
}

export interface MintedOobCanary {
  id: string
  token: string
  httpUrl: string
  dnsHost: string
}

type BuiltTarget =
  | { ok: true; target: FaithfulHopTarget }
  | { ok: false; errorCode: string; reason: string }

/** Mutable request plane a consumer hop is rebuilt into. */
interface HopRequestPlane {
  pathAndQuery: string
  body: string | undefined
  headers: Record<string, string> | undefined
  remainingRedacted: Set<string>
  injectedDigests: string[]
}

/** Stable key of a causal edge (`from->to:kind`) shared by the hop-replay maps. */
export const edgeKeyOf = (e: CausalEdgeBinding) => `${e.fromHopId}->${e.toHopId}:${e.kind}`

/**
 * Builds the hop's HTTP replay requests faithfully from host factLog / stored exchanges (and re-binds
 * fresh tokens); fails closed when a derived_crypto_binding source rotated without a caller override.
 */
export function buildFaithfulHopTargets(
  scope: HopReplayScope,
): { ok: true; targets: FaithfulHopTarget[] } | { ok: false; result: CompositeHopReplayResult } {
  const { s, hopCtx, override } = scope
  const { receipt, hop, incomingEdges } = hopCtx
  const hopTargets: FaithfulHopTarget[] = []
  const preCtrlSet = new Set(receipt.terminalImpact.preChainControlExchangeIds)

  // Check if any incoming derived_crypto_binding had changing source material without a caller override.
  for (const edge of incomingEdges) {
    if (edge.kind === 'derived_crypto_binding') {
      const ek = edgeKeyOf(edge)
      if (s.cryptoMaterialChangedEdges.has(ek) && !override) {
        return {
          ok: false,
          result: {
            outcome: 'inconclusive',
            errorCode: 'UNREBOUND_CRYPTO_EDGE',
            reason: `Hop "${hop.hopId}" depends on derived_crypto_binding from "${edge.fromHopId}" whose source material rotated; cannot re-derive signature faithfully without custom runner.`,
          },
        }
      }
    }
  }

  for (const origExId of hop.exchangeIds) {
    const fact = s.lookupFact(origExId)
    const orig = s.lookupOriginalExchange(origExId)
    if (!fact && !orig) continue
    const built = buildFaithfulHopTarget(scope, {
      origExId,
      fact,
      orig,
      isCtrl: preCtrlSet.has(origExId),
    })
    if (!built.ok)
      return {
        ok: false,
        result: { outcome: 'inconclusive', errorCode: built.errorCode, reason: built.reason },
      }
    hopTargets.push(built.target)
  }
  if (hopTargets.length === 0) {
    const built = buildFaithfulHopTarget(scope, {
      origExId: null,
      fact: null,
      orig: null,
      isCtrl: false,
    })
    if (!built.ok)
      return {
        ok: false,
        result: { outcome: 'inconclusive', errorCode: built.errorCode, reason: built.reason },
      }
    hopTargets.push(built.target)
  }
  return { ok: true, targets: hopTargets }
}

function originalCarriedBody(origHeaders: Record<string, string> | undefined): boolean {
  return Boolean(
    origHeaders &&
    Object.entries(origHeaders).some(([k, v]) => {
      const lk = k.trim().toLowerCase()
      if (lk === 'content-type' && v.trim().length > 0) return true
      if (lk === 'content-length') {
        const n = Number(v.trim())
        return Number.isFinite(n) && n > 0
      }
      return false
    }),
  )
}

function buildFaithfulHopTarget(
  scope: HopReplayScope,
  params: {
    origExId: string | null
    fact: HostExchangeFact | null
    orig: (BrokerExchange & { body: string }) | null
    isCtrl: boolean
  },
): BuiltTarget {
  const { ctx, defaultAttackerPersona } = scope.s
  const { override } = scope
  const { hop } = scope.hopCtx
  const { origExId, fact, orig, isCtrl } = params
  const persona =
    override?.persona ??
    fact?.actor ??
    orig?.personaHandle ??
    personaForHopActor(ctx.hopActors?.[hop.hopId], defaultAttackerPersona)
  const origin = override?.origin ?? fact?.origin ?? orig?.origin ?? hop.target.origin
  const method =
    override?.method ?? normalizeReplayHttpMethod(fact?.method ?? orig?.method ?? hop.target.method)
  const pathAndQuery =
    override?.pathAndQuery ??
    fact?.pathAndQuery ??
    orig?.pathAndQuery ??
    hop.target.pathAndQuery ??
    '/'
  const specBody = findReplaySpecStepBody(ctx.replaySpec, method, pathAndQuery)
  const body: string | undefined =
    override?.body !== undefined
      ? override.body
      : fact !== null
        ? (fact.rawRequestBody ?? undefined)
        : specBody
  const hasSealedBody = override?.body !== undefined || fact !== null || specBody !== undefined
  const origHeaders = fact?.requestHeaders ?? orig?.reqHeaders
  if (originalCarriedBody(origHeaders) && !hasSealedBody) {
    return {
      ok: false,
      errorCode: 'MISSING_REQUEST_BODY',
      reason: `Cannot rebuild hop "${hop.hopId}"${origExId ? ` (${origExId})` : ''} faithfully: original request carried a body (content-type/content-length) not available in host factLog or replay overrides.`,
    }
  }
  const bodyUnsealed =
    !hasSealedBody && (method === 'POST' || method === 'PUT' || method === 'PATCH')

  const rebuiltHdrs = rebuildStoredReplayHeaders({
    rawHeaders: origHeaders,
    personaHandle: persona,
    grant: ctx.grant,
    overrideHeaders: override?.headers,
  })
  const plane: HopRequestPlane = {
    pathAndQuery,
    body,
    headers: rebuiltHdrs.headers ? { ...rebuiltHdrs.headers } : undefined,
    remainingRedacted: new Set(rebuiltHdrs.redactedHeaders),
    injectedDigests: [],
  }
  const rebindFailure = rebindIncomingValueEdges(scope, plane)
  if (rebindFailure) return rebindFailure

  if (plane.remainingRedacted.size > 0) {
    return {
      ok: false,
      errorCode: 'REDACTED_HEADER_UNAVAILABLE',
      reason: `Cannot rebuild hop "${hop.hopId}" faithfully: redacted request header(s) (${[...plane.remainingRedacted].join(', ')}) unavailable in host factLog.`,
    }
  }
  if (hasVaultScrubbedToken(plane.pathAndQuery) || hasVaultScrubbedToken(plane.body)) {
    return {
      ok: false,
      errorCode: 'REDACTED_REQUEST_UNAVAILABLE',
      reason: `Cannot rebuild hop "${hop.hopId}" faithfully: stored request URL or body contains redacted placeholders unavailable in host factLog.`,
    }
  }

  const headers = plane.headers
  return {
    ok: true,
    target: {
      req: {
        origin,
        method,
        pathAndQuery: plane.pathAndQuery,
        ...(persona ? { persona } : {}),
        ...(headers ? { headers } : {}),
        ...(plane.body !== undefined ? { body: plane.body } : {}),
        followRedirects: false,
        sessionGroupRole: isCtrl ? 'control' : 'probe',
        ...(ctx.runId ? { runId: ctx.runId } : {}),
        ...(ctx.assignmentId ? { assignmentId: ctx.assignmentId } : {}),
      },
      originalStatus: fact?.status ?? orig?.status ?? null,
      arm: isCtrl ? 'control' : 'probe',
      persona,
      bodyUnsealed,
      injectedDigests: plane.injectedDigests,
    },
  }
}

/** Dynamically re-binds incoming value_binding edges from the replayed producer's fresh output. */
function rebindIncomingValueEdges(
  scope: HopReplayScope,
  plane: HopRequestPlane,
): Extract<BuiltTarget, { ok: false }> | null {
  const { liveRebindingsByEdge } = scope.s
  const { override } = scope
  const { hop, incomingEdges } = scope.hopCtx
  for (const edge of incomingEdges) {
    if (edge.kind !== 'value_binding') continue
    const binding = liveRebindingsByEdge.get(edgeKeyOf(edge))
    if (!binding) continue

    if (binding.originalValue && binding.freshValue !== binding.originalValue) {
      const substituted = substituteFreshValue(plane, binding)
      if (substituted) {
        plane.injectedDigests.push(binding.freshDigest)
      } else if (!override && (binding.appearsInConsumer || Boolean(edge.valueDigest))) {
        return {
          ok: false,
          errorCode: 'UNREBOUND_DYNAMIC_TOKEN',
          reason: `Cannot faithfully re-bind fresh value from "${edge.fromHopId}" into consumer hop "${hop.hopId}": original token was not located in consumer request plane.`,
        }
      }
    } else if (
      !binding.originalValue &&
      edge.valueDigest &&
      binding.freshDigest !== edge.valueDigest.toLowerCase() &&
      !override
    ) {
      return {
        ok: false,
        errorCode: 'UNREBOUND_DYNAMIC_TOKEN',
        reason: `Producer "${edge.fromHopId}" minted a fresh value whose original token is unavailable for substitution into consumer hop "${hop.hopId}"; failing closed.`,
      }
    } else if (binding.freshValue) {
      const carried =
        plane.pathAndQuery.includes(binding.freshValue) ||
        (plane.body !== undefined && plane.body.includes(binding.freshValue)) ||
        Boolean(
          plane.headers && Object.values(plane.headers).some(v => v.includes(binding.freshValue)),
        )
      if (carried) plane.injectedDigests.push(binding.freshDigest)
    }
  }
  return null
}

/** Substitutes the producer's original value with its fresh value across the request plane. */
function substituteFreshValue(plane: HopRequestPlane, binding: LiveReboundValue): boolean {
  const originalValue = binding.originalValue!
  let substituted = false
  const pRes = replaceAllToken(plane.pathAndQuery, originalValue, binding.freshValue, true)
  if (pRes.changed) {
    plane.pathAndQuery = pRes.value
    substituted = true
  }
  if (plane.body !== undefined) {
    const bRes = replaceAllToken(plane.body, originalValue, binding.freshValue, false)
    if (bRes.changed) {
      plane.body = bRes.value
      substituted = true
    }
  }
  if (plane.headers) {
    for (const [hk, hv] of Object.entries(plane.headers)) {
      const hRes = replaceAllToken(hv, originalValue, binding.freshValue, false)
      if (hRes.changed) {
        plane.headers[hk] = hRes.value
        substituted = true
      }
    }
  }
  // If a redacted header matched this capability slot, restore it with the fresh value!
  if (plane.remainingRedacted.size > 0) {
    const slotNorm = normalizeSlotName(
      binding.slotPath.split('.').pop() ?? binding.capabilityHandle?.split(':').pop() ?? '',
    )
    for (const rk of [...plane.remainingRedacted]) {
      const rNorm = normalizeSlotName(rk)
      if (
        slotNorm.length >= 3 &&
        (rNorm === slotNorm ||
          rNorm.endsWith(slotNorm) ||
          slotNorm.endsWith(rNorm) ||
          rNorm === 'authorization')
      ) {
        plane.headers = plane.headers ?? {}
        plane.headers[rk] =
          rNorm === 'authorization' && !/^bearer\s+/i.test(binding.freshValue)
            ? `Bearer ${binding.freshValue}`
            : binding.freshValue
        plane.remainingRedacted.delete(rk)
        substituted = true
      }
    }
  }
  return substituted
}

/** Mints a fresh OOB canary for the hop and substitutes it for the recorded canaryToken. */
export function injectFreshOobCanary(
  scope: HopReplayScope,
  canaryBroker: NonNullable<BrokerCompositeReplayContext['canaryBroker']>,
  hopTargets: FaithfulHopTarget[],
): { ok: true; canary: MintedOobCanary } | { ok: false; result: CompositeHopReplayResult } {
  const { ctx } = scope.s
  const { hop } = scope.hopCtx
  if (!hop.canaryToken) {
    return {
      ok: false,
      result: {
        outcome: 'inconclusive',
        errorCode: 'UNREPLAYABLE_OOB_HOP',
        reason: `OOB hop "${hop.hopId}" lacks a recorded canaryToken for fresh canary substitution; failing closed as inconclusive.`,
      },
    }
  }
  const minted = canaryBroker.mintCanary(
    ctx.runId ?? 'composite-retest',
    `gate6-retest:${hop.hopId}`,
    hop.target.origin,
    { storage: ctx.storage, assignmentId: ctx.assignmentId },
  )
  let injectedCanary = false
  for (const target of hopTargets) {
    const pRes = replaceAllToken(target.req.pathAndQuery, hop.canaryToken, minted.token, true)
    if (pRes.changed) {
      target.req.pathAndQuery = pRes.value
      injectedCanary = true
    }
    if (target.req.body !== undefined) {
      const bRes = replaceAllToken(target.req.body, hop.canaryToken, minted.token, false)
      if (bRes.changed) {
        target.req.body = bRes.value
        injectedCanary = true
      }
    }
    if (target.req.headers) {
      for (const [hk, hv] of Object.entries(target.req.headers)) {
        const hRes = replaceAllToken(hv, hop.canaryToken, minted.token, false)
        if (hRes.changed) {
          target.req.headers[hk] = hRes.value
          injectedCanary = true
        }
      }
    }
  }
  if (!injectedCanary) {
    return {
      ok: false,
      result: {
        outcome: 'inconclusive',
        errorCode: 'UNREPLAYABLE_OOB_HOP',
        reason: `OOB hop "${hop.hopId}" original canaryToken could not be substituted into the replayed request; failing closed as inconclusive.`,
      },
    }
  }
  return { ok: true, canary: minted }
}

export interface HopTargetsExecution {
  failure: CompositeHopReplayResult | null
  lastStatus: number | null
  driftReason: string | null
  hopEmittedAll: Set<string>
}

/** Executes the hop's replay targets in order through the broker, stopping at the first failure. */
export async function executeHopTargets(
  scope: HopReplayScope,
  hopTargets: readonly FaithfulHopTarget[],
): Promise<HopTargetsExecution> {
  const { hop, incomingEdges, availableCapabilities } = scope.hopCtx
  const availSet = new Set(availableCapabilities)
  const hopConsumedCaps = [
    ...new Set([
      ...hop.consumedCapabilities.filter(c => availSet.has(c)),
      ...incomingEdges.flatMap(e =>
        e.kind === 'value_binding' && e.capabilityHandle && availSet.has(e.capabilityHandle)
          ? [e.capabilityHandle]
          : e.kind === 'derived_crypto_binding' && availSet.has(e.sourceCapabilityId)
            ? [e.sourceCapabilityId]
            : [],
      ),
    ]),
  ]
  const run: HopTargetsExecution = {
    failure: null,
    lastStatus: null,
    driftReason: null,
    hopEmittedAll: new Set<string>(),
  }
  for (const target of hopTargets) {
    run.failure = await replayHopTarget(scope, target, run, availSet, hopConsumedCaps)
    if (run.failure) return run
  }
  return run
}

function signedFailureEntry(
  scope: HopReplayScope,
  exchangeId: string,
  res: BrokerExchangeResult,
  target: FaithfulHopTarget,
  withBody: boolean,
): HostTranscriptEntry {
  return scope.s.buildSignedEntry({
    exchangeId,
    res,
    arm: target.arm,
    personaHandle: target.persona,
    ...(withBody && target.req.body !== undefined ? { requestBody: target.req.body } : {}),
    entityId: scope.hopCtx.hop.entityId,
  })
}

async function replayHopTarget(
  scope: HopReplayScope,
  target: FaithfulHopTarget,
  run: HopTargetsExecution,
  availSet: ReadonlySet<string>,
  hopConsumedCaps: string[],
): Promise<CompositeHopReplayResult | null> {
  const { ctx, origSlotsByEdge, liveRebindingsByEdge, recordReplayedExchange } = scope.s
  const { hop, hopIndex, outgoingEdges, signal } = scope.hopCtx
  const { entries, replayedExchangeIds, reboundValueDigests } = scope.acc
  let res: BrokerExchangeResult
  let rawResp: { body: string; headers: Record<string, string> } | null = null
  try {
    res = await ctx.broker.executeHttp(
      {
        ...target.req,
        onRawResponse: raw => {
          rawResp = raw
        },
      },
      ctx.grant,
      signal ?? AbortSignal.timeout(30_000),
    )
  } catch (err) {
    return {
      outcome: 'transport_error',
      errorCode: errCodeOf(err) ?? 'TRANSPORT_ERROR',
      reason: `Hop "${hop.hopId}" replay transport failure: ${err instanceof Error ? err.message : String(err)}`,
      ...(entries.length ? { entries } : {}),
    }
  }
  run.lastStatus = res.status
  const newExId = recordReplayedExchange(res, hop.hopId)
  replayedExchangeIds.push(newExId)

  if (isTransportOr5xx(res.status)) {
    entries.push(signedFailureEntry(scope, newExId, res, target, true))
    return {
      outcome: 'transport_error',
      httpStatus: res.status,
      errorCode: res.status > 0 ? `HTTP_${res.status}` : 'TRANSPORT_ERROR',
      entries,
      replayedExchangeIds,
      reason: `Hop "${hop.hopId}" returned HTTP ${res.status} (transport/server failure; failing closed).`,
    }
  }

  // R2-04 / R4-H-9 alignment: authenticated 401 means session/credential drift, NEVER a verified fix.
  if (res.status === 401 && target.persona) {
    entries.push(signedFailureEntry(scope, newExId, res, target, true))
    return {
      outcome: 'auth_setup_failed',
      httpStatus: res.status,
      errorCode: 'SESSION_DRIFTED',
      entries,
      replayedExchangeIds,
      reason: `Authenticated hop "${hop.hopId}" returned HTTP 401 (session drifted for persona "${target.persona}"; failing closed).`,
    }
  }

  // R4-H-9: 400/415/422 on a body-bearing method replayed without sealed request body is a lossy replay, NEVER a fix!
  if (target.bodyUnsealed && (res.status === 400 || res.status === 415 || res.status === 422)) {
    entries.push(signedFailureEntry(scope, newExId, res, target, false))
    return {
      outcome: 'inconclusive',
      httpStatus: res.status,
      errorCode: 'LOSSY_REPLAY_4XX',
      entries,
      replayedExchangeIds,
      reason: `Hop "${hop.hopId}" returned HTTP ${res.status} when replayed without a host-sealed request body; failing closed as inconclusive.`,
    }
  }

  // Inspect pre-redaction raw response strictly in-memory for capability & drift checks so broker
  // secret redaction of *token/*secret keys does not falsely look like a patched/sanitized server.
  const inspectBody = rawResp
    ? (rawResp as { body: string; headers: Record<string, string> }).body
    : res.body
  const inspectHeaders = rawResp
    ? (rawResp as { body: string; headers: Record<string, string> }).headers
    : res.respHeaders

  if (target.arm === 'probe') {
    const drift = detectHttpPreconditionDrift({
      status: res.status,
      body: inspectBody,
      isTerminalHop: scope.isTerminalHop,
      hopIndex,
      originalStatus: target.originalStatus,
    })
    if (drift) run.driftReason = drift
  }

  const inspectJson = tryParseJsonBody(inspectBody)
  const inferred =
    target.arm === 'probe'
      ? inferEmittedCapabilitiesForHop(
          hop,
          outgoingEdges,
          res.status,
          inspectBody,
          inspectJson,
          inspectHeaders,
          origSlotsByEdge,
        )
      : {
          emitted: [],
          reboundByEdge: new Map<string, LiveReboundValue>(),
          observedDigests: [],
          unresolvedFreshValueReason: null,
        }
  if (inferred.unresolvedFreshValueReason) {
    entries.push(signedFailureEntry(scope, newExId, res, target, true))
    return {
      outcome: 'inconclusive',
      httpStatus: res.status,
      errorCode: 'UNREBOUND_PRODUCER_VALUE',
      entries,
      replayedExchangeIds,
      reason: inferred.unresolvedFreshValueReason,
    }
  }
  for (const [ek, rv] of inferred.reboundByEdge) {
    liveRebindingsByEdge.set(ek, rv)
    reboundValueDigests[ek] = rv.freshDigest
  }
  // Track derived_crypto_binding source rotation so downstream consumers fail closed rather than resending stale signatures.
  if (target.arm === 'probe' && is2xx(res.status))
    trackDerivedCryptoRotation(scope, inspectBody, inspectJson, inspectHeaders)
  for (const c of inferred.emitted) run.hopEmittedAll.add(c)

  entries.push(
    signedProbeEvidenceEntry(scope, {
      exchangeId: newExId,
      res,
      target,
      inspectBody,
      inspectHeaders,
      availSet,
      emitted: inferred.emitted,
      consumed: target.arm === 'probe' ? hopConsumedCaps : [],
      observedDigests: inferred.observedDigests,
    }),
  )
  return null
}

function trackDerivedCryptoRotation(
  scope: HopReplayScope,
  inspectBody: string,
  inspectJson: unknown,
  inspectHeaders: Record<string, string>,
): void {
  const { origDerivedTokensByEdge, cryptoMaterialChangedEdges } = scope.s
  for (const oe of scope.hopCtx.outgoingEdges) {
    if (oe.kind !== 'derived_crypto_binding') continue
    const ek = edgeKeyOf(oe)
    const origMat = origDerivedTokensByEdge.get(ek)
    if (origMat) {
      const freshMat = readSlotValueFromResponse(
        { source: origMat.slotSource, path: origMat.slotPath },
        inspectBody,
        inspectJson,
        inspectHeaders,
      )
      if (
        typeof freshMat === 'string' &&
        freshMat.trim() &&
        freshMat.trim() !== origMat.originalValue
      ) {
        cryptoMaterialChangedEdges.add(ek)
      }
    }
  }
}

/** Host-signed entry of a replayed target with its correlation, capability and crypto evidence. */
function signedProbeEvidenceEntry(
  scope: HopReplayScope,
  e: {
    exchangeId: string
    res: BrokerExchangeResult
    target: FaithfulHopTarget
    inspectBody: string
    inspectHeaders: Record<string, string>
    availSet: ReadonlySet<string>
    emitted: string[]
    consumed: string[]
    observedDigests: string[]
  },
): HostTranscriptEntry {
  const { nextTs, buildSignedEntry } = scope.s
  const { hop, incomingEdges } = scope.hopCtx
  const { res, target, inspectBody, inspectHeaders, availSet } = e
  const matchedCorrIds =
    is2xx(res.status) && target.arm === 'probe'
      ? scope.edgeCorrIds.filter(
          cid =>
            inspectBody.includes(cid) ||
            res.pathAndQuery.includes(cid) ||
            Object.values(inspectHeaders).some(v => v.includes(cid)),
        )
      : []

  const cryptoAttestations =
    is2xx(res.status) && target.arm === 'probe'
      ? incomingEdges
          .filter(
            (ie): ie is Extract<CausalEdgeBinding, { kind: 'derived_crypto_binding' }> =>
              ie.kind === 'derived_crypto_binding' && availSet.has(ie.sourceCapabilityId),
          )
          .map(ie => ({
            derivedFromCapabilityId: ie.sourceCapabilityId,
            ...(ie.derivedCapabilityId ? { derivedCapabilityId: ie.derivedCapabilityId } : {}),
            alg: ie.alg ?? 'hmac-sha256',
            artifactDigest: sha256Hex(res.body || res.pathAndQuery),
            timestampMs: nextTs(),
          }))
      : []

  return buildSignedEntry({
    exchangeId: e.exchangeId,
    res,
    arm: target.arm,
    personaHandle: target.persona,
    ...(target.req.body !== undefined ? { requestBody: target.req.body } : {}),
    entityId: hop.entityId,
    correlationIds: matchedCorrIds,
    emittedCapabilities: e.emitted,
    consumedCapabilities: e.consumed,
    observedResponseDigests: e.observedDigests,
    injectedRequestDigests: target.injectedDigests,
    cryptoAttestations,
  })
}

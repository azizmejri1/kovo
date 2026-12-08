/**
 * Composite patch-retest broker replay state: the per-runner state shared by the precondition, hop-replay
 * and terminal-readback stages, and the pre-chain precondition setup stage.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import { randomUUID } from 'node:crypto'
import type { BrokerExchangeResult, BrokerHttpRequest } from '../boundary/transport/broker.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../composite-receipt.ts'
import type { HostExchangeFact } from '../host-fact-log.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import type { BrokerExchange } from '../storage/store-session.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../verify/replay/composite-grant-helpers.ts'
import {
  extractResponseSlotTokens,
  findReplaySpecStepBody,
  normalizeReplayHttpMethod,
  normalizeSlotName,
  rebuildStoredReplayHeaders,
  tryParseJsonBody,
} from './patch-workflow-context.ts'
import { errCodeOf, is2xx, isTransportOr5xx } from './patch-workflow-git.ts'
import {
  buildActorDescriptor,
  detectHttpPreconditionDrift,
  hasVaultScrubbedToken,
  signHostRecord,
  type BrokerCompositeReplayContext,
  type CompositePatchReplayRunner,
  type CompositePreconditionSetupResult,
  type ExtractedSlotToken,
  type LiveReboundValue,
  type OriginalValueSlot,
} from './patch-workflow-types.ts'

/** Per-runner replay state shared by the precondition, hop-replay and terminal-readback stages. */
export function createBrokerReplayRunnerState(
  ctx: BrokerCompositeReplayContext,
  signingKey: string,
  nowFn: () => number,
) {
  let lastTs = Math.max(0, nowFn() - 100)
  const nextTs = () => {
    lastTs = Math.max(lastTs + 10, nowFn())
    return lastTs
  }
  const grantOpts = buildCompositeVerifyOptionsFromGrant(ctx.grant)
  const defaultAttackerPersona = grantOpts?.attackerPersonas?.[0] ?? null
  const cachedOrigExchanges = new Map<string, (BrokerExchange & { body: string }) | null>()
  const lookupOriginalExchange = (exId: string): (BrokerExchange & { body: string }) | null => {
    if (cachedOrigExchanges.has(exId)) return cachedOrigExchanges.get(exId) ?? null
    if (!ctx.storage || !ctx.runId) {
      cachedOrigExchanges.set(exId, null)
      return null
    }
    try {
      const row = ctx.storage.getExchange(ctx.runId, exId)
      cachedOrigExchanges.set(exId, row)
      return row
    } catch {
      cachedOrigExchanges.set(exId, null)
      return null
    }
  }
  const lookupFact = (exId: string): HostExchangeFact | null =>
    ctx.factLog?.getExchange(exId) ?? null

  const liveRebindingsByEdge = new Map<string, LiveReboundValue>()
  const origSlotsByEdge = new Map<string, OriginalValueSlot>()
  const cryptoMaterialChangedEdges = new Set<string>()
  const origDerivedTokensByEdge = new Map<
    string,
    { slotSource: 'json' | 'header' | 'body'; slotPath: string; originalValue: string }
  >()
  let analyzedReceiptChainId: string | null = null

  const ensureOriginalEdgeAnalysis = (receipt: CompositeProofReceipt) => {
    if (analyzedReceiptChainId === receipt.chainId) return
    analyzedReceiptChainId = receipt.chainId
    const hopsById = new Map(receipt.hops.map(h => [h.hopId, h]))
    for (const edge of receipt.causalEdges) {
      const edgeKey = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
      const fromHop = hopsById.get(edge.fromHopId)
      const toHop = hopsById.get(edge.toHopId)
      const srcExId =
        (edge.kind === 'value_binding' ? edge.sourceExchangeId : undefined) ??
        fromHop?.exchangeIds[0]
      const tgtExId =
        (edge.kind === 'value_binding' ? edge.targetExchangeId : undefined) ?? toHop?.exchangeIds[0]
      const srcFact = srcExId ? lookupFact(srcExId) : null
      const srcRow = srcExId ? lookupOriginalExchange(srcExId) : null
      const tgtFact = tgtExId ? lookupFact(tgtExId) : null
      const tgtRow = tgtExId ? lookupOriginalExchange(tgtExId) : null
      const srcBody = srcFact?.rawResponseBody ?? srcRow?.body ?? ''
      const srcHeaders = srcFact?.responseHeaders ?? srcRow?.respHeaders ?? {}
      const srcJson = tryParseJsonBody(srcBody)
      const srcTokens = extractResponseSlotTokens(srcBody, srcJson, srcHeaders)
      if (srcTokens.length === 0) continue

      const tgtTextParts: string[] = []
      if (tgtFact?.pathAndQuery) tgtTextParts.push(tgtFact.pathAndQuery)
      else if (tgtRow?.pathAndQuery) tgtTextParts.push(tgtRow.pathAndQuery)
      if (tgtFact?.rawRequestBody) tgtTextParts.push(tgtFact.rawRequestBody)
      for (const hv of Object.values(tgtFact?.requestHeaders ?? tgtRow?.reqHeaders ?? {}))
        tgtTextParts.push(hv)
      const tgtText = tgtTextParts.join('\n')

      const tokenInConsumer = (val: string): boolean => {
        if (val.length < 4 || !tgtText) return false
        if (tgtText.includes(val)) return true
        const enc = encodeURIComponent(val)
        return enc !== val && tgtText.includes(enc)
      }

      if (edge.kind === 'value_binding') {
        let picked: ExtractedSlotToken | undefined
        if (edge.valueDigest) {
          picked = srcTokens.find(t => t.digest === edge.valueDigest!.toLowerCase())
        }
        if (!picked) {
          picked = srcTokens.find(t => t.value.length >= 6 && tokenInConsumer(t.value))
        }
        if (!picked && edge.capabilityHandle) {
          const capSlot = normalizeSlotName(edge.capabilityHandle.split(':').pop() ?? '')
          if (capSlot.length >= 3) {
            picked = srcTokens.find(
              t =>
                t.keyNorm === capSlot || t.keyNorm.endsWith(capSlot) || capSlot.endsWith(t.keyNorm),
            )
          }
        }
        if (picked) {
          origSlotsByEdge.set(edgeKey, {
            edgeKey,
            capabilityHandle: edge.capabilityHandle,
            originalValue: picked.value,
            originalDigest: picked.digest,
            slotSource: picked.source,
            slotPath: picked.path,
            appearsInConsumer: tokenInConsumer(picked.value),
          })
        }
      } else if (edge.kind === 'derived_crypto_binding') {
        const capSlot = normalizeSlotName(edge.sourceCapabilityId.split(':').pop() ?? '')
        const picked =
          capSlot.length >= 3
            ? srcTokens.find(
                t =>
                  t.keyNorm === capSlot ||
                  t.keyNorm.endsWith(capSlot) ||
                  capSlot.endsWith(t.keyNorm),
              )
            : undefined
        if (picked) {
          origDerivedTokensByEdge.set(edgeKey, {
            slotSource: picked.source,
            slotPath: picked.path,
            originalValue: picked.value,
          })
        }
      }
    }
  }

  let runScopeRev = 1
  if (ctx.storage && ctx.runId) {
    try {
      runScopeRev = ctx.storage.run(ctx.runId).scopeRevision
    } catch {
      /* default */
    }
  }

  const recordReplayedExchange = (res: BrokerExchangeResult, fallbackPrefix: string): string => {
    const customId = ctx.onExchange?.(res)
    if (typeof customId === 'string' && customId.trim()) return customId
    if (ctx.storage && ctx.runId && ctx.assignmentId) {
      try {
        const saved = ctx.storage.recordExchange({
          runId: ctx.runId,
          assignmentId: ctx.assignmentId,
          scopeRevision: runScopeRev,
          origin: res.origin,
          finalOrigin: res.finalOrigin,
          redirectOrigins: res.redirectOrigins,
          method: res.method,
          pathAndQuery: res.pathAndQuery,
          personaHandle: res.personaHandle ?? null,
          status: res.status,
          mediaType: res.mediaType,
          reqHeaders: res.reqHeaders,
          respHeaders: res.respHeaders,
          body: res.body,
          durationMs: res.durationMs,
        })
        return saved.id
      } catch {
        /* fall back to synthetic id */
      }
    }
    return `retest-${fallbackPrefix}-${randomUUID().slice(0, 8)}`
  }

  const buildSignedEntry = (params: {
    exchangeId: string
    res: BrokerExchangeResult
    arm: ImpactStep['arm']
    personaHandle: string | null
    requestBody?: string
    evidenceRole?: ImpactStep['evidenceRole']
    replayAttempt?: HostTranscriptEntry['replayAttempt']
    entityId?: string
    correlationIds?: string[]
    emittedCapabilities?: string[]
    consumedCapabilities?: string[]
    observedResponseDigests?: string[]
    injectedRequestDigests?: string[]
    cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
  }): HostTranscriptEntry => {
    const json = tryParseJsonBody(params.res.body)
    const reqJson =
      params.requestBody !== undefined ? tryParseJsonBody(params.requestBody) : undefined
    const persona = params.personaHandle ? ctx.grant.personas?.get(params.personaHandle) : undefined
    const step: ImpactStep = {
      id: params.exchangeId,
      arm: params.arm,
      method: params.res.method,
      status: params.res.status,
      actor: buildActorDescriptor(ctx.grant, params.personaHandle),
      pathAndQuery: params.res.pathAndQuery,
      route: params.res.pathAndQuery.split('?')[0] || '/',
      ...(json !== undefined ? { json } : {}),
      ...(params.res.body ? { body: params.res.body } : {}),
      ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      ...(params.requestBody !== undefined ? { requestBody: params.requestBody } : {}),
      ...(Object.keys(params.res.reqHeaders).length
        ? { requestHeaders: params.res.reqHeaders }
        : {}),
      ...(Object.keys(params.res.respHeaders).length
        ? { responseHeaders: params.res.respHeaders }
        : {}),
      ...(params.evidenceRole ? { evidenceRole: params.evidenceRole } : {}),
    }
    const base: HostTranscriptEntry = {
      exchangeId: params.exchangeId,
      origin: params.res.origin,
      step,
      timestampMs: nextTs(),
      actorPersona: params.personaHandle,
      ...(persona?.roleLabel ? { actorRoleLabel: persona.roleLabel } : {}),
      cleanSession: true,
      replayAttempt: params.replayAttempt ?? 'mode_a',
      ...(params.entityId ? { entityId: params.entityId } : {}),
      ...(params.correlationIds?.length ? { correlationIds: params.correlationIds } : {}),
      ...(params.emittedCapabilities?.length
        ? { emittedCapabilities: params.emittedCapabilities }
        : {}),
      ...(params.consumedCapabilities?.length
        ? { consumedCapabilities: params.consumedCapabilities }
        : {}),
      ...(params.observedResponseDigests?.length
        ? { observedResponseDigests: [...new Set(params.observedResponseDigests)] }
        : {}),
      ...(params.injectedRequestDigests?.length
        ? { injectedRequestDigests: [...new Set(params.injectedRequestDigests)] }
        : {}),
      ...(params.cryptoAttestations?.length
        ? { cryptoAttestations: params.cryptoAttestations }
        : {}),
    }
    return { ...base, hostSignature: signHostRecord(base, signingKey) }
  }

  return {
    ctx,
    signingKey,
    nextTs,
    defaultAttackerPersona,
    lookupOriginalExchange,
    lookupFact,
    liveRebindingsByEdge,
    origSlotsByEdge,
    cryptoMaterialChangedEdges,
    origDerivedTokensByEdge,
    ensureOriginalEdgeAnalysis,
    recordReplayedExchange,
    buildSignedEntry,
  }
}
export type BrokerReplayRunnerState = ReturnType<typeof createBrokerReplayRunnerState>

export async function prepareBrokerCompositePreconditions(
  s: BrokerReplayRunnerState,
  {
    receipt,
    signal,
  }: Parameters<NonNullable<CompositePatchReplayRunner['preparePreconditions']>>[0],
): Promise<CompositePreconditionSetupResult> {
  const {
    ctx,
    defaultAttackerPersona,
    lookupOriginalExchange,
    lookupFact,
    ensureOriginalEdgeAnalysis,
    recordReplayedExchange,
    buildSignedEntry,
  } = s
  ensureOriginalEdgeAnalysis(receipt)
  const missingPersonas = new Set<string>()
  const checkPersona = (handle: string | null | undefined) => {
    if (!handle || !handle.trim()) return
    const norm = handle.trim()
    if (/^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i.test(norm)) return
    if (!ctx.grant.personas?.has(norm)) missingPersonas.add(norm)
  }
  for (const hop of receipt.hops) {
    checkPersona(ctx.hopActors?.[hop.hopId])
    for (const exId of hop.exchangeIds) {
      const fact = lookupFact(exId)
      if (fact?.actor) checkPersona(fact.actor)
      const orig = lookupOriginalExchange(exId)
      if (orig?.personaHandle) checkPersona(orig.personaHandle)
    }
  }
  if (missingPersonas.size > 0) {
    return {
      status: 'auth_setup_failed',
      errorCode: 'AUTH_SETUP_FAILED',
      reason: `Required composite retest persona(s) missing from grant: ${[...missingPersonas].join(', ')}`,
    }
  }

  const entries: HostTranscriptEntry[] = []
  const preCtrlIds: string[] = []
  for (const ctrlId of receipt.terminalImpact.preChainControlExchangeIds) {
    const fact = lookupFact(ctrlId)
    const orig = lookupOriginalExchange(ctrlId)
    if (!fact && !orig) continue
    const origin = fact?.origin ?? orig!.origin
    const method = normalizeReplayHttpMethod(fact?.method ?? orig!.method)
    const pathAndQuery = fact?.pathAndQuery ?? orig!.pathAndQuery
    const persona = fact?.actor ?? orig?.personaHandle ?? defaultAttackerPersona
    const { headers, redactedHeaders } = rebuildStoredReplayHeaders({
      rawHeaders: fact?.requestHeaders ?? orig?.reqHeaders,
      personaHandle: persona,
      grant: ctx.grant,
    })
    if (redactedHeaders.length > 0 || hasVaultScrubbedToken(pathAndQuery)) {
      return {
        status: 'inconclusive',
        errorCode: 'REDACTED_CONTROL_UNAVAILABLE',
        reason: `Pre-chain control exchange "${ctrlId}" contains redacted request material unavailable in host factLog.`,
      }
    }
    const body =
      fact?.rawRequestBody ?? findReplaySpecStepBody(ctx.replaySpec, method, pathAndQuery)
    const req: BrokerHttpRequest = {
      origin,
      method,
      pathAndQuery,
      ...(persona ? { persona } : {}),
      ...(headers ? { headers } : {}),
      ...(body !== undefined && body !== null ? { body } : {}),
      followRedirects: false,
      sessionGroupRole: 'control',
      ...(ctx.runId ? { runId: ctx.runId } : {}),
      ...(ctx.assignmentId ? { assignmentId: ctx.assignmentId } : {}),
    }
    let res: BrokerExchangeResult
    try {
      res = await ctx.broker.executeHttp(req, ctx.grant, signal ?? AbortSignal.timeout(30_000))
    } catch (err) {
      return {
        status: 'transport_error',
        errorCode: errCodeOf(err) ?? 'TRANSPORT_ERROR',
        reason: `Pre-chain control replay failed: ${err instanceof Error ? err.message : String(err)}`,
      }
    }
    if (isTransportOr5xx(res.status)) {
      return {
        status: 'transport_error',
        httpStatus: res.status,
        errorCode: res.status > 0 ? `HTTP_${res.status}` : 'TRANSPORT_ERROR',
        reason: `Pre-chain control returned HTTP ${res.status}`,
      }
    }
    if (res.status === 401 && persona) {
      return {
        status: 'auth_setup_failed',
        httpStatus: res.status,
        errorCode: 'SESSION_DRIFTED',
        reason: `Authenticated pre-chain control returned HTTP 401 (session drifted for persona "${persona}").`,
      }
    }
    const origStatus = fact?.status ?? orig?.status ?? null
    if (
      origStatus !== null &&
      (origStatus === 401 || origStatus === 403 || origStatus === 404) &&
      is2xx(res.status)
    ) {
      return {
        status: 'precondition_changed',
        httpStatus: res.status,
        errorCode: 'CONTROL_STATE_DRIFT',
        reason: `Pre-chain denied control ${method} ${pathAndQuery} returned HTTP ${res.status} instead of expected denial (HTTP ${origStatus}); target state drifted.`,
      }
    }
    if (is2xx(origStatus)) {
      const drift = detectHttpPreconditionDrift({
        status: res.status,
        body: res.body,
        isTerminalHop: false,
        hopIndex: 0,
        originalStatus: origStatus,
      })
      if (drift) {
        return {
          status: 'precondition_changed',
          httpStatus: res.status,
          errorCode: 'PRECONDITION_CHANGED',
          reason: `Pre-chain control ${method} ${pathAndQuery}: ${drift}`,
        }
      }
    }
    const newId = recordReplayedExchange(res, 'prectrl')
    preCtrlIds.push(newId)
    entries.push(
      buildSignedEntry({
        exchangeId: newId,
        res,
        arm: 'control',
        personaHandle: persona,
        ...(body ? { requestBody: body } : {}),
        replayAttempt: 'mode_a',
      }),
    )
  }
  return {
    status: 'ok',
    ...(entries.length ? { entries } : {}),
    ...(preCtrlIds.length ? { preChainControlExchangeIds: preCtrlIds } : {}),
  }
}

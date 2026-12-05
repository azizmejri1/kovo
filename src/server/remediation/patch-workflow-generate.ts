/**
 * Patch workflow generation: fresh-provider LLM calls with JSON extraction for the author/reviewer, and
 * the broker-backed replay of one composite hop (regenerating its signed host transcript evidence).
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import { randomUUID } from 'node:crypto'
import type { BrokerExchangeResult, BrokerHttpRequest } from '../boundary/transport/broker.ts'
import type { CausalEdgeBinding, HostAsyncPollRecord, HostBrowserTrace, HostOobEvent, HostTranscriptEntry } from '../composite-receipt.ts'
import type { HostExchangeFact } from '../host-fact-log.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import { providerOptionsFor } from '../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { isProfileHealthy, resolveProfilePoolForRole, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { providerPool, type TelemetryCallback, type UsageCallback } from '../runtime/llm/provider.ts'
import type { BrokerExchange } from '../storage/store-session.ts'
import { personaForHopActor } from '../verify/script/agent-script-proof.ts'
import {
  findReplaySpecStepBody, inferEmittedCapabilitiesForHop, normalizeReplayHttpMethod, normalizeSlotName, readSlotValueFromResponse,
  rebuildStoredReplayHeaders, replaceAllToken, tryParseJsonBody, type BrokerReplayRunnerState,
} from './patch-workflow-context.ts'
import { errCodeOf, is2xx, isTransportOr5xx } from './patch-workflow-git.ts'
import {
  detectHttpPreconditionDrift, hasVaultScrubbedToken, sha256Hex, signHostRecord, type CompositeHopReplayContext,
  type CompositeHopReplayResult, type LiveReboundValue, type PatchLlmCall,
} from './patch-workflow-types.ts'

export function extractJsonBlock(raw: string): unknown {
  const trimmed = raw.trim()
  const fence = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i)
  const body = fence ? fence[1]!.trim() : trimmed
  const start = body.indexOf('{'), end = body.lastIndexOf('}')
  if (start === -1 || end <= start) throw new Error('Expected JSON object in patch agent response.')
  return JSON.parse(body.slice(start, end + 1))
}

export function makeFreshProviderCall(
  profiles: readonly ResolvedModelProfile[],
  scenario: string,
  options: {
    runId?: string
    signal?: AbortSignal
    secrets?: readonly NamedSecret[]
    onUsage?: UsageCallback
    onTelemetry?: TelemetryCallback
  },
): PatchLlmCall {
  return async ({ systemPrompt, userPrompt }) => {
    const routed = resolveProfilePoolForRole('reasoning', profiles)
    const primary = routed.find(p => isProfileHealthy(p, Date.now())) ?? routed[0]
    const purpose = scenario === 'patch-reviewer' ? 'patch-reviewer' : 'patch-author'
    const { models, model } = providerPool(
      routed,
      scenario,
      providerOptionsFor(options.runId, 'reasoning', purpose, {
        profile: primary,
        signal: options.signal,
        secrets: options.secrets,
        onUsage: options.onUsage,
        onTelemetry: options.onTelemetry,
        maxCalls: 2,
        thinkingLevel: primary?.thinkingLevel === 'off' ? 'off' : 'high',
      }),
    )
    const stream = models.stream(model, {
      systemPrompt: redact(systemPrompt, options.secrets),
      messages: [{ role: 'user', content: redact(userPrompt, options.secrets), timestamp: Date.now() }],
      tools: [],
    })
    let out = ''
    for await (const ev of stream) if (ev.type === 'text_delta' && typeof ev.delta === 'string') out += ev.delta
    const res = await stream.result()
    if (!out && Array.isArray(res.content)) {
      out = res.content.filter((p): p is { type: 'text'; text: string } => p.type === 'text' && typeof p.text === 'string').map(p => p.text).join('')
    }
    return out.trim()
  }
}

export async function replayBrokerCompositeHop(s: BrokerReplayRunnerState, hopCtx: CompositeHopReplayContext): Promise<CompositeHopReplayResult> {
  const { ctx, signingKey, nextTs, defaultAttackerPersona, lookupOriginalExchange, lookupFact, liveRebindingsByEdge, origSlotsByEdge, cryptoMaterialChangedEdges, origDerivedTokensByEdge, ensureOriginalEdgeAnalysis, recordReplayedExchange, buildSignedEntry } = s
  ensureOriginalEdgeAnalysis(hopCtx.receipt)
  const { receipt, hop, hopIndex, incomingEdges, outgoingEdges, availableCapabilities, signal } = hopCtx
  const isTerminalHop = hop.hopId === receipt.terminalImpact.terminalHopId
  const entries: HostTranscriptEntry[] = []
  const oobEvents: HostOobEvent[] = []
  const browserTraces: HostBrowserTrace[] = []
  const replayedExchangeIds: string[] = []
  const replayedOobEventIds: string[] = []
  const replayedBrowserTraceIds: string[] = []
  const asyncPollRecords: HostAsyncPollRecord[] = []
  const ablationByEdge: Record<string, string[]> = {}
  const pollByEdge: Record<string, string> = {}
  const reboundValueDigests: Record<string, string> = {}

  const needsBrowser = hop.surface === 'browser'
    || hop.browserTraceIds.length > 0
    || incomingEdges.some(e => e.kind === 'async_pivot_binding' && e.channel === 'browser_trace')
    || outgoingEdges.some(e => e.kind === 'async_pivot_binding' && e.channel === 'browser_trace')
  const needsOob = hop.oobEventIds.length > 0
    || incomingEdges.some(e => e.kind === 'async_pivot_binding' && e.channel === 'oob_relay')
    || outgoingEdges.some(e => e.kind === 'async_pivot_binding' && e.channel === 'oob_relay')

  if (hop.surface === 'ws' || hop.surface === 'sse') {
    return {
      outcome: 'inconclusive',
      errorCode: 'UNREPLAYABLE_SURFACE',
      reason: `Hop "${hop.hopId}" uses surface "${hop.surface}" which cannot be faithfully replayed via HTTP broker; failing closed.`,
    }
  }
  if (needsBrowser && !ctx.browser) {
    return {
      outcome: 'inconclusive',
      errorCode: 'UNREPLAYABLE_BROWSER_HOP',
      reason: `Hop "${hop.hopId}" requires ScopedBrowser execution, which is unavailable; failing closed as inconclusive.`,
    }
  }
  if (needsOob && !ctx.canaryBroker) {
    return {
      outcome: 'inconclusive',
      errorCode: 'UNREPLAYABLE_OOB_HOP',
      reason: `Hop "${hop.hopId}" requires CanaryBroker OOB execution, which is unavailable; failing closed as inconclusive.`,
    }
  }

  // 1) Replay stored state_transition_binding ablation controls when available.
  for (const edge of incomingEdges) {
    if (edge.kind !== 'state_transition_binding') continue
    const edgeKey = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
    const replayedAblations: string[] = []
    for (const abId of edge.ablationExchangeIds) {
      const abFact = lookupFact(abId)
      const orig = lookupOriginalExchange(abId)
      if (!abFact && !orig) continue
      const persona = abFact?.actor ?? orig?.personaHandle ?? defaultAttackerPersona
      const abMethod = normalizeReplayHttpMethod(abFact?.method ?? orig!.method)
      const abPath = abFact?.pathAndQuery ?? orig!.pathAndQuery
      const { headers: abHeaders, redactedHeaders } = rebuildStoredReplayHeaders({
        rawHeaders: abFact?.requestHeaders ?? orig?.reqHeaders,
        personaHandle: persona,
        grant: ctx.grant,
      })
      if (redactedHeaders.length > 0 || hasVaultScrubbedToken(abPath)) {
        return { outcome: 'inconclusive', errorCode: 'REDACTED_ABLATION_UNAVAILABLE', reason: `Ablation control "${abId}" for "${hop.hopId}" contains redacted request material unavailable in host factLog.` }
      }
      const abBody = abFact?.rawRequestBody ?? findReplaySpecStepBody(ctx.replaySpec, abMethod, abPath)
      try {
        const abRes = await ctx.broker.executeHttp({
          origin: abFact?.origin ?? orig!.origin,
          method: abMethod,
          pathAndQuery: abPath,
          ...(persona ? { persona } : {}),
          ...(abHeaders ? { headers: abHeaders } : {}),
          ...(abBody !== undefined && abBody !== null ? { body: abBody } : {}),
          followRedirects: false,
          sessionGroupRole: 'control',
          ...(ctx.runId ? { runId: ctx.runId } : {}),
          ...(ctx.assignmentId ? { assignmentId: ctx.assignmentId } : {}),
        }, ctx.grant, signal ?? AbortSignal.timeout(30_000))
        if (isTransportOr5xx(abRes.status)) {
          return { outcome: 'transport_error', httpStatus: abRes.status, errorCode: `HTTP_${abRes.status}`, reason: `Ablation control for "${hop.hopId}" returned HTTP ${abRes.status}.` }
        }
        if (abRes.status === 401 && persona) {
          return { outcome: 'auth_setup_failed', httpStatus: abRes.status, errorCode: 'SESSION_DRIFTED', reason: `Authenticated ablation control for "${hop.hopId}" returned HTTP 401 (session drifted).` }
        }
        const newAbId = recordReplayedExchange(abRes, `${hop.hopId}-ab`)
        replayedAblations.push(newAbId)
        entries.push(buildSignedEntry({
          exchangeId: newAbId,
          res: abRes,
          arm: 'control',
          personaHandle: persona,
          ...(abBody ? { requestBody: abBody } : {}),
          replayAttempt: 'ablation_control',
          entityId: edge.entityId,
        }))
      } catch (err) {
        return { outcome: 'transport_error', errorCode: errCodeOf(err) ?? 'TRANSPORT_ERROR', reason: `Ablation control replay failed: ${err instanceof Error ? err.message : String(err)}` }
      }
    }
    if (replayedAblations.length > 0) ablationByEdge[edgeKey] = replayedAblations
  }

  // 2) Route pure-browser hops directly through ScopedBrowser when available.
  const override = ctx.hopRequestOverrides?.[hop.hopId]
  const edgeCorrIds = [...new Set([
    ...incomingEdges.filter(e => e.kind === 'async_pivot_binding').map(e => e.correlationId),
    ...outgoingEdges.filter(e => e.kind === 'async_pivot_binding').map(e => e.correlationId),
  ])]

  if (needsBrowser && ctx.browser && hop.exchangeIds.length === 0) {
    const persona = override?.persona ?? personaForHopActor(ctx.hopActors?.[hop.hopId], defaultAttackerPersona)
    let visitPath = override?.pathAndQuery ?? hop.target.pathAndQuery ?? '/'
    for (const edge of incomingEdges) {
      if (edge.kind !== 'value_binding') continue
      const binding = liveRebindingsByEdge.get(`${edge.fromHopId}->${edge.toHopId}:${edge.kind}`)
      if (binding?.originalValue && binding.freshValue !== binding.originalValue) {
        visitPath = replaceAllToken(visitPath, binding.originalValue, binding.freshValue, true).value
      }
    }
    if (hasVaultScrubbedToken(visitPath)) {
      return { outcome: 'inconclusive', errorCode: 'REDACTED_BROWSER_URL', reason: `Browser hop "${hop.hopId}" target path contains redacted tokens.` }
    }
    try {
      const visit = await ctx.browser.visitPage({
        origin: override?.origin ?? hop.target.origin,
        pathAndQuery: visitPath,
        ...(persona ? { persona } : {}),
        ...(hop.canaryToken ? { canaryToken: hop.canaryToken } : {}),
        enableSinkHook: true,
      }, ctx.grant, signal ?? AbortSignal.timeout(30_000))
      const traceId = `retest-trace-${hop.hopId}-${randomUUID().slice(0, 8)}`
      const sinks = visit.attestedSinks?.length
        ? [...visit.attestedSinks]
        : visit.domSinkTraces.filter(s => s.containsCanary).map(s => s.sink)
      const traceBase: Omit<HostBrowserTrace, 'hostSignature'> = {
        id: traceId,
        origin: visit.origin,
        sinks,
        timestampMs: nextTs(),
        actorPersona: persona,
        ...(edgeCorrIds.length ? { correlationIds: edgeCorrIds } : {}),
      }
      browserTraces.push({ ...traceBase, hostSignature: signHostRecord(traceBase, signingKey) })
      replayedBrowserTraceIds.push(traceId)
      return {
        entries,
        browserTraces,
        replayedExchangeIds,
        replayedBrowserTraceIds,
        ...(visit.status !== null ? { httpStatus: visit.status } : {}),
      }
    } catch (err) {
      return { outcome: 'inconclusive', errorCode: errCodeOf(err) ?? 'BROWSER_REPLAY_ERROR', reason: `ScopedBrowser replay failed for hop "${hop.hopId}": ${err instanceof Error ? err.message : String(err)}` }
    }
  }

  // 3) Build the hop's HTTP replay requests faithfully from host factLog / stored exchanges (and re-bind fresh tokens).
  interface FaithfulHopTarget {
    req: BrokerHttpRequest
    originalStatus: number | null
    arm: ImpactStep['arm']
    persona: string | null
    bodyUnsealed: boolean
    injectedDigests: string[]
  }
  const hopTargets: FaithfulHopTarget[] = []
  const preCtrlSet = new Set(receipt.terminalImpact.preChainControlExchangeIds)

  // Check if any incoming derived_crypto_binding had changing source material without a caller override.
  for (const edge of incomingEdges) {
    if (edge.kind === 'derived_crypto_binding') {
      const ek = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
      if (cryptoMaterialChangedEdges.has(ek) && !override) {
        return {
          outcome: 'inconclusive',
          errorCode: 'UNREBOUND_CRYPTO_EDGE',
          reason: `Hop "${hop.hopId}" depends on derived_crypto_binding from "${edge.fromHopId}" whose source material rotated; cannot re-derive signature faithfully without custom runner.`,
        }
      }
    }
  }

  const buildTargetFromSource = (params: {
    origExId: string | null
    fact: HostExchangeFact | null
    orig: (BrokerExchange & { body: string }) | null
    isCtrl: boolean
  }): { ok: true; target: FaithfulHopTarget } | { ok: false; errorCode: string; reason: string } => {
    const { origExId, fact, orig, isCtrl } = params
    const persona = override?.persona ?? fact?.actor ?? orig?.personaHandle ?? personaForHopActor(ctx.hopActors?.[hop.hopId], defaultAttackerPersona)
    const origin = override?.origin ?? fact?.origin ?? orig?.origin ?? hop.target.origin
    const method = override?.method ?? normalizeReplayHttpMethod(fact?.method ?? orig?.method ?? hop.target.method)
    let pathAndQuery = override?.pathAndQuery ?? fact?.pathAndQuery ?? orig?.pathAndQuery ?? hop.target.pathAndQuery ?? '/'
    const specBody = findReplaySpecStepBody(ctx.replaySpec, method, pathAndQuery)
    let body: string | undefined = override?.body !== undefined
      ? override.body
      : fact !== null
        ? (fact.rawRequestBody ?? undefined)
        : specBody
    const hasSealedBody = override?.body !== undefined || fact !== null || specBody !== undefined
    const origHeaders = fact?.requestHeaders ?? orig?.reqHeaders
    const origHasBodyHeader = Boolean(origHeaders && Object.entries(origHeaders).some(([k, v]) => {
      const lk = k.trim().toLowerCase()
      if (lk === 'content-type' && v.trim().length > 0) return true
      if (lk === 'content-length') {
        const n = Number(v.trim())
        return Number.isFinite(n) && n > 0
      }
      return false
    }))
    if (origHasBodyHeader && !hasSealedBody) {
      return {
        ok: false,
        errorCode: 'MISSING_REQUEST_BODY',
        reason: `Cannot rebuild hop "${hop.hopId}"${origExId ? ` (${origExId})` : ''} faithfully: original request carried a body (content-type/content-length) not available in host factLog or replay overrides.`,
      }
    }
    const bodyUnsealed = !hasSealedBody && (method === 'POST' || method === 'PUT' || method === 'PATCH')

    const rebuiltHdrs = rebuildStoredReplayHeaders({
      rawHeaders: origHeaders,
      personaHandle: persona,
      grant: ctx.grant,
      overrideHeaders: override?.headers,
    })
    let headers = rebuiltHdrs.headers ? { ...rebuiltHdrs.headers } : undefined
    const remainingRedacted = new Set(rebuiltHdrs.redactedHeaders)
    const injectedDigests: string[] = []

    // Dynamically re-bind incoming value_binding edges from replayed producer's fresh output.
    for (const edge of incomingEdges) {
      if (edge.kind !== 'value_binding') continue
      const ek = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
      const binding = liveRebindingsByEdge.get(ek)
      if (!binding) continue

      if (binding.originalValue && binding.freshValue !== binding.originalValue) {
        let substituted = false
        const pRes = replaceAllToken(pathAndQuery, binding.originalValue, binding.freshValue, true)
        if (pRes.changed) { pathAndQuery = pRes.value; substituted = true }
        if (body !== undefined) {
          const bRes = replaceAllToken(body, binding.originalValue, binding.freshValue, false)
          if (bRes.changed) { body = bRes.value; substituted = true }
        }
        if (headers) {
          for (const [hk, hv] of Object.entries(headers)) {
            const hRes = replaceAllToken(hv, binding.originalValue, binding.freshValue, false)
            if (hRes.changed) { headers[hk] = hRes.value; substituted = true }
          }
        }
        // If a redacted header matched this capability slot, restore it with the fresh value!
        if (remainingRedacted.size > 0) {
          const slotNorm = normalizeSlotName(binding.slotPath.split('.').pop() ?? binding.capabilityHandle?.split(':').pop() ?? '')
          for (const rk of [...remainingRedacted]) {
            const rNorm = normalizeSlotName(rk)
            if (slotNorm.length >= 3 && (rNorm === slotNorm || rNorm.endsWith(slotNorm) || slotNorm.endsWith(rNorm) || rNorm === 'authorization')) {
              headers = headers ?? {}
              headers[rk] = rNorm === 'authorization' && !/^bearer\s+/i.test(binding.freshValue)
                ? `Bearer ${binding.freshValue}`
                : binding.freshValue
              remainingRedacted.delete(rk)
              substituted = true
            }
          }
        }
        if (substituted) {
          injectedDigests.push(binding.freshDigest)
        } else if (!override && (binding.appearsInConsumer || Boolean(edge.valueDigest))) {
          return {
            ok: false,
            errorCode: 'UNREBOUND_DYNAMIC_TOKEN',
            reason: `Cannot faithfully re-bind fresh value from "${edge.fromHopId}" into consumer hop "${hop.hopId}": original token was not located in consumer request plane.`,
          }
        }
      } else if (!binding.originalValue && edge.valueDigest && binding.freshDigest !== edge.valueDigest.toLowerCase() && !override) {
        return {
          ok: false,
          errorCode: 'UNREBOUND_DYNAMIC_TOKEN',
          reason: `Producer "${edge.fromHopId}" minted a fresh value whose original token is unavailable for substitution into consumer hop "${hop.hopId}"; failing closed.`,
        }
      } else if (binding.freshValue) {
        const carried = pathAndQuery.includes(binding.freshValue)
          || (body !== undefined && body.includes(binding.freshValue))
          || Boolean(headers && Object.values(headers).some(v => v.includes(binding.freshValue)))
        if (carried) injectedDigests.push(binding.freshDigest)
      }
    }

    if (remainingRedacted.size > 0) {
      return {
        ok: false,
        errorCode: 'REDACTED_HEADER_UNAVAILABLE',
        reason: `Cannot rebuild hop "${hop.hopId}" faithfully: redacted request header(s) (${[...remainingRedacted].join(', ')}) unavailable in host factLog.`,
      }
    }
    if (hasVaultScrubbedToken(pathAndQuery) || hasVaultScrubbedToken(body)) {
      return {
        ok: false,
        errorCode: 'REDACTED_REQUEST_UNAVAILABLE',
        reason: `Cannot rebuild hop "${hop.hopId}" faithfully: stored request URL or body contains redacted placeholders unavailable in host factLog.`,
      }
    }

    return {
      ok: true,
      target: {
        req: {
          origin,
          method,
          pathAndQuery,
          ...(persona ? { persona } : {}),
          ...(headers ? { headers } : {}),
          ...(body !== undefined ? { body } : {}),
          followRedirects: false,
          sessionGroupRole: isCtrl ? 'control' : 'probe',
          ...(ctx.runId ? { runId: ctx.runId } : {}),
          ...(ctx.assignmentId ? { assignmentId: ctx.assignmentId } : {}),
        },
        originalStatus: fact?.status ?? orig?.status ?? null,
        arm: isCtrl ? 'control' : 'probe',
        persona,
        bodyUnsealed,
        injectedDigests,
      },
    }
  }

  for (const origExId of hop.exchangeIds) {
    const fact = lookupFact(origExId)
    const orig = lookupOriginalExchange(origExId)
    if (!fact && !orig) continue
    const built = buildTargetFromSource({ origExId, fact, orig, isCtrl: preCtrlSet.has(origExId) })
    if (!built.ok) return { outcome: 'inconclusive', errorCode: built.errorCode, reason: built.reason }
    hopTargets.push(built.target)
  }
  if (hopTargets.length === 0) {
    const built = buildTargetFromSource({ origExId: null, fact: null, orig: null, isCtrl: false })
    if (!built.ok) return { outcome: 'inconclusive', errorCode: built.errorCode, reason: built.reason }
    hopTargets.push(built.target)
  }

  // If this hop requires OOB callback verification, mint a fresh canary and verify it can be injected faithfully.
  let mintedOobCanary: { id: string; token: string; httpUrl: string; dnsHost: string } | null = null
  if (needsOob && ctx.canaryBroker) {
    if (!hop.canaryToken) {
      return {
        outcome: 'inconclusive',
        errorCode: 'UNREPLAYABLE_OOB_HOP',
        reason: `OOB hop "${hop.hopId}" lacks a recorded canaryToken for fresh canary substitution; failing closed as inconclusive.`,
      }
    }
    const minted = ctx.canaryBroker.mintCanary(
      ctx.runId ?? 'composite-retest',
      `gate6-retest:${hop.hopId}`,
      hop.target.origin,
      { storage: ctx.storage, assignmentId: ctx.assignmentId },
    )
    let injectedCanary = false
    for (const target of hopTargets) {
      const pRes = replaceAllToken(target.req.pathAndQuery, hop.canaryToken, minted.token, true)
      if (pRes.changed) { target.req.pathAndQuery = pRes.value; injectedCanary = true }
      if (target.req.body !== undefined) {
        const bRes = replaceAllToken(target.req.body, hop.canaryToken, minted.token, false)
        if (bRes.changed) { target.req.body = bRes.value; injectedCanary = true }
      }
      if (target.req.headers) {
        for (const [hk, hv] of Object.entries(target.req.headers)) {
          const hRes = replaceAllToken(hv, hop.canaryToken, minted.token, false)
          if (hRes.changed) { target.req.headers[hk] = hRes.value; injectedCanary = true }
        }
      }
    }
    if (!injectedCanary) {
      return {
        outcome: 'inconclusive',
        errorCode: 'UNREPLAYABLE_OOB_HOP',
        reason: `OOB hop "${hop.hopId}" original canaryToken could not be substituted into the replayed request; failing closed as inconclusive.`,
      }
    }
    mintedOobCanary = minted
  }

  const availSet = new Set(availableCapabilities)
  const hopConsumedCaps = [...new Set([
    ...hop.consumedCapabilities.filter(c => availSet.has(c)),
    ...incomingEdges.flatMap(e => e.kind === 'value_binding' && e.capabilityHandle && availSet.has(e.capabilityHandle)
      ? [e.capabilityHandle]
      : e.kind === 'derived_crypto_binding' && availSet.has(e.sourceCapabilityId)
        ? [e.sourceCapabilityId]
        : []),
  ])]

  let lastStatus: number | null = null
  let driftReason: string | null = null
  const hopEmittedAll = new Set<string>()

  for (const target of hopTargets) {
    let res: BrokerExchangeResult
    let rawResp: { body: string; headers: Record<string, string> } | null = null
    try {
      res = await ctx.broker.executeHttp({
        ...target.req,
        onRawResponse: raw => { rawResp = raw },
      }, ctx.grant, signal ?? AbortSignal.timeout(30_000))
    } catch (err) {
      return {
        outcome: 'transport_error',
        errorCode: errCodeOf(err) ?? 'TRANSPORT_ERROR',
        reason: `Hop "${hop.hopId}" replay transport failure: ${err instanceof Error ? err.message : String(err)}`,
        ...(entries.length ? { entries } : {}),
      }
    }
    lastStatus = res.status
    const newExId = recordReplayedExchange(res, hop.hopId)
    replayedExchangeIds.push(newExId)

    if (isTransportOr5xx(res.status)) {
      entries.push(buildSignedEntry({ exchangeId: newExId, res, arm: target.arm, personaHandle: target.persona, ...(target.req.body !== undefined ? { requestBody: target.req.body } : {}), entityId: hop.entityId }))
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
      entries.push(buildSignedEntry({ exchangeId: newExId, res, arm: target.arm, personaHandle: target.persona, ...(target.req.body !== undefined ? { requestBody: target.req.body } : {}), entityId: hop.entityId }))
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
      entries.push(buildSignedEntry({ exchangeId: newExId, res, arm: target.arm, personaHandle: target.persona, entityId: hop.entityId }))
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
    const inspectBody = rawResp ? (rawResp as { body: string; headers: Record<string, string> }).body : res.body
    const inspectHeaders = rawResp ? (rawResp as { body: string; headers: Record<string, string> }).headers : res.respHeaders

    if (target.arm === 'probe') {
      const drift = detectHttpPreconditionDrift({
        status: res.status,
        body: inspectBody,
        isTerminalHop,
        hopIndex,
        originalStatus: target.originalStatus,
      })
      if (drift) driftReason = drift
    }

    const inspectJson = tryParseJsonBody(inspectBody)
    const inferred = target.arm === 'probe'
      ? inferEmittedCapabilitiesForHop(hop, outgoingEdges, res.status, inspectBody, inspectJson, inspectHeaders, origSlotsByEdge)
      : { emitted: [], reboundByEdge: new Map<string, LiveReboundValue>(), observedDigests: [], unresolvedFreshValueReason: null }
    if (inferred.unresolvedFreshValueReason) {
      entries.push(buildSignedEntry({ exchangeId: newExId, res, arm: target.arm, personaHandle: target.persona, ...(target.req.body !== undefined ? { requestBody: target.req.body } : {}), entityId: hop.entityId }))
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
    if (target.arm === 'probe' && is2xx(res.status)) {
      for (const oe of outgoingEdges) {
        if (oe.kind !== 'derived_crypto_binding') continue
        const ek = `${oe.fromHopId}->${oe.toHopId}:${oe.kind}`
        const origMat = origDerivedTokensByEdge.get(ek)
        if (origMat) {
          const freshMat = readSlotValueFromResponse({ source: origMat.slotSource, path: origMat.slotPath }, inspectBody, inspectJson, inspectHeaders)
          if (typeof freshMat === 'string' && freshMat.trim() && freshMat.trim() !== origMat.originalValue) {
            cryptoMaterialChangedEdges.add(ek)
          }
        }
      }
    }
    for (const c of inferred.emitted) hopEmittedAll.add(c)

    const matchedCorrIds = is2xx(res.status) && target.arm === 'probe'
      ? edgeCorrIds.filter(cid => inspectBody.includes(cid) || res.pathAndQuery.includes(cid) || Object.values(inspectHeaders).some(v => v.includes(cid)))
      : []

    const cryptoAttestations = is2xx(res.status) && target.arm === 'probe'
      ? incomingEdges
          .filter((e): e is Extract<CausalEdgeBinding, { kind: 'derived_crypto_binding' }> => e.kind === 'derived_crypto_binding' && availSet.has(e.sourceCapabilityId))
          .map(e => ({
            derivedFromCapabilityId: e.sourceCapabilityId,
            ...(e.derivedCapabilityId ? { derivedCapabilityId: e.derivedCapabilityId } : {}),
            alg: e.alg ?? 'hmac-sha256',
            artifactDigest: sha256Hex(res.body || res.pathAndQuery),
            timestampMs: nextTs(),
          }))
      : []

    entries.push(buildSignedEntry({
      exchangeId: newExId,
      res,
      arm: target.arm,
      personaHandle: target.persona,
      ...(target.req.body !== undefined ? { requestBody: target.req.body } : {}),
      entityId: hop.entityId,
      correlationIds: matchedCorrIds,
      emittedCapabilities: inferred.emitted,
      consumedCapabilities: target.arm === 'probe' ? hopConsumedCaps : [],
      observedResponseDigests: inferred.observedDigests,
      injectedRequestDigests: target.injectedDigests,
      cryptoAttestations,
    }))
  }

  if (driftReason) {
    return {
      outcome: 'precondition_changed',
      httpStatus: lastStatus,
      errorCode: 'PRECONDITION_CHANGED',
      entries,
      replayedExchangeIds,
      reason: `Hop "${hop.hopId}" precondition changed: ${driftReason}`,
    }
  }

  // If this hop also requires a browser trace alongside HTTP exchanges, visit via ScopedBrowser now.
  if (needsBrowser && ctx.browser && browserTraces.length === 0) {
    const persona = override?.persona ?? personaForHopActor(ctx.hopActors?.[hop.hopId], defaultAttackerPersona)
    try {
      const visit = await ctx.browser.visitPage({
        origin: override?.origin ?? hop.target.origin,
        pathAndQuery: override?.pathAndQuery ?? hop.target.pathAndQuery ?? '/',
        ...(persona ? { persona } : {}),
        ...(hop.canaryToken ? { canaryToken: hop.canaryToken } : {}),
        enableSinkHook: true,
      }, ctx.grant, signal ?? AbortSignal.timeout(30_000))
      const traceId = `retest-trace-${hop.hopId}-${randomUUID().slice(0, 8)}`
      const sinks = visit.attestedSinks?.length
        ? [...visit.attestedSinks]
        : visit.domSinkTraces.filter(s => s.containsCanary).map(s => s.sink)
      const traceBase: Omit<HostBrowserTrace, 'hostSignature'> = {
        id: traceId,
        origin: visit.origin,
        sinks,
        timestampMs: nextTs(),
        actorPersona: persona,
        ...(edgeCorrIds.length ? { correlationIds: edgeCorrIds } : {}),
      }
      browserTraces.push({ ...traceBase, hostSignature: signHostRecord(traceBase, signingKey) })
      replayedBrowserTraceIds.push(traceId)
    } catch (err) {
      return { outcome: 'inconclusive', errorCode: errCodeOf(err) ?? 'BROWSER_REPLAY_ERROR', entries, replayedExchangeIds, reason: `ScopedBrowser trace failed for hop "${hop.hopId}": ${err instanceof Error ? err.message : String(err)}` }
    }
  }

  // If this hop minted a fresh OOB canary, check CanaryBroker for callback delivery.
  if (mintedOobCanary && ctx.canaryBroker) {
    const check = ctx.canaryBroker.checkCanary(mintedOobCanary.token, { storage: ctx.storage, runId: ctx.runId })
    if (check.hit) {
      const oobId = `retest-oob-${hop.hopId}-${randomUUID().slice(0, 8)}`
      const oobBase: Omit<HostOobEvent, 'hostSignature'> = {
        id: oobId,
        token: mintedOobCanary.token,
        canaryId: mintedOobCanary.id,
        delivered: true,
        receivedAtMs: nextTs(),
        ...(edgeCorrIds.length ? { correlationIds: edgeCorrIds } : {}),
      }
      oobEvents.push({ ...oobBase, hostSignature: signHostRecord(oobBase, signingKey) })
      replayedOobEventIds.push(oobId)
    }
  }

  // 4) Synthesize host-signed async poll records for converged incoming poll_convergence / async_job edges when 2xx succeeded.
  const hopProbeEntries = entries.filter(e => e.step.arm === 'probe')
  if (hopProbeEntries.some(e => is2xx(e.step.status))) {
    for (const edge of incomingEdges) {
      if (edge.kind !== 'async_pivot_binding') continue
      if (edge.channel !== 'poll_convergence' && edge.channel !== 'async_job') continue
      const triggerExId = hopCtx.priorHopResults[edge.fromHopId]?.exchangeIds[0]
      const triggerEntry = triggerExId ? hopCtx.transcriptSoFar.entries?.find(e => e.exchangeId === triggerExId) : undefined
      const tTriggerMs = triggerEntry?.timestampMs ?? nextTs()
      const tObservedMs = Math.max(tTriggerMs + 5, nextTs())
      const pollId = `retest-poll-${edge.fromHopId}-${edge.toHopId}-${randomUUID().slice(0, 6)}`
      const pollBase: Omit<HostAsyncPollRecord, 'hostSignature'> = {
        id: pollId,
        ...(triggerExId ? { triggerExchangeId: triggerExId } : {}),
        tTriggerMs,
        tObservedMs,
        converged: true,
        correlationIds: [edge.correlationId],
        emittedCapabilities: [...hopEmittedAll],
      }
      asyncPollRecords.push({ ...pollBase, hostSignature: signHostRecord(pollBase, signingKey) })
      pollByEdge[`${edge.fromHopId}->${edge.toHopId}:${edge.kind}`] = pollId
    }
  }

  return {
    entries,
    replayedExchangeIds,
    ...(oobEvents.length ? { oobEvents, replayedOobEventIds } : {}),
    ...(browserTraces.length ? { browserTraces, replayedBrowserTraceIds } : {}),
    ...(asyncPollRecords.length ? { asyncPollRecords } : {}),
    ...(Object.keys(ablationByEdge).length ? { replayedAblationExchangeIds: ablationByEdge } : {}),
    ...(Object.keys(pollByEdge).length ? { replayedPollRecordIds: pollByEdge } : {}),
    ...(Object.keys(reboundValueDigests).length ? { reboundValueDigests } : {}),
    ...(lastStatus !== null ? { httpStatus: lastStatus } : {}),
  }
}

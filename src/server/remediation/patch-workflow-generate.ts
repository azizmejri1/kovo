/**
 * Patch workflow generation: fresh-provider LLM calls with JSON extraction for the author/reviewer, and
 * the broker-backed replay of one composite hop (regenerating its signed host transcript evidence).
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import { randomUUID } from 'node:crypto'
import type { HostAsyncPollRecord, HostBrowserTrace, HostOobEvent } from '../composite-receipt.ts'
import { providerOptionsFor } from '../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../redact.ts'
import {
  isProfileHealthy,
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../runtime/llm/model-settings.ts'
import {
  providerPool,
  type TelemetryCallback,
  type UsageCallback,
} from '../runtime/llm/provider.ts'
import { personaForHopActor } from '../verify/script/agent-script-proof.ts'
import {
  findReplaySpecStepBody,
  normalizeReplayHttpMethod,
  rebuildStoredReplayHeaders,
  replaceAllToken,
} from './patch-workflow-context.ts'
import { errCodeOf, is2xx, isTransportOr5xx } from './patch-workflow-git.ts'
import {
  buildFaithfulHopTargets,
  edgeKeyOf,
  executeHopTargets,
  injectFreshOobCanary,
  type HopReplayAccumulator,
  type HopReplayScope,
  type MintedOobCanary,
} from './patch-workflow-hop-targets.ts'
import type { BrokerReplayRunnerState } from './patch-workflow-replay-state.ts'
import {
  hasVaultScrubbedToken,
  signHostRecord,
  type BrokerCompositeReplayContext,
  type CompositeHopReplayContext,
  type CompositeHopReplayResult,
  type PatchLlmCall,
} from './patch-workflow-types.ts'

export function extractJsonBlock(raw: string): unknown {
  const trimmed = raw.trim()
  const fence = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i)
  const body = fence ? fence[1]!.trim() : trimmed
  const start = body.indexOf('{'),
    end = body.lastIndexOf('}')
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
      messages: [
        { role: 'user', content: redact(userPrompt, options.secrets), timestamp: Date.now() },
      ],
      tools: [],
    })
    let out = ''
    for await (const ev of stream)
      if (ev.type === 'text_delta' && typeof ev.delta === 'string') out += ev.delta
    const res = await stream.result()
    if (!out && Array.isArray(res.content)) {
      out = res.content
        .filter(
          (p): p is { type: 'text'; text: string } =>
            p.type === 'text' && typeof p.text === 'string',
        )
        .map(p => p.text)
        .join('')
    }
    return out.trim()
  }
}

type HopBrowser = NonNullable<BrokerCompositeReplayContext['browser']>
type HopCanaryBroker = NonNullable<BrokerCompositeReplayContext['canaryBroker']>

function createHopReplayAccumulator(): HopReplayAccumulator {
  return {
    entries: [],
    oobEvents: [],
    browserTraces: [],
    replayedExchangeIds: [],
    replayedOobEventIds: [],
    replayedBrowserTraceIds: [],
    asyncPollRecords: [],
    ablationByEdge: {},
    pollByEdge: {},
    reboundValueDigests: {},
  }
}

export async function replayBrokerCompositeHop(
  s: BrokerReplayRunnerState,
  hopCtx: CompositeHopReplayContext,
): Promise<CompositeHopReplayResult> {
  const { ctx, ensureOriginalEdgeAnalysis } = s
  ensureOriginalEdgeAnalysis(hopCtx.receipt)
  const { receipt, hop, incomingEdges, outgoingEdges } = hopCtx
  const scope: HopReplayScope = {
    s,
    hopCtx,
    override: ctx.hopRequestOverrides?.[hop.hopId],
    isTerminalHop: hop.hopId === receipt.terminalImpact.terminalHopId,
    edgeCorrIds: [
      ...new Set([
        ...incomingEdges.filter(e => e.kind === 'async_pivot_binding').map(e => e.correlationId),
        ...outgoingEdges.filter(e => e.kind === 'async_pivot_binding').map(e => e.correlationId),
      ]),
    ],
    acc: createHopReplayAccumulator(),
  }
  const needsBrowser =
    hop.surface === 'browser' ||
    hop.browserTraceIds.length > 0 ||
    incomingEdges.some(e => e.kind === 'async_pivot_binding' && e.channel === 'browser_trace') ||
    outgoingEdges.some(e => e.kind === 'async_pivot_binding' && e.channel === 'browser_trace')
  const needsOob =
    hop.oobEventIds.length > 0 ||
    incomingEdges.some(e => e.kind === 'async_pivot_binding' && e.channel === 'oob_relay') ||
    outgoingEdges.some(e => e.kind === 'async_pivot_binding' && e.channel === 'oob_relay')
  const unreplayable = unreplayableHopResult(scope, needsBrowser, needsOob)
  if (unreplayable) return unreplayable

  // 1) Replay stored state_transition_binding ablation controls when available.
  const ablationFailure = await replayHopAblationControls(scope)
  if (ablationFailure) return ablationFailure

  // 2) Route pure-browser hops directly through ScopedBrowser when available.
  if (needsBrowser && ctx.browser && hop.exchangeIds.length === 0)
    return replayBrowserOnlyHop(scope, ctx.browser)

  // 3) Build the hop's HTTP replay requests faithfully from host factLog / stored exchanges (and re-bind fresh tokens).
  const built = buildFaithfulHopTargets(scope)
  if (!built.ok) return built.result
  // If this hop requires OOB callback verification, mint a fresh canary and verify it can be injected faithfully.
  let mintedOobCanary: MintedOobCanary | null = null
  if (needsOob && ctx.canaryBroker) {
    const minted = injectFreshOobCanary(scope, ctx.canaryBroker, built.targets)
    if (!minted.ok) return minted.result
    mintedOobCanary = minted.canary
  }
  const run = await executeHopTargets(scope, built.targets)
  if (run.failure) return run.failure
  const { entries, replayedExchangeIds } = scope.acc
  if (run.driftReason) {
    return {
      outcome: 'precondition_changed',
      httpStatus: run.lastStatus,
      errorCode: 'PRECONDITION_CHANGED',
      entries,
      replayedExchangeIds,
      reason: `Hop "${hop.hopId}" precondition changed: ${run.driftReason}`,
    }
  }

  // If this hop also requires a browser trace alongside HTTP exchanges, visit via ScopedBrowser now.
  if (needsBrowser && ctx.browser && scope.acc.browserTraces.length === 0) {
    const traceFailure = await traceBrowserAfterHttp(scope, ctx.browser)
    if (traceFailure) return traceFailure
  }
  // If this hop minted a fresh OOB canary, check CanaryBroker for callback delivery.
  if (mintedOobCanary && ctx.canaryBroker)
    recordOobCallback(scope, ctx.canaryBroker, mintedOobCanary)
  // 4) Synthesize host-signed async poll records for converged incoming poll_convergence / async_job edges when 2xx succeeded.
  synthesizeAsyncPollRecords(scope, run.hopEmittedAll)
  return hopReplaySuccessResult(scope.acc, run.lastStatus)
}

function hopReplaySuccessResult(
  acc: HopReplayAccumulator,
  lastStatus: number | null,
): CompositeHopReplayResult {
  const { entries, replayedExchangeIds, oobEvents, replayedOobEventIds, browserTraces } = acc
  const { replayedBrowserTraceIds, asyncPollRecords, ablationByEdge, pollByEdge } = acc
  const { reboundValueDigests } = acc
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

/** Fails closed on surfaces/executors the broker replay cannot faithfully reproduce. */
function unreplayableHopResult(
  scope: HopReplayScope,
  needsBrowser: boolean,
  needsOob: boolean,
): CompositeHopReplayResult | null {
  const { ctx } = scope.s
  const { hop } = scope.hopCtx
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
  return null
}

/** Replays the stored ablation controls of every incoming state_transition_binding edge. */
async function replayHopAblationControls(
  scope: HopReplayScope,
): Promise<CompositeHopReplayResult | null> {
  const { ctx, defaultAttackerPersona, lookupOriginalExchange, lookupFact } = scope.s
  const { recordReplayedExchange, buildSignedEntry } = scope.s
  const { hop, incomingEdges, signal } = scope.hopCtx
  for (const edge of incomingEdges) {
    if (edge.kind !== 'state_transition_binding') continue
    const edgeKey = edgeKeyOf(edge)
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
        return {
          outcome: 'inconclusive',
          errorCode: 'REDACTED_ABLATION_UNAVAILABLE',
          reason: `Ablation control "${abId}" for "${hop.hopId}" contains redacted request material unavailable in host factLog.`,
        }
      }
      const abBody =
        abFact?.rawRequestBody ?? findReplaySpecStepBody(ctx.replaySpec, abMethod, abPath)
      try {
        const abRes = await ctx.broker.executeHttp(
          {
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
          },
          ctx.grant,
          signal ?? AbortSignal.timeout(30_000),
        )
        if (isTransportOr5xx(abRes.status)) {
          return {
            outcome: 'transport_error',
            httpStatus: abRes.status,
            errorCode: `HTTP_${abRes.status}`,
            reason: `Ablation control for "${hop.hopId}" returned HTTP ${abRes.status}.`,
          }
        }
        if (abRes.status === 401 && persona) {
          return {
            outcome: 'auth_setup_failed',
            httpStatus: abRes.status,
            errorCode: 'SESSION_DRIFTED',
            reason: `Authenticated ablation control for "${hop.hopId}" returned HTTP 401 (session drifted).`,
          }
        }
        const newAbId = recordReplayedExchange(abRes, `${hop.hopId}-ab`)
        replayedAblations.push(newAbId)
        scope.acc.entries.push(
          buildSignedEntry({
            exchangeId: newAbId,
            res: abRes,
            arm: 'control',
            personaHandle: persona,
            ...(abBody ? { requestBody: abBody } : {}),
            replayAttempt: 'ablation_control',
            entityId: edge.entityId,
          }),
        )
      } catch (err) {
        return {
          outcome: 'transport_error',
          errorCode: errCodeOf(err) ?? 'TRANSPORT_ERROR',
          reason: `Ablation control replay failed: ${err instanceof Error ? err.message : String(err)}`,
        }
      }
    }
    if (replayedAblations.length > 0) scope.acc.ablationByEdge[edgeKey] = replayedAblations
  }
  return null
}

const hopActorPersona = (scope: HopReplayScope) =>
  scope.override?.persona ??
  personaForHopActor(
    scope.s.ctx.hopActors?.[scope.hopCtx.hop.hopId],
    scope.s.defaultAttackerPersona,
  )

/** Visits the hop target in ScopedBrowser (sink hook on) and records a host-signed browser trace. */
async function visitAndSignBrowserTrace(
  scope: HopReplayScope,
  browser: HopBrowser,
  persona: ReturnType<typeof hopActorPersona>,
  pathAndQuery: string,
) {
  const { ctx, nextTs, signingKey } = scope.s
  const { hop, signal } = scope.hopCtx
  const { override, edgeCorrIds } = scope
  const visit = await browser.visitPage(
    {
      origin: override?.origin ?? hop.target.origin,
      pathAndQuery,
      ...(persona ? { persona } : {}),
      ...(hop.canaryToken ? { canaryToken: hop.canaryToken } : {}),
      enableSinkHook: true,
    },
    ctx.grant,
    signal ?? AbortSignal.timeout(30_000),
  )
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
  scope.acc.browserTraces.push({
    ...traceBase,
    hostSignature: signHostRecord(traceBase, signingKey),
  })
  scope.acc.replayedBrowserTraceIds.push(traceId)
  return visit
}

/** Pure-browser hop: re-binds fresh producer values into the URL and replays it via ScopedBrowser. */
async function replayBrowserOnlyHop(
  scope: HopReplayScope,
  browser: HopBrowser,
): Promise<CompositeHopReplayResult> {
  const { liveRebindingsByEdge } = scope.s
  const { hop, incomingEdges } = scope.hopCtx
  const { entries, browserTraces, replayedExchangeIds, replayedBrowserTraceIds } = scope.acc
  const persona = hopActorPersona(scope)
  let visitPath = scope.override?.pathAndQuery ?? hop.target.pathAndQuery ?? '/'
  for (const edge of incomingEdges) {
    if (edge.kind !== 'value_binding') continue
    const binding = liveRebindingsByEdge.get(edgeKeyOf(edge))
    if (binding?.originalValue && binding.freshValue !== binding.originalValue) {
      visitPath = replaceAllToken(visitPath, binding.originalValue, binding.freshValue, true).value
    }
  }
  if (hasVaultScrubbedToken(visitPath)) {
    return {
      outcome: 'inconclusive',
      errorCode: 'REDACTED_BROWSER_URL',
      reason: `Browser hop "${hop.hopId}" target path contains redacted tokens.`,
    }
  }
  try {
    const visit = await visitAndSignBrowserTrace(scope, browser, persona, visitPath)
    return {
      entries,
      browserTraces,
      replayedExchangeIds,
      replayedBrowserTraceIds,
      ...(visit.status !== null ? { httpStatus: visit.status } : {}),
    }
  } catch (err) {
    return {
      outcome: 'inconclusive',
      errorCode: errCodeOf(err) ?? 'BROWSER_REPLAY_ERROR',
      reason: `ScopedBrowser replay failed for hop "${hop.hopId}": ${err instanceof Error ? err.message : String(err)}`,
    }
  }
}

/** Browser trace for a hop that also replayed HTTP exchanges. */
async function traceBrowserAfterHttp(
  scope: HopReplayScope,
  browser: HopBrowser,
): Promise<CompositeHopReplayResult | null> {
  const { hop } = scope.hopCtx
  const { entries, replayedExchangeIds } = scope.acc
  const persona = hopActorPersona(scope)
  try {
    await visitAndSignBrowserTrace(
      scope,
      browser,
      persona,
      scope.override?.pathAndQuery ?? hop.target.pathAndQuery ?? '/',
    )
    return null
  } catch (err) {
    return {
      outcome: 'inconclusive',
      errorCode: errCodeOf(err) ?? 'BROWSER_REPLAY_ERROR',
      entries,
      replayedExchangeIds,
      reason: `ScopedBrowser trace failed for hop "${hop.hopId}": ${err instanceof Error ? err.message : String(err)}`,
    }
  }
}

/** Records a host-signed OOB event when CanaryBroker observed the fresh canary's callback. */
function recordOobCallback(
  scope: HopReplayScope,
  canaryBroker: HopCanaryBroker,
  minted: MintedOobCanary,
): void {
  const { ctx, nextTs, signingKey } = scope.s
  const { hop } = scope.hopCtx
  const check = canaryBroker.checkCanary(minted.token, {
    storage: ctx.storage,
    runId: ctx.runId,
  })
  if (check.hit) {
    const oobId = `retest-oob-${hop.hopId}-${randomUUID().slice(0, 8)}`
    const oobBase: Omit<HostOobEvent, 'hostSignature'> = {
      id: oobId,
      token: minted.token,
      canaryId: minted.id,
      delivered: true,
      receivedAtMs: nextTs(),
      ...(scope.edgeCorrIds.length ? { correlationIds: scope.edgeCorrIds } : {}),
    }
    scope.acc.oobEvents.push({ ...oobBase, hostSignature: signHostRecord(oobBase, signingKey) })
    scope.acc.replayedOobEventIds.push(oobId)
  }
}

/** Host-signed async poll records for converged incoming poll_convergence / async_job edges. */
function synthesizeAsyncPollRecords(
  scope: HopReplayScope,
  hopEmittedAll: ReadonlySet<string>,
): void {
  const { nextTs, signingKey } = scope.s
  const { hopCtx, acc } = scope
  const hopProbeEntries = acc.entries.filter(e => e.step.arm === 'probe')
  if (!hopProbeEntries.some(e => is2xx(e.step.status))) return
  for (const edge of hopCtx.incomingEdges) {
    if (edge.kind !== 'async_pivot_binding') continue
    if (edge.channel !== 'poll_convergence' && edge.channel !== 'async_job') continue
    const triggerExId = hopCtx.priorHopResults[edge.fromHopId]?.exchangeIds[0]
    const triggerEntry = triggerExId
      ? hopCtx.transcriptSoFar.entries?.find(e => e.exchangeId === triggerExId)
      : undefined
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
    acc.asyncPollRecords.push({ ...pollBase, hostSignature: signHostRecord(pollBase, signingKey) })
    acc.pollByEdge[edgeKeyOf(edge)] = pollId
  }
}

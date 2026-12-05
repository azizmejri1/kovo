/**
 * Provider facade: backward-compatible export surface for the split `provider-core-*.ts` modules.
 * `makeFetch` (egress + env-tuned stream timeouts) and `classifyProviderFailure` stay here and are
 * handed to the stream/pool modules through one frozen `ProviderCoreHost` (no back-imports).
 */
import { setTimeout as delay } from 'node:timers/promises'
import { isLocalModelEnvEnabled, type ProviderSettings } from '../../../domain.ts'
import { EgressDeniedError, EgressGateway } from '../../boundary/egress/gateway.ts'
import { registerLlmJudgePort, type UsageCostSource } from '../../core/ports/llm-judge.ts'
import { providerOptionsFor, resolveProviderRuntimePolicy } from '../../provider-runtime-policy.ts'
import type { NamedSecret } from '../../redact.ts'
import { FAILURE_POLICY, isTransientFailureStatus, resolveStatusFailureRule } from './failure-policy.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import {
  BudgetExceededError,
  ProviderFailureError,
  ProviderRequestMutationError,
  diagnoseLocalMutation400,
  extractConciseProviderErrorDetail,
  failureFromKind,
  failureFromStatusRule,
  isQuotaBody,
  parseRetryAfterMs,
  withProviderFailureContext,
  type FailureContext,
} from './provider-core-errors.ts'
import {
  createTelemetryEmitter,
  createTranscriptTokenEstimator,
  defaultFirstEventTimeoutMs,
  defaultIdleTimeoutMs,
  defaultMaxRequestBytes,
  defaultMaxTransportRetries,
  defaultTotalTimeoutMs,
  defaultTransportRetryBaseMs,
  estimateCostUsd,
  isStallAbortReason,
  maxRequestBytesCeiling,
  notifyProactiveBurstCooldown,
  resolveProviderEndpoint,
  type CallRecorder,
  type MakeFetchInternalOptions,
  type ProviderConfig,
  type ProviderCoreHost,
  type ProviderOptions,
} from './provider-core-options.ts'
import { providerPoolWithHost, testProviderWithHost } from './provider-core-pool.ts'
import { providerWithHost } from './provider-core-stream.ts'
import {
  SseUsageAccumulator,
  applySessionAffinityHeaders,
  defaultStreamResponseLimit,
  redactProviderText,
  resolveSecretSource,
  sanitizeProviderStream,
  sanitizeProviderValue,
  scrubOutboundProviderRequest,
  verifyOutboundProviderRequestIntegrity,
} from './provider-stream.ts'
import type { SecretSource } from './provider-stream.ts'
import { runProviderBeforeRequestHooks, runProviderResponseCooldownHooks } from './provider-transport-hooks.ts'
import { reasoningUnsupportedRetryBody, withReasoningCapability } from './reasoning-capability.ts'
import { computeProviderRetryBackoffMs } from './retry-backoff.ts'
import type { ProviderUsageTelemetryOutcome } from './token-telemetry.ts'

export type { SecretSource }
export { orderProfiles, type PoolAffinityState } from './model-pool.ts'

export type { ProviderFailureKind, UsageCallback, UsageCostSource, UsageEvent } from '../../core/ports/llm-judge.ts'
export { SseToolCallArgTracker, TOOL_CALL_JSON_REPAIR_HINT, type ToolCallArgParseDiagnostic } from './provider-core-tool-args.ts'
export {
  BudgetExceededError,
  ProviderFailureError,
  ProviderRequestMutationError,
  QuotaExhaustedError,
  isQuotaBody,
  type ProviderFailureOptions,
} from './provider-core-errors.ts'
export {
  createTranscriptTokenEstimator,
  defaultFirstEventTimeoutMs,
  defaultIdleTimeoutMs,
  defaultMaxCalls,
  defaultMaxRequestBytes,
  defaultMaxTransportRetries,
  defaultTotalTimeoutMs,
  estimateCostUsd,
  maxRequestBytesCeiling,
  type CallRecorder,
  type ProviderCall,
  type ProviderConfig,
  type ProviderFailureCallbackMeta,
  type ProviderOptions,
  type TelemetryCallback,
} from './provider-core-options.ts'

const CONTEXT_OVERFLOW_RE = /(?:context[_\s-]?(?:length|window|limit)|maximum context|too many tokens|token[\s_-]?limit|prompt is too long|exceeds the context)/i

const NON_PROVIDER_ABORT_OR_LOCAL_RE = /(?:aborted|cancelled|canceled|budget|exceeded Kovo’s size limit|Unexpected model endpoint|Local provider request|refused by SSRF policy|never permitted|Plaintext HTTP egress|without local-lab or explicit loopback|Egress (?:host|origin|destination|URL|redirect)|KOVO_ALLOW_LOCAL_MODEL)/i

const INFRA_ONLY_ERROR_RE = /\b(?:docker|container|sandbox|epipe|openSession|spawn)\b/i

/**
 * Single authoritative provider failure classifier across `makeFetch`, `providerPool`,
 * `exec-dispatch`, `exec-worker-runner`, and `approval-judge`.
 */
export function classifyProviderFailure(
  error: unknown,
  opts: {
    status?: number
    retryAfterMs?: number
    emitted?: boolean
    profileId?: string
    body?: string
  } = {},
): ProviderFailureError | null {
  const emitted = Boolean(opts.emitted)
  const profileId = opts.profileId
  if (error instanceof ProviderFailureError) {
    return withProviderFailureContext(error, {
      ...(opts.emitted !== undefined ? { emitted: opts.emitted } : {}),
      ...(profileId !== undefined ? { profileId } : {}),
    })
  }
  if (
    error
    && typeof error === 'object'
    && 'providerFailure' in error
    && (error as { providerFailure?: unknown }).providerFailure instanceof ProviderFailureError
  ) {
    return withProviderFailureContext((error as { providerFailure: ProviderFailureError }).providerFailure, {
      ...(opts.emitted !== undefined ? { emitted: opts.emitted } : {}),
      ...(profileId !== undefined ? { profileId } : {}),
    })
  }
  if (
    error instanceof BudgetExceededError
    || error instanceof EgressDeniedError
    || error instanceof ProviderRequestMutationError
  ) {
    return null
  }

  const rawMessage = error instanceof Error
    ? error.message
    : typeof error === 'string'
      ? error
      : ''
  const msg = rawMessage.trim()
  const status = opts.status
  const retryAfterMs = opts.retryAfterMs
  const cause = error instanceof Error ? error : undefined

  const ctx: FailureContext = { emitted, profileId, cause, retryAfterMs }

  if (status !== undefined) {
    const effectiveStatus = status === 429 && opts.body && isQuotaBody(opts.body) ? 402 : status
    const rule = resolveStatusFailureRule(effectiveStatus)
    if (rule) return failureFromStatusRule(rule, effectiveStatus, msg, ctx)
    if (effectiveStatus === 400 && (CONTEXT_OVERFLOW_RE.test(opts.body ?? '') || CONTEXT_OVERFLOW_RE.test(msg))) {
      return failureFromKind('context_overflow', msg || 'The model provider rejected the request due to context length.', ctx, { status: 400 })
    }
    return null
  }

  if (!msg) return null
  if (/aborted due to timeout/i.test(msg)) return failureFromKind('stall', msg, ctx)
  if (INFRA_ONLY_ERROR_RE.test(msg)) return null
  if (NON_PROVIDER_ABORT_OR_LOCAL_RE.test(msg)) return null

  if (/\b402\b/.test(msg) || isQuotaBody(msg) || /quota or credit balance was exhausted/i.test(msg)) {
    return failureFromStatusRule(resolveStatusFailureRule(402)!, 402, msg, ctx)
  }
  if (/rejected the API key|\b401\b|\b403\b|invalid[_\s]?api[_\s]?key|unauthorized|authentication failed/i.test(msg)) {
    const authStatus = /\b403\b/.test(msg) ? 403 : 401
    return failureFromStatusRule(resolveStatusFailureRule(authStatus)!, authStatus, msg, ctx)
  }
  if (/rate[\s_-]?limit|\b429\b|too many requests/i.test(msg)) {
    return failureFromStatusRule(resolveStatusFailureRule(429)!, 429, msg, ctx)
  }
  if (CONTEXT_OVERFLOW_RE.test(msg)) return failureFromKind('context_overflow', msg, ctx)
  if (/endpoint or model was not found|\b404\b.*(?:model|provider|endpoint)|(?:model|provider|endpoint).*\b404\b/i.test(msg)) {
    return failureFromStatusRule(resolveStatusFailureRule(404)!, 404, msg, ctx)
  }
  if (/timed?\s*out|timeout|stream\s+stalled|no token/i.test(msg)) return failureFromKind('stall', msg, ctx)
  if (/stream\s+(?:dropped|ended unexpectedly|interrupted|closed)|socket\s+hang\s+up|ECONNRESET|premature\s+close|did not return a streaming response/i.test(msg)) {
    return failureFromKind('stream_drop', msg, ctx)
  }
  const serverStatusMatch = msg.match(/\bHTTP\s*(5\d\d)\b/i) ?? msg.match(/\b(50[0234])\b/)
  if (serverStatusMatch || /bad gateway|service unavailable|gateway timeout|fetch failed|ETIMEDOUT/i.test(msg)) {
    const serverStatus = serverStatusMatch ? Number(serverStatusMatch[1]) : undefined
    return failureFromKind('server', msg, ctx, { status: serverStatus || undefined, retryAfterMs })
  }
  if (/\b(?:model|provider|openrouter|anthropic|openai|llm)\b/i.test(msg) && /(?:ECONNREFUSED|socket|invalid[\s_-]?json|failed|error)/i.test(msg)) {
    return failureFromKind('stream_drop', msg, ctx)
  }
  return null
}

/**
 * Evaluate whether every configured profile for a role is currently hard-open due to
 * `quota` (402) or `auth` (401/403) exhaustion. When true, the run-level circuit should
 * transition to `provider_paused` and stop dispatching new steps within one tick.
 */
export function evaluateRoleProviderCircuit(
  profiles: readonly ResolvedModelProfile[],
  now = Date.now(),
): {
  hardOpen: boolean
  kind?: 'quota' | 'auth'
  profileIds: string[]
  reason?: string
} {
  if (!profiles.length) return { hardOpen: false, profileIds: [] }
  let sawQuota = false
  let sawAuth = false
  const profileIds: string[] = []
  for (const profile of profiles) {
    const isOpen = profile.healthState === 'open' && profile.cooldownUntil !== null && profile.cooldownUntil > now
    if (!isOpen) return { hardOpen: false, profileIds: [] }
    const failureKind = profile.failureKind
    if (failureKind !== 'quota' && failureKind !== 'auth') {
      return { hardOpen: false, profileIds: [] }
    }
    if (failureKind === 'quota') sawQuota = true
    else sawAuth = true
    profileIds.push(profile.id)
  }
  const kind: 'quota' | 'auth' = sawQuota ? 'quota' : 'auth'
  return {
    hardOpen: true,
    kind,
    profileIds,
    reason: kind === 'quota'
      ? `All ${profileIds.length} profile(s) for this role are hard-open due to quota exhaustion.`
      : `All ${profileIds.length} profile(s) for this role are hard-open due to authentication failure.`,
  }
}

export function extractUsageFromSse(
  sseText: string,
  protocol: ProviderSettings['protocol'] = 'responses',
): { inputTokens: number; cachedInputTokens: number; outputTokens: number } {
  const acc = new SseUsageAccumulator()
  acc.feedSseText(sseText)
  return acc.snapshot(protocol)
}

export function estimateTranscriptTokens(transcript: unknown): number {
  return createTranscriptTokenEstimator().estimate(transcript)
}

function makeFetch(
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  callCounter: { count: number; maxCalls: number },
  profileId?: string,
  internal: MakeFetchInternalOptions = {},
) {
  const chargeLogicalTurn = internal.chargeLogicalTurn ?? true
  const retryTransientInFetch = internal.retryTransientInFetch ?? false
  const emitTelemetry = createTelemetryEmitter(options, {
    ...(profileId ?? settings.id ? { profileId: profileId ?? settings.id } : {}),
    ...(settings.name ? { providerName: settings.name } : {}),
    ...(settings.model ? { model: settings.model } : {}),
  })
  const endpoint = resolveProviderEndpoint(settings)
  const maxRequestBytes = Math.max(
    64 * 1024,
    Math.min(maxRequestBytesCeiling, options.maxRequestBytes ?? defaultMaxRequestBytes),
  )
  const candidatePolicy = internal.candidatePolicy ?? resolveProviderRuntimePolicy(settings, {
    role: options.roleAffinity,
    purpose: scenario === 'connection' ? 'connection' : options.purpose,
    thinkingLevel: scenario === 'connection' ? 'off' : options.thinkingLevel,
  })
  const firstEventTimeoutMs = options.runtimePolicyManaged
    ? candidatePolicy.firstEventTimeoutMs
    : (options.firstEventTimeoutMs ?? (Number(process.env.KOVO_PROVIDER_FIRST_EVENT_TIMEOUT_MS) > 0 ? Math.floor(Number(process.env.KOVO_PROVIDER_FIRST_EVENT_TIMEOUT_MS)) : defaultFirstEventTimeoutMs))
  const idleTimeoutMs = options.runtimePolicyManaged
    ? candidatePolicy.idleTimeoutMs
    : (options.idleTimeoutMs ?? (Number(process.env.KOVO_PROVIDER_IDLE_TIMEOUT_MS) > 0 ? Math.floor(Number(process.env.KOVO_PROVIDER_IDLE_TIMEOUT_MS)) : defaultIdleTimeoutMs))
  const totalTimeoutMs = options.runtimePolicyManaged ? candidatePolicy.totalTimeoutMs : (options.totalTimeoutMs ?? defaultTotalTimeoutMs)
  const responseLimit = options.responseLimit ?? defaultStreamResponseLimit
  const maxTransportRetries = options.maxTransportRetries !== undefined ? Math.max(0, Math.floor(options.maxTransportRetries)) : defaultMaxTransportRetries
  const retryBaseMs = options.transportRetryBaseMs !== undefined && Number.isFinite(options.transportRetryBaseMs) ? Math.max(0, Math.floor(options.transportRetryBaseMs)) : defaultTransportRetryBaseMs
  const getSecrets = (): readonly NamedSecret[] => resolveSecretSource(options.secrets)

  const send: typeof fetch = async (input, init) => {
    options.beforeCall?.()
    if (chargeLogicalTurn) {
      if (callCounter.count + 1 > callCounter.maxCalls) throw new BudgetExceededError('The model call budget for this operation was reached.')
      callCounter.count += 1
    }
    const request = new Request(input, init)
    const actual = new URL(request.url)
    const beta = settings.protocol === 'messages' && actual.search === '?beta=true'
    if (beta) actual.search = ''
    if (actual.href !== endpoint || request.method !== 'POST') throw new Error('Unexpected model endpoint.')
    if (process.env.KOVO_OFFLINE === '1' && actual.hostname !== '127.0.0.1' && actual.hostname !== 'localhost') {
      throw new Error('Offline mode requires a loopback model fixture endpoint.')
    }
    const headers = new Headers(request.headers)
    // R2-H-2: Explicitly strip incoming auth headers and stamp solely from this candidate profile's `settings.key`.
    headers.delete('authorization'); headers.delete('x-api-key'); headers.delete('api-key')
    const endpointOrigin = new URL(endpoint).origin
    if (endpointOrigin === 'https://openrouter.ai' || settings.protocol === 'responses' || settings.protocol === 'chat-completions') {
      headers.set('authorization', 'Bearer ' + settings.key)
    } else {
      headers.set('x-api-key', settings.key)
    }
    applySessionAffinityHeaders(headers, runProviderBeforeRequestHooks({ endpoint: settings.endpoint, model: settings.model, sessionId: internal.sessionId ?? options.sessionId, runId: options.runId, scenario }))

    const raw = await request.text()
    if (Buffer.byteLength(raw) > maxRequestBytes) throw new Error('The model request exceeded Kovo’s size limit.')
    const payload = JSON.parse(raw) as Record<string, unknown>
    // R3-H-10 / H-8: Scrub live registered/rotated secrets EXCLUSIVELY from content-bearing leaves.
    const currentSecrets = getSecrets()
    const scrubbedPayload = scrubOutboundProviderRequest(payload, settings.key, currentSecrets)
    const integrityViolation = verifyOutboundProviderRequestIntegrity(payload, scrubbedPayload)
    if (integrityViolation) {
      throw new ProviderRequestMutationError(`Local provider request integrity check failed: protected protocol field "${integrityViolation}" was corrupted before egress.`)
    }
    const locallyMutated = scrubbedPayload !== payload
    // Known reasoning-unsupported `(endpoint, model)` pairs are stripped before egress (no repeat 400 round-trip).
    let outboundRaw = withReasoningCapability(settings, locallyMutated ? JSON.stringify(scrubbedPayload) : raw)
    if (outboundRaw !== raw && Buffer.byteLength(outboundRaw) > maxRequestBytes) throw new Error('The model request exceeded Kovo’s size limit.')
    const estimatedRequestInputTokens = Math.max(1, Math.ceil(Buffer.byteLength(outboundRaw, 'utf8') / 4))
    const targetUrl = beta ? endpoint + '?beta=true' : endpoint
    const allowLocalModel = isLocalModelEnvEnabled()

    let transportRetry = 0
    for (;;) {
      internal.argTracker?.reset()
      if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = false
      if (internal.attemptFailureState) internal.attemptFailureState.error = undefined
      const totalSignal = AbortSignal.any([
        request.signal,
        AbortSignal.timeout(totalTimeoutMs),
        ...(options.signal ? [options.signal] : []),
      ])
      const firstEventController = new AbortController()
      const streamAbortController = new AbortController()
      const firstEventTimeoutError = () => new ProviderFailureError(
        'The model provider timed out before returning the first event.',
        { kind: 'stall', emitted: false, retryable: true, hard: false, profileId },
      )
      let firstEventCleared = false
      let firstEventTimer: ReturnType<typeof setTimeout> | undefined
      let onFirstEventTimeout: ((err: Error) => void) | undefined
      let onTotalAbortHook: (() => void) | undefined
      const clearFirstEventTimer = () => {
        if (firstEventCleared) return
        firstEventCleared = true
        if (firstEventTimer) { clearTimeout(firstEventTimer); firstEventTimer = undefined }
      }
      if (Number.isFinite(firstEventTimeoutMs) && firstEventTimeoutMs > 0) {
        firstEventTimer = setTimeout(() => {
          if (!firstEventCleared) {
            const err = firstEventTimeoutError()
            onFirstEventTimeout?.(err)
            firstEventController.abort(err)
          }
        }, firstEventTimeoutMs)
        firstEventTimer.unref?.()
      }
      const onTotalAbort = () => {
        clearFirstEventTimer()
        onTotalAbortHook?.()
      }
      totalSignal.addEventListener('abort', onTotalAbort, { once: true })
      // Enforce firstEventTimeoutMs ONLY until the first chunk/event arrives (disarmed via
      // clearFirstEventTimer), so healthy multi-chunk streams are never aborted mid-body.
      const fetchSignal = AbortSignal.any([totalSignal, firstEventController.signal, streamAbortController.signal])
      let handoffToStream = false

      try {
        const response = options.fetch
          ? await options.fetch(targetUrl, {
              method: 'POST',
              headers,
              body: outboundRaw,
              redirect: 'error',
              signal: fetchSignal,
            })
          : await EgressGateway.egressFetchStream(
              targetUrl,
              {
                method: 'POST',
                headers,
                body: outboundRaw,
                redirect: 'error',
                signal: fetchSignal,
              },
              {
                allowLocalLab: false,
                allowHttp: allowLocalModel,
                allowedLoopbackOnlyHosts: allowLocalModel ? ['127.0.0.1', 'localhost'] : undefined,
                timeoutMs: totalTimeoutMs,
                maxResponseBytes: Math.max(responseLimit * 2, 4 * 1024 * 1024),
                ...(options.resolveHost ? { resolveHost: options.resolveHost } : {}),
              },
            )

        const contentType = response.headers.get('content-type') ?? 'application/json'
        const recordResponse = options.record && ((body: string) => {
          const recordSecrets = getSecrets()
          options.record!({
            scenario,
            endpoint: redactProviderText(new URL(endpoint).pathname, settings.key, recordSecrets),
            request: sanitizeProviderValue(scrubbedPayload, settings.key, undefined, recordSecrets) as Record<string, unknown>,
            status: response.status,
            contentType: redactProviderText(contentType, settings.key, recordSecrets),
            body,
          })
        })

        if (!response.ok) {
          clearFirstEventTimer()
          const errText = await response.text().catch(() => '')
          const reasoninglessRaw = reasoningUnsupportedRetryBody(settings, outboundRaw, response.status, errText) // self-bounding: one retry
          if (reasoninglessRaw !== null) { outboundRaw = reasoninglessRaw; continue }
          const hookCooldown429 = response.status === 429 ? runProviderResponseCooldownHooks({ endpoint: settings.endpoint, status: response.status, headers: response.headers }) : null
          const retryAfterMs = parseRetryAfterMs(response.headers.get('retry-after')) ?? hookCooldown429?.cooldownMs
          const effectiveStatus = response.status === 429 && isQuotaBody(errText) ? 402 : response.status
          const localMutationDiagnostic = effectiveStatus === 400 ? diagnoseLocalMutation400(errText, locallyMutated, settings.key, currentSecrets) : null
          const detail400 = effectiveStatus === 400 && !localMutationDiagnostic ? extractConciseProviderErrorDetail(errText, settings.key, currentSecrets) : ''
          const message = resolveStatusFailureRule(effectiveStatus)?.message ?? localMutationDiagnostic ?? (detail400 ? `The model provider returned HTTP 400: ${detail400}` : `The model provider returned HTTP ${effectiveStatus}.`)
          const typedFailure = localMutationDiagnostic
            ? null
            : classifyProviderFailure(message, {
                status: effectiveStatus,
                retryAfterMs,
                emitted: false,
                profileId,
                body: errText,
              })
          if (internal.attemptFailureState) internal.attemptFailureState.error = typedFailure ?? undefined
          if (retryTransientInFetch && typedFailure?.retryable && isTransientFailureStatus(effectiveStatus) && transportRetry < maxTransportRetries) {
            transportRetry += 1
            if (emitTelemetry) {
              emitTelemetry({ outcome: 'retried', retried: true, costUsd: 0 })
              if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = true
            }
            const waitMs = computeProviderRetryBackoffMs({
              retryAfterMs: typedFailure.retryAfterMs,
              attempt: transportRetry,
              baseMs: retryBaseMs,
              maxBackoffMs: FAILURE_POLICY.transport.maxBackoffMs,
              maxRetryAfterMs: FAILURE_POLICY.transport.maxRetryAfterSleepMs,
            })
            if (waitMs > 0) {
              await delay(waitMs, undefined, { signal: totalSignal })
            }
            continue
          }
          if (emitTelemetry && retryTransientInFetch) {
            emitTelemetry({ outcome: 'error', costUsd: 0 })
            if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = true
          }
          const error = JSON.stringify({ error: { message } })
          recordResponse?.(error)
          return new Response(error, { status: effectiveStatus, headers: { 'content-type': 'application/json' } })
        }

        const hookCooldown2xx = runProviderResponseCooldownHooks({ endpoint: settings.endpoint, status: response.status, headers: response.headers })
        if (hookCooldown2xx && internal.attemptBurstCooldownState) internal.attemptBurstCooldownState.cooldown = hookCooldown2xx
        else if (hookCooldown2xx) notifyProactiveBurstCooldown(profileId, response.status, hookCooldown2xx, options.onProfileFailure)
        if (!response.body || !contentType.toLowerCase().includes('text/event-stream')) {
          clearFirstEventTimer()
          await response.body?.cancel()
          const dropErr = new ProviderFailureError(
            'The provider did not return a streaming response.',
            { kind: 'stream_drop', emitted: false, retryable: true, hard: false, profileId },
          )
          if (internal.attemptFailureState) internal.attemptFailureState.error = dropErr
          throw dropErr
        }

        // Move O4: True pass-through TransformStream over sanitizeProviderStream.
        // Enforces per-chunk idleTimeoutMs + firstEventTimeoutMs while streaming chunks directly
        // to the consumer before EOF, and flushes usage + transcript idempotently in finalize()
        // on normal EOF, timeout, error, or mid-stream consumer cancel/abort.
        const usageAccumulator = new SseUsageAccumulator()
        const recordedParts: string[] = []
        const streamDecoder = new TextDecoder()
        const streamStartMs = Date.now()
        let idleTimer: ReturnType<typeof setTimeout> | undefined
        let finalized = false
        let errored = false
        let stalled = false
        let streamAborted = false
        let sawErrorFrame = false
        let emittedAnyChunk = false
        let transformController: TransformStreamDefaultController<Uint8Array> | undefined

        const clearIdleTimer = () => {
          if (idleTimer) {
            clearTimeout(idleTimer)
            idleTimer = undefined
          }
        }

        const finalize = () => {
          if (finalized) return
          finalized = true
          clearFirstEventTimer()
          clearIdleTimer()
          totalSignal.removeEventListener('abort', onTotalAbort)
          if (options.streamTelemetry) {
            if (stalled) {
              options.streamTelemetry.recordStallAbort()
            } else if (!streamAborted && !errored && !sawErrorFrame) {
              options.streamTelemetry.recordCompletedTurn(
                Math.max(0, Date.now() - streamStartMs),
                candidatePolicy.slowTurnThresholdMs,
              )
            }
          }
          if (options.record) {
            const tail = streamDecoder.decode()
            if (tail) recordedParts.push(tail)
            if (recordedParts.length > 0) {
              try { recordResponse?.(recordedParts.join('')) } catch { /* recording must never throw */ }
            }
          }
          if (options.onUsage || emitTelemetry) {
            const usage = usageAccumulator.snapshot(settings.protocol)
            const reasoningTokens = usageAccumulator.reasoningSnapshot()
            const reportedCostUsd = usageAccumulator.reportedCostSnapshot()
            const deltaChars = usageAccumulator.streamedDeltaCharsSnapshot()
            const hasReportedUsage = usage.inputTokens > 0 || usage.outputTokens > 0
            const isAbortOrErrorPath = stalled || streamAborted || errored || sawErrorFrame

            let effectiveInputTokens = usage.inputTokens
            let effectiveOutputTokens = usage.outputTokens
            let costUsd = 0
            let costEstimated = false
            let costSource: UsageCostSource = 'token_rates'

            if (reportedCostUsd !== undefined && (reportedCostUsd > 0 || !hasReportedUsage)) { // a reported $0 beside billed tokens is "no price", not free
              costUsd = reportedCostUsd
              costEstimated = false
              costSource = 'provider_reported'
            } else if (hasReportedUsage || reasoningTokens > 0) {
              costUsd = estimateCostUsd(settings, usage.inputTokens, usage.outputTokens, usage.cachedInputTokens)
              costEstimated = false
              costSource = 'token_rates'
            } else if (deltaChars > 0 || (isAbortOrErrorPath && emittedAnyChunk)) {
              // Mid-stream abort/stall/drop before terminal usage frame: estimate output tokens
              // from streamed deltas + outbound request input tokens and label as an estimate.
              effectiveInputTokens = usage.inputTokens > 0 ? usage.inputTokens : estimatedRequestInputTokens
              effectiveOutputTokens = deltaChars > 0 ? Math.max(1, Math.ceil(deltaChars / 4)) : 0
              costUsd = estimateCostUsd(settings, effectiveInputTokens, effectiveOutputTokens, usage.cachedInputTokens)
              costEstimated = true
              costSource = 'abort_delta_estimate'
            }

            const shouldEmitUsage = hasReportedUsage || reportedCostUsd !== undefined || costEstimated
            if (options.onUsage && shouldEmitUsage) {
              try {
                options.onUsage({
                  inputTokens: effectiveInputTokens,
                  cachedInputTokens: usage.cachedInputTokens,
                  outputTokens: effectiveOutputTokens,
                  ...(reasoningTokens > 0 ? { reasoningTokens } : {}),
                  costUsd,
                  ...(costEstimated ? { costEstimated: true } : {}),
                  costSource,
                  profileId,
                })
              } catch { /* usage observer must never throw */ }
            }
            if (emitTelemetry) {
              const truncatedToolCalls = internal.argTracker ? internal.argTracker.allDiagnostics().length : 0
              const isStalled = stalled
              const isAborted = !isStalled && streamAborted
              const isErrored = errored || (sawErrorFrame && retryTransientInFetch)
              if (shouldEmitUsage || reasoningTokens > 0 || isStalled || truncatedToolCalls > 0 || isAborted || isErrored) {
                const outcome: ProviderUsageTelemetryOutcome = isStalled
                  ? 'stalled'
                  : truncatedToolCalls > 0
                    ? 'truncated'
                    : isAborted
                      ? 'aborted'
                      : isErrored
                        ? 'error'
                        : 'ok'
                emitTelemetry({
                  inputTokens: effectiveInputTokens,
                  cachedInputTokens: usage.cachedInputTokens,
                  outputTokens: effectiveOutputTokens,
                  reasoningTokens,
                  costUsd,
                  outcome,
                  stalled: isStalled,
                  truncatedToolCalls,
                })
                if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = true
              }
            }
          }
        }

        const failStream = (err: Error) => {
          if (errored) return
          errored = true
          try { transformController?.error(err) } catch { /* stream already closed/errored */ }
          finalize()
        }

        const armIdleTimer = () => {
          clearIdleTimer()
          if (finalized || errored || !Number.isFinite(idleTimeoutMs) || idleTimeoutMs <= 0) return
          idleTimer = setTimeout(() => {
            idleTimer = undefined
            const err = new ProviderFailureError(
              'The model stream timed out while waiting for data.',
              { kind: 'stall', emitted: emittedAnyChunk, retryable: true, hard: false, profileId },
            )
            if (internal.attemptFailureState) internal.attemptFailureState.error = err
            stalled = true
            failStream(err)
            if (!streamAbortController.signal.aborted) {
              streamAbortController.abort(err)
            }
          }, idleTimeoutMs)
          idleTimer.unref?.()
        }

        onFirstEventTimeout = err => {
          const typed = err instanceof ProviderFailureError ? err : firstEventTimeoutError()
          if (internal.attemptFailureState) internal.attemptFailureState.error = typed
          stalled = true
          failStream(typed)
        }
        onTotalAbortHook = () => {
          const reason = totalSignal.reason
          const err = reason instanceof Error
            ? reason
            : new Error(typeof reason === 'string' && reason ? reason : 'The model stream was aborted.')
          if (isStallAbortReason(reason ?? err)) {
            const stallErr = err instanceof ProviderFailureError
              ? withProviderFailureContext(err, { emitted: emittedAnyChunk, profileId })
              : new ProviderFailureError(err.message, {
                  kind: 'stall',
                  emitted: emittedAnyChunk,
                  retryable: true,
                  hard: false,
                  profileId,
                  cause: err,
                })
            if (internal.attemptFailureState) internal.attemptFailureState.error = stallErr
            stalled = true
            failStream(stallErr)
            return
          } else {
            streamAborted = true
          }
          failStream(err)
        }

        const sanitized = sanitizeProviderStream(response.body, settings.key, settings.protocol, {
          secrets: getSecrets,
          responseLimit,
          onFirstChunk: () => {
            emittedAnyChunk = true
            clearFirstEventTimer()
            armIdleTimer()
          },
          onFrame: data => {
            usageAccumulator.feedData(data)
            internal.argTracker?.feedData(data)
            if (data && data !== '[DONE]') {
              const t = data.type
              if (t === 'error' || t === 'response.failed') {
                sawErrorFrame = true
                if (internal.attemptFailureState && !internal.attemptFailureState.error) {
                  const frameMsg =
                    typeof (data.error as { message?: unknown } | undefined)?.message === 'string'
                      ? (data.error as { message: string }).message
                      : typeof ((data.response as { error?: { message?: unknown } } | undefined)?.error?.message) === 'string'
                        ? (data.response as { error: { message: string } }).error.message
                        : 'The model stream failed before completion.'
                  internal.attemptFailureState.error =
                    classifyProviderFailure(frameMsg, { emitted: emittedAnyChunk, profileId })
                    ?? new ProviderFailureError(frameMsg, {
                      kind: 'stream_drop',
                      emitted: emittedAnyChunk,
                      retryable: true,
                      hard: false,
                      profileId,
                    })
                }
              }
            }
          },
          onActivity: () => {
            clearFirstEventTimer()
            armIdleTimer()
            options.onStreamActivity?.()
          },
        })

        const monitorTransformer: Transformer<Uint8Array, Uint8Array> & { cancel?: () => void } = {
          start(controller) {
            transformController = controller
            if (totalSignal.aborted) {
              onTotalAbortHook?.()
              return
            }
            if (firstEventController.signal.aborted) {
              const typed = firstEventTimeoutError()
              if (internal.attemptFailureState) internal.attemptFailureState.error = typed
              stalled = true
              failStream(typed)
              return
            }
            armIdleTimer()
          },
          transform(chunk, controller) {
            emittedAnyChunk = true
            armIdleTimer()
            if (options.record) {
              const decoded = streamDecoder.decode(chunk, { stream: true })
              if (decoded) recordedParts.push(decoded)
            }
            controller.enqueue(chunk)
          },
          flush() {
            finalize()
          },
          cancel() {
            streamAborted = true
            finalize()
            if (!streamAbortController.signal.aborted) {
              streamAbortController.abort(new Error('The model stream consumer canceled.'))
            }
          },
        }
        const monitor = new TransformStream<Uint8Array, Uint8Array>(monitorTransformer as Transformer<Uint8Array, Uint8Array>)

        handoffToStream = true
        void sanitized.pipeTo(monitor.writable)
          .catch((pipeErr: unknown) => {
            if (!errored && !stalled && !streamAborted) {
              const dropErr = pipeErr instanceof ProviderFailureError
                ? withProviderFailureContext(pipeErr, { emitted: emittedAnyChunk, profileId })
                : new ProviderFailureError('The model stream dropped before completion.', {
                    kind: 'stream_drop',
                    emitted: emittedAnyChunk,
                    retryable: true,
                    hard: false,
                    profileId,
                    cause: pipeErr,
                  })
              if (internal.attemptFailureState) internal.attemptFailureState.error = dropErr
              failStream(dropErr)
              return
            }
            errored = true
          })
          .finally(() => finalize())

        return new Response(monitor.readable, {
          status: response.status,
          headers: { 'content-type': 'text/event-stream' },
        })
      } catch (error) {
        if (firstEventController.signal.aborted && !totalSignal.aborted) {
          const stallErr = firstEventController.signal.reason instanceof ProviderFailureError
            ? firstEventController.signal.reason
            : firstEventTimeoutError()
          if (internal.attemptFailureState) internal.attemptFailureState.error = stallErr
          options.streamTelemetry?.recordStallAbort()
          if (emitTelemetry) {
            emitTelemetry({ outcome: 'stalled', stalled: true, costUsd: 0 })
            if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = true
          }
          throw stallErr
        }
        if (emitTelemetry || options.streamTelemetry) {
          const isStall = isStallAbortReason(totalSignal.aborted ? totalSignal.reason : error)
          if (isStall) {
            options.streamTelemetry?.recordStallAbort()
          }
          if (emitTelemetry) {
            if (isStall) {
              emitTelemetry({ outcome: 'stalled', stalled: true, costUsd: 0 })
              if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = true
            } else if (totalSignal.aborted) {
              emitTelemetry({ outcome: 'aborted', costUsd: 0 })
              if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = true
            } else if (retryTransientInFetch) {
              emitTelemetry({ outcome: 'error', costUsd: 0 })
              if (internal.attemptTelemetryState) internal.attemptTelemetryState.recorded = true
            }
          }
        }
        if (!totalSignal.aborted) {
          const classified = classifyProviderFailure(error, { emitted: false, profileId })
          if (classified) {
            if (internal.attemptFailureState) internal.attemptFailureState.error = classified
            throw classified
          }
        }
        throw error
      } finally {
        if (!handoffToStream) {
          clearFirstEventTimer()
          totalSignal.removeEventListener('abort', onTotalAbort)
        }
      }
    }
  }
  return send
}

/** The single host handed to `provider-core-stream.ts` / `provider-core-pool.ts` (see `ProviderCoreHost`). */
const providerCoreHost: ProviderCoreHost = Object.freeze({ makeFetch, classifyProviderFailure })

export function provider(
  settings: ProviderConfig,
  scenario: string,
  signalOrOptions?: AbortSignal | ProviderOptions,
  record?: CallRecorder,
) {
  return providerWithHost(providerCoreHost, settings, scenario, signalOrOptions, record)
}

export function providerPool(
  profiles: readonly ResolvedModelProfile[],
  scenario: string,
  options: ProviderOptions = {},
) {
  return providerPoolWithHost(providerCoreHost, profiles, scenario, options)
}

export async function testProvider(
  settings: ProviderConfig,
  record?: CallRecorder,
  extraOptions: Pick<ProviderOptions, 'fetch' | 'resolveHost'> = {},
): Promise<{ ok: true }> {
  return testProviderWithHost(providerCoreHost, settings, record, extraOptions)
}

// Boundary -> runtime inversion: the Tier-3 Safety Judge opens its single tool-less `fast` stream through this port.
registerLlmJudgePort({
  classifyFailure: classifyProviderFailure,
  openFastStream: async (profiles, purpose, request, { runId, fetch, ...callbacks }) => {
    const { resolveProfilePoolForRole } = await import('./model-settings.ts') // lazy: model-settings value-imports this module
    const routed = resolveProfilePoolForRole('fast', profiles as readonly ResolvedModelProfile[])
    const options = providerOptionsFor(runId, 'fast', purpose, {
      profile: routed[0],
      ...callbacks,
      ...(fetch ? { fetch } : {}),
      maxCalls: 1,
      maxTransportRetries: 0,
      thinkingLevel: 'off',
    })
    const { models, model } = providerPool(routed, purpose, options)
    return models.stream(model, request)
  },
})

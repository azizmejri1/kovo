/**
 * Multi-profile provider pool: ordered failover inside the safe window (before the first non-error
 * event), same-provider retry planning, circuit routing, and the synthetic connection test.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { Api, ProviderStreams } from '@earendil-works/pi-ai'
import { createModels, createProvider } from '@earendil-works/pi-ai/models'
import { obj, str } from '@earendil-works/pi-schema'
import { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import { ProviderCircuitBreakerRouter } from '../../engine/provider-circuit-breaker.ts'
import { providerOptionsFor } from '../../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { ModelPool } from './model-pool.ts'
import type { ResolvedModelProfile } from './model-settings.ts'
import {
  BudgetExceededError,
  ProviderFailureError,
  withProviderFailureContext,
} from './provider-core-errors.ts'
import {
  createTelemetryEmitter,
  createTranscriptTokenEstimator,
  defaultMaxCalls,
  defaultMaxTransportRetries,
  defaultTransportRetryBaseMs,
  notifyProactiveBurstCooldown,
  providerId,
  type CallRecorder,
  type ProviderConfig,
  type ProviderCoreHost,
  type ProviderOptions,
} from './provider-core-options.ts'
import { buildSingleStreamImpl, providerWithHost } from './provider-core-stream.ts'
import { llmConcurrencyGovernorFor } from './llm-concurrency-governor.ts'
import { noteProfileCooldownHandoff, resolveSecretSource } from './provider-stream.ts'
import type { ProviderResponseCooldown } from './provider-transport-hooks.ts'
import { noteLatestProviderFailureForProfile } from './retry-backoff.ts'

function recordPoolAttemptFailureHelper(
  emitTelemetry: ReturnType<typeof createTelemetryEmitter>,
  candidate: ResolvedModelProfile,
  attemptState: { recorded: boolean } | undefined,
  willRetryOrFailover: boolean,
): void {
  if (!emitTelemetry) return
  const meta = { profileId: candidate.id, providerName: candidate.name, model: candidate.model }
  if (willRetryOrFailover) {
    emitTelemetry({
      ...meta,
      outcome: 'retried',
      retried: true,
      costUsd: 0,
      countCall: !attemptState?.recorded,
    })
  } else if (!attemptState?.recorded) {
    emitTelemetry({ ...meta, outcome: 'error', costUsd: 0 })
  }
  if (attemptState) attemptState.recorded = true
}

function reportPoolCandidateFailureHelper(
  candidate: ResolvedModelProfile,
  typed: ProviderFailureError,
  pool: ModelPool,
  onProfileFailure: ProviderOptions['onProfileFailure'],
  circuitRouter: ProviderCircuitBreakerRouter,
  session: string | null,
): void {
  const { recordedAt: nowMs, cooldownUntilMs } = pool.noteFailure(candidate.id, typed)
  // C26 W0: provider back-pressure shrinks the profile's AIMD in-flight limit.
  if (typed.status === 429 || typed.kind === 'rate_limited')
    llmConcurrencyGovernorFor(candidate.id).noteThrottle('http_429')
  circuitRouter.recordFailure(
    candidate.id,
    { kind: typed.kind, status: typed.status, retryAfterMs: typed.retryAfterMs, hard: typed.hard },
    session,
  )
  noteLatestProviderFailureForProfile(candidate.id, {
    kind: typed.kind,
    hard: typed.hard,
    status: typed.status ?? null,
    recordedAt: nowMs,
  })
  noteProfileCooldownHandoff(candidate.id, {
    retryAfterMs: typed.retryAfterMs ?? null,
    cooldownUntilMs,
    recordedAt: nowMs,
  })
  onProfileFailure?.(candidate.id, typed.message, typed.hard, {
    kind: typed.kind,
    status: typed.status ?? null,
    retryAfterMs: typed.retryAfterMs ?? null,
  })
}

type PoolCallBox = { thrown?: unknown; lastFailure?: ProviderFailureError }
type PoolStreamTranscript = Parameters<ProviderStreams['stream']>[1]
type PoolStreamOptions = Parameters<ProviderStreams['stream']>[2]

/** Per-pool state shared by every `wrapMethod` call (built once in `providerPoolWithHost`). */
interface PoolCallContext {
  readonly host: ProviderCoreHost
  readonly scenario: string
  readonly options: ProviderOptions
  readonly poolOptions: ProviderOptions
  readonly pool: ModelPool
  readonly callCounter: { count: number; maxCalls: number }
  readonly emitTelemetry: ReturnType<typeof createTelemetryEmitter>
  readonly retryBaseMs: number
  readonly recordPoolAttemptFailure: (
    candidate: ResolvedModelProfile,
    attemptState: { recorded: boolean } | undefined,
    willRetryOrFailover: boolean,
  ) => void
  readonly reportPoolCandidateFailure: (
    candidate: ResolvedModelProfile,
    typed: ProviderFailureError,
    session: string | null,
  ) => void
  readonly noteCandidateSuccess: (
    candidateId: string,
    session: string | null,
    burstCooldownUntilMs?: number,
  ) => void
}

/** One logical pool call: failover runs strictly inside the safe window (before the first non-error event). */
async function* runPoolCallAttempts(
  ctx: PoolCallContext,
  method: 'stream' | 'streamSimple',
  transcript: PoolStreamTranscript,
  sOpts: PoolStreamOptions,
  ordered: readonly ResolvedModelProfile[],
  circuitSession: string | null,
  callBox: PoolCallBox | undefined,
) {
  const { host, scenario, options, poolOptions, pool, callCounter, emitTelemetry, retryBaseMs } =
    ctx
  const { recordPoolAttemptFailure, reportPoolCandidateFailure, noteCandidateSuccess } = ctx
  options.beforeCall?.()
  if (callCounter.count + 1 > callCounter.maxCalls) {
    const budgetErr = new BudgetExceededError(
      'The model call budget for this operation was reached.',
    )
    if (callBox) callBox.thrown = budgetErr
    throw budgetErr
  }
  callCounter.count += 1

  let lastError: unknown
  let transientAttempts = 0
  const maxTransportRetries =
    options.maxTransportRetries !== undefined
      ? Math.max(0, Math.floor(options.maxTransportRetries))
      : ordered.length === 1
        ? defaultMaxTransportRetries
        : 1
  // Same-provider retry plan (`ModelPool.planRetry`): bounded legacy retry on the last candidate + E2-A warm short-wait 429 retry.
  const planRetryMs = (typed: ProviderFailureError, idx: number, attempt: number): number | null =>
    pool.planRetry(typed, {
      candidateId: ordered[idx].id,
      isLastCandidate: idx === ordered.length - 1,
      attempt,
      transientAttempts,
      maxTransportRetries,
      baseMs: retryBaseMs,
    })

  for (let idx = 0; idx < ordered.length; idx++) {
    const candidate = ordered[idx]
    if (options.signal?.aborted) {
      const abortErr = options.signal.reason ?? new Error('Aborted')
      if (callBox) callBox.thrown = abortErr
      throw abortErr
    }

    let attempt = 0
    const governor = llmConcurrencyGovernorFor(candidate.id)
    for (;;) {
      // C26 W0: one AIMD permit per in-flight attempt; released before any retry backoff and on every exit path.
      const releasePermit = await governor.acquire(options.signal).catch((abortErr: unknown) => {
        if (callBox) callBox.thrown = abortErr
        throw abortErr
      })
      try {
        const attemptTelemetryState = emitTelemetry ? { recorded: false } : undefined
        const attemptFailureState: { error?: ProviderFailureError } = {}
        const attemptBurstCooldownState: { cooldown?: ProviderResponseCooldown } = {}
        const built = buildSingleStreamImpl(
          host,
          candidate,
          scenario,
          poolOptions,
          callCounter,
          candidate.id,
          {
            chargeLogicalTurn: false,
            retryTransientInFetch: false,
            attemptFailureState,
            attemptBurstCooldownState,
            ...(attemptTelemetryState ? { attemptTelemetryState } : {}),
          },
        )
        const candidateOpts = { ...sOpts, apiKey: candidate.key }
        const stream = built.implementation[method](built.model, transcript, candidateOpts)
        let emitted = false
        let retrySame = false
        let retryWaitMs = 0
        let failedOver = false

        const resolveTypedFailure = (
          errOrMsg: unknown,
          hasEmitted: boolean,
        ): ProviderFailureError | null =>
          attemptFailureState.error
            ? withProviderFailureContext(attemptFailureState.error, {
                emitted: hasEmitted,
                profileId: candidate.id,
              })
            : host.classifyProviderFailure(errOrMsg, {
                emitted: hasEmitted,
                profileId: candidate.id,
              })

        try {
          for await (const event of stream) {
            if (event.type === 'error' && !emitted) {
              const msg = String(
                (event as { error?: { errorMessage?: string } }).error?.errorMessage ??
                  'Model error',
              )
              const typed = resolveTypedFailure(msg, false)
              if (typed && pool.canFailover(typed)) {
                reportPoolCandidateFailure(candidate, typed, circuitSession)
                lastError = typed
                if (callBox) callBox.lastFailure = typed
                failedOver = true
                const plannedWaitMs = planRetryMs(typed, idx, attempt)
                if (plannedWaitMs !== null) {
                  transientAttempts++
                  attempt++
                  retrySame = true
                  retryWaitMs = plannedWaitMs
                }
                recordPoolAttemptFailure(
                  candidate,
                  attemptTelemetryState,
                  retrySame || idx + 1 < ordered.length,
                )
                break
              }
            }
            emitted = true
            yield event
          }

          if (retrySame) {
            releasePermit()
            if (retryWaitMs > 0) await delay(retryWaitMs, undefined, { signal: options.signal })
            continue
          }
          if (failedOver) break

          const res = await stream.result()
          if (!emitted && res.stopReason === 'error') {
            const typed = resolveTypedFailure(res.errorMessage ?? 'Model error', false)
            if (typed && pool.canFailover(typed)) {
              reportPoolCandidateFailure(candidate, typed, circuitSession)
              lastError = typed
              if (callBox) callBox.lastFailure = typed
              const waitMs = planRetryMs(typed, idx, attempt)
              recordPoolAttemptFailure(
                candidate,
                attemptTelemetryState,
                waitMs !== null || idx + 1 < ordered.length,
              )
              if (waitMs === null) break
              transientAttempts++
              attempt++
              releasePermit()
              if (waitMs > 0) await delay(waitMs, undefined, { signal: options.signal })
              continue
            }
          }
          if (res.stopReason === 'error') {
            const midTyped = resolveTypedFailure(res.errorMessage ?? 'Model error', emitted)
            if (midTyped && callBox) callBox.lastFailure = midTyped
            recordPoolAttemptFailure(candidate, attemptTelemetryState, false)
          } else if (attemptBurstCooldownState.cooldown) {
            governor.noteThrottle('burst_cooldown')
            noteCandidateSuccess(
              candidate.id,
              circuitSession,
              notifyProactiveBurstCooldown(
                candidate.id,
                200,
                attemptBurstCooldownState.cooldown,
                options.onProfileFailure,
              ),
            )
          } else {
            governor.noteSuccess()
            noteCandidateSuccess(candidate.id, circuitSession) // E2-A: closes the candidate pool-locally and pins the now-warm profile.
            options.onProfileSuccess?.(candidate.id)
          }
          return res
        } catch (error) {
          if (emitted) {
            const typed = resolveTypedFailure(error, true)
            const finalErr = typed ?? error
            if (callBox) {
              callBox.thrown = finalErr
              if (typed) callBox.lastFailure = typed
            }
            throw finalErr
          }
          const typed = resolveTypedFailure(error, false)
          if (!typed || !pool.canFailover(typed)) {
            recordPoolAttemptFailure(candidate, attemptTelemetryState, false)
            const finalErr = typed ?? error
            if (callBox) {
              callBox.thrown = finalErr
              if (typed) callBox.lastFailure = typed
            }
            throw finalErr
          }
          reportPoolCandidateFailure(candidate, typed, circuitSession)
          lastError = typed
          if (callBox) callBox.lastFailure = typed
          const waitMs = planRetryMs(typed, idx, attempt)
          recordPoolAttemptFailure(
            candidate,
            attemptTelemetryState,
            waitMs !== null || idx + 1 < ordered.length,
          )
          if (waitMs === null) break
          transientAttempts++
          attempt++
          releasePermit()
          if (waitMs > 0) await delay(waitMs, undefined, { signal: options.signal })
          continue
        }
      } finally {
        releasePermit()
      }
    }
  }
  const finalError =
    lastError instanceof Error
      ? lastError
      : new ProviderFailureError('All configured model profiles failed.', {
          kind: 'server',
          emitted: false,
          retryable: false,
          hard: false,
        })
  if (callBox) callBox.thrown = finalError
  throw finalError
}

/** Adapts the failover generator to the `ProviderStreams['stream']` iterable + memoized `result()` shape. */
function adaptPoolCallIterator(
  iter: ReturnType<typeof runPoolCallAttempts>,
): ReturnType<ProviderStreams['stream']> {
  let cachedResult:
    | Promise<Awaited<ReturnType<ReturnType<ProviderStreams['stream']>['result']>>>
    | undefined
  const resolveResult = () => {
    if (!cachedResult) {
      cachedResult = (async () => {
        for (;;) {
          const step = await iter.next()
          if (step.done) return step.value
        }
      })()
    }
    return cachedResult
  }

  const wrapped = {
    async *[Symbol.asyncIterator]() {
      for (;;) {
        const step = await iter.next()
        if (step.done) {
          cachedResult = Promise.resolve(step.value)
          return
        }
        yield step.value
      }
    },
    result: resolveResult,
  }
  return wrapped as unknown as ReturnType<ProviderStreams['stream']>
}

/**
 * `pi-ai`'s `createModels` wraps provider streams in `AssistantMessageEventStream`, which catches
 * thrown errors and flattens them into `{ stopReason: 'error', errorMessage }`. Re-surface typed
 * `ProviderFailureError` / `QuotaExhaustedError` throws from `wrapMethod` cleanly while keeping
 * mid-stream `stopReason: 'error'` results intact with non-enumerable `providerFailure` attached.
 */
function wrapPoolModelStreamMethod<
  T extends (selected: any, transcript: any, ...rest: any[]) => any,
>(models: ReturnType<typeof createModels>, pendingCallBoxes: PoolCallBox[], orig: T): T {
  return ((selected: any, transcript: any, ...rest: any[]) => {
    const box: PoolCallBox = {}
    pendingCallBoxes.push(box)
    const inner = orig.call(models, selected, transcript, ...rest)
    return {
      async *[Symbol.asyncIterator]() {
        for await (const ev of inner) {
          if (
            ev &&
            typeof ev === 'object' &&
            (ev as { type?: unknown }).type === 'error' &&
            box.thrown !== undefined
          ) {
            throw box.thrown
          }
          yield ev
        }
        if (box.thrown !== undefined) throw box.thrown
      },
      async result() {
        const res = await inner.result()
        if (box.thrown !== undefined) throw box.thrown
        if (res && typeof res === 'object' && res.stopReason === 'error' && box.lastFailure) {
          Object.defineProperty(res, 'providerFailure', {
            value: box.lastFailure,
            enumerable: false,
            configurable: true,
          })
        }
        return res
      },
    }
  }) as T
}

export function providerPoolWithHost(
  host: ProviderCoreHost,
  profiles: readonly ResolvedModelProfile[],
  scenario: string,
  options: ProviderOptions = {},
) {
  if (!profiles.length) throw new Error('No enabled workspace model profiles are configured.')
  // W1-C: `ModelPool` owns ordering, sticky affinity, anti-bounce cooldown overrides, and retry planning.
  const pool = new ModelPool(profiles, { roleAffinity: options.roleAffinity })
  const circuitRouter = options.circuitBreaker ?? new ProviderCircuitBreakerRouter() // V9-A5: sticky-session circuit breaker over `ModelPool` ordering.
  const primary = pool.primary()
  const callCounter = { count: 0, maxCalls: options.maxCalls ?? defaultMaxCalls }
  const poolKeySecrets: readonly NamedSecret[] = profiles.map(p => ({
    value: p.key,
    placeholder: '[redacted]',
  }))
  const poolOptions: ProviderOptions = {
    ...options,
    secrets: () => {
      const base = resolveSecretSource(options.secrets)
      return base.length ? [...base, ...poolKeySecrets] : poolKeySecrets
    },
  }
  const primaryBuilt = buildSingleStreamImpl(
    host,
    primary,
    scenario,
    poolOptions,
    callCounter,
    primary.id,
    {
      chargeLogicalTurn: false,
      retryTransientInFetch: false,
    },
  )
  const tokenEstimator = createTranscriptTokenEstimator()
  const emitTelemetry = createTelemetryEmitter(poolOptions)
  const retryBaseMs =
    options.transportRetryBaseMs !== undefined && Number.isFinite(options.transportRetryBaseMs)
      ? Math.max(0, Math.floor(options.transportRetryBaseMs))
      : defaultTransportRetryBaseMs
  const recordPoolAttemptFailure = (
    candidate: ResolvedModelProfile,
    attemptState: { recorded: boolean } | undefined,
    willRetryOrFailover: boolean,
  ) => recordPoolAttemptFailureHelper(emitTelemetry, candidate, attemptState, willRetryOrFailover)
  const reportPoolCandidateFailure = (
    candidate: ResolvedModelProfile,
    typed: ProviderFailureError,
    session: string | null,
  ) =>
    reportPoolCandidateFailureHelper(
      candidate,
      typed,
      pool,
      options.onProfileFailure,
      circuitRouter,
      session,
    )
  const noteCandidateSuccess = (
    candidateId: string,
    session: string | null,
    burstCooldownUntilMs?: number,
  ) => {
    pool.noteSuccess(candidateId, burstCooldownUntilMs)
    circuitRouter.recordSuccess(candidateId, session)
  }
  const callContext: PoolCallContext = {
    host,
    scenario,
    options,
    poolOptions,
    pool,
    callCounter,
    emitTelemetry,
    retryBaseMs,
    recordPoolAttemptFailure,
    reportPoolCandidateFailure,
    noteCandidateSuccess,
  }

  const pendingCallBoxes: PoolCallBox[] = []
  const takeCallBox = (): PoolCallBox | undefined => pendingCallBoxes.shift()

  const wrapMethod = (method: 'stream' | 'streamSimple'): ProviderStreams['stream'] => {
    return (_selected, transcript, sOpts) => {
      const callBox = takeCallBox()
      const estimatedTokens = tokenEstimator.estimate(transcript)
      const { ordered, sessionKey: circuitSession } = circuitRouter.orderCandidates(
        pool.candidates(estimatedTokens),
        {
          sessionId: sOpts?.sessionId ?? options.sessionId,
          investigatorId: options.investigatorId,
        },
      )

      // Execute failover strictly inside the safe window (before yielding the first non-error event).
      const iter = runPoolCallAttempts(
        callContext,
        method,
        transcript,
        sOpts,
        ordered,
        circuitSession,
        callBox,
      )
      return adaptPoolCallIterator(iter)
    }
  }

  const implementation: ProviderStreams = {
    stream: wrapMethod('stream'),
    streamSimple: wrapMethod('streamSimple'),
  }

  const models = createModels({ identity: { attribution: null } })
  models.setProvider(
    createProvider<Api>({
      id: providerId,
      // R2-H-2: Never expose `primary.key` at pool auth scope; each candidate injects its own key in
      // `wrapMethod`, `buildSingleStreamImpl`, and `makeFetch`.
      auth: {
        apiKey: {
          name: 'Workspace provider pool',
          resolve: async () => ({ auth: { apiKey: 'kovo-pool-per-candidate-key' } }),
        },
      },
      api: implementation,
      models: [primaryBuilt.model],
    }),
  )
  models.stream = wrapPoolModelStreamMethod(models, pendingCallBoxes, models.stream)
  models.streamSimple = wrapPoolModelStreamMethod(models, pendingCallBoxes, models.streamSimple)

  return { models, model: primaryBuilt.model }
}

export async function testProviderWithHost(
  host: ProviderCoreHost,
  settings: ProviderConfig,
  record?: CallRecorder,
  extraOptions: Pick<ProviderOptions, 'fetch' | 'resolveHost'> = {},
): Promise<{ ok: true }> {
  const { models, model } = providerWithHost(
    host,
    settings,
    'connection',
    providerOptionsFor(undefined, 'fast', 'connection', {
      profile: settings,
      record,
      maxCalls: 2,
      maxTransportRetries: 0,
      ...extraOptions,
    }),
  )
  const stream = models.stream(model, {
    systemPrompt: 'Kovo connection test. Call kovo_connection with status ready. Do not add prose.',
    messages: [{ role: 'user', content: 'Check the Kovo connection.', timestamp: Date.now() }],
    tools: [
      {
        name: 'kovo_connection',
        description: 'Return status ready to confirm this synthetic connection test.',
        parameters: obj({ status: str() }),
      },
    ],
  })
  let toolEvents = false
  for await (const event of stream) {
    if (event.type === 'toolcall_delta' || event.type === 'toolcall_end') toolEvents = true
  }
  const result = await stream.result()
  if (result.stopReason === 'error' || result.stopReason === 'aborted') {
    const error = redact(result.errorMessage ?? '').slice(0, 350)
    if (
      /(?:Egress host|Egress origin|Plaintext HTTP egress|SSRF policy|never permitted|explicit loopback allowlist|redirect)/i.test(
        error,
      )
    ) {
      throw new EgressDeniedError('scope_denied', error)
    }
    const typed = host.classifyProviderFailure(error, { profileId: settings.id })
    if (typed) throw typed
    throw new Error('The provider connection failed. Check the base URL, model, key, and protocol.')
  }
  if (
    !toolEvents ||
    !result.content.some(
      part =>
        part.type === 'toolCall' &&
        part.name === 'kovo_connection' &&
        part.arguments.status === 'ready',
    )
  ) {
    throw new Error('The model did not return the expected streamed tool call.')
  }
  return { ok: true as const }
}

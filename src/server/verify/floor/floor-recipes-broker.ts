/**
 * Floor recipes — the Layer-1 broker adapter (production `FloorRecipeDeps`). Split out of
 * `floor-recipes.ts`; the facade owns the exchange projection and passes it in.
 */
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../../boundary/transport/broker.ts'
import type { FloorRequestSpec } from './floor-recipes.ts'
import type {
  FloorActor,
  FloorExchange,
  FloorRecipeDeps,
  FloorRestoreDegradationEvent,
} from './floor-recipes-types.ts'
import { FloorRecipeAbort } from './floor-recipes-core.ts'
import { ANONYMOUS_ACTOR_HANDLES } from './floor-recipes-context.ts'

const BROKER_HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])

export interface FloorRecipeBrokerOptions {
  broker: RequestBroker
  grant: Grant
  signal: AbortSignal
  /** Assignment origin every recipe exchange is sent to. */
  origin: string
  /** R3-16 (C2): Mandatory host runId for per-run HMAC nonce ledger binding (throws if empty). */
  runId: string
  assignmentId?: string
  /**
   * Probe class carried on every brokered request. The broker uses it for the same policy,
   * evidence and telemetry it applies to a probe exchange (`5xx` evidence, tracer tags, logs).
   */
  probeClass?: string
  /** Run-scoped headers (staging tenant/run tag) every exchange inherits. */
  headers?: Record<string, string>
  /** Host recorder; its return value is the persisted exchange id the receipt cites. */
  recordExchange?: (exchange: BrokerExchangeResult) => string | void
  /** Reflection canary header for probes that prove in-band execution. */
  traceId?: string
  /** Durable callback lookup (Layer-2 relay) for `oob_callback` recipes. */
  oob?: FloorRecipeDeps['oob']
  /** Brokers authenticate by persona handle; recipes name their actors by handle. */
  personaFor?: (actor: FloorActor) => string | null
  /** Independent bounded timeout in ms for `finally`-guarded cleanup/restore requests (default 5000ms). */
  cleanupTimeoutMs?: number
  /** Optional observer for structured restore degradation events. */
  onRestoreDegradation?: (event: FloorRestoreDegradationEvent) => void
  /** Test seam: override the exchange projection (never used in production). */
  mapExchange?: (
    exchange: BrokerExchangeResult,
    spec: FloorRequestSpec,
  ) => Omit<FloorExchange, 'exchangeId'>
}

/** Default exchange projection (`exchangeToFloorExchange`), injected by the facade. */
export type FloorExchangeProjector = (
  exchange: BrokerExchangeResult,
  spec: FloorRequestSpec,
) => Omit<FloorExchange, 'exchangeId'>

/**
 * The production `FloorRecipeDeps`: every recipe exchange goes through the existing
 * `RequestBroker.executeHttp` path with the run's grant/scope/rate/destructive guards, the same
 * staging headers and probe class as the differential probe, and the run's exchange recorder so the
 * receipt cites persisted exchange ids.
 */
export function buildBrokerFloorRecipeDeps(
  options: FloorRecipeBrokerOptions,
  exchangeToFloorExchange: FloorExchangeProjector,
): FloorRecipeDeps {
  const cleanRunId = typeof options.runId === 'string' ? options.runId.trim() : ''
  if (!cleanRunId)
    throw new Error(
      'FloorRecipeBrokerOptions.runId is required (silent synthetic runId fallback is forbidden).',
    )
  const personaFor =
    options.personaFor ??
    ((actor: FloorActor) =>
      ANONYMOUS_ACTOR_HANDLES.has(actor.handle.trim().toLowerCase()) ? null : actor.handle)
  const toBrokerRequest = (spec: FloorRequestSpec): BrokerHttpRequest => {
    const method = spec.method.toUpperCase()
    if (!BROKER_HTTP_METHODS.has(method)) {
      throw new FloorRecipeAbort('recipe_error', `Recipe asked for unsupported method ${method}.`, [
        spec.role,
      ])
    }
    const persona = personaFor(spec.actor)
    const body =
      spec.textBody ?? (spec.jsonBody !== undefined ? JSON.stringify(spec.jsonBody) : undefined)
    const headers = { ...(options.headers ?? {}), ...(spec.headers ?? {}) }
    return {
      origin: options.origin,
      method: method as BrokerHttpRequest['method'],
      pathAndQuery: spec.pathAndQuery,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(persona ? { persona } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(options.probeClass ? { probeClass: options.probeClass } : {}),
      ...(options.runId ? { runId: options.runId } : {}),
      ...(options.assignmentId ? { assignmentId: options.assignmentId } : {}),
      ...(options.traceId ? { traceId: options.traceId } : {}),
      ...(spec.session ? { session: spec.session } : {}),
      ...(spec.csrfBind ? { csrfBind: true as never } : {}),
      followRedirects: false,
    }
  }
  const project = (exchange: BrokerExchangeResult, spec: FloorRequestSpec): FloorExchange => {
    const exchangeId = options.recordExchange?.(exchange)
    const projected = options.mapExchange
      ? options.mapExchange(exchange, spec)
      : exchangeToFloorExchange(exchange, spec)
    return {
      ...projected,
      ...(typeof exchangeId === 'string' && exchangeId ? { exchangeId } : {}),
    }
  }
  return {
    runId: cleanRunId,
    async request(spec: FloorRequestSpec): Promise<FloorExchange> {
      const exchange = await options.broker.executeHttp(
        toBrokerRequest(spec),
        options.grant,
        options.signal,
      )
      return project(exchange, spec)
    },
    async cleanupRequest(spec: FloorRequestSpec): Promise<FloorExchange> {
      const exchange = await options.broker.executeCleanupHttp(
        toBrokerRequest(spec),
        options.grant,
        ...(options.cleanupTimeoutMs !== undefined
          ? [{ timeoutMs: options.cleanupTimeoutMs }]
          : []),
      )
      return project(exchange, spec)
    },
    async invalidatePersonaSession(
      actor: FloorActor,
    ): Promise<{ invalidated: boolean; reminted: boolean }> {
      const persona = personaFor(actor)
      if (!persona) return { invalidated: false, reminted: false }
      const outcome = await options.broker.invalidateAndRemintPersonaSession({
        personaHandle: persona,
        runId: options.runId,
        origin: options.origin,
        grant: options.grant,
      })
      return {
        invalidated: outcome.invalidatedJars > 0 || outcome.reminted,
        reminted: outcome.reminted,
      }
    },
    onRestoreDegradation(event: FloorRestoreDegradationEvent): void {
      options.broker.emitRestoreDegradationEvent({
        runId: options.runId,
        grant: options.grant,
        message: `Floor recipe ${event.recipeId} state restore failed for ${event.actorHandle} on ${event.method} ${event.pathAndQuery}: ${event.reason}`,
        detail: {
          recipeId: event.recipeId,
          role: event.role,
          actorHandle: event.actorHandle,
          origin: event.origin,
          method: event.method,
          pathAndQuery: event.pathAndQuery,
          reason: event.reason,
          ...(event.status !== undefined ? { status: event.status } : {}),
          sessionInvalidated: event.sessionInvalidated,
          sessionReminted: event.sessionReminted,
        },
      })
      options.onRestoreDegradation?.(event)
    },
    async burst(specs: readonly FloorRequestSpec[]): Promise<FloorExchange[]> {
      const brokerReqs = specs.map(toBrokerRequest)
      const burstResult = await options.broker.executeRaceBurst(
        brokerReqs,
        options.grant,
        options.signal,
      )
      return specs.map((spec, idx) => project(burstResult.results[idx]!, spec))
    },
    ...(options.oob ? { oob: options.oob } : {}),
  }
}

/**
 * Unified Section 3.2 exchange pipeline executor (Wave 2 stream W2-A).
 *
 * Runs `EXCHANGE_PIPELINE` -> `HOP_PIPELINE` (per hop; `wire` dispatches to the registered protocol
 * `Transport`) -> `PROJECTORS` for one `ExchangeCtx`, filtering every table strictly by
 * `stage.appliesTo.includes(ctx.protocol)` and recording executed/skipped stage names in `ctx.meta`.
 *
 * Error contract: every error (`BrokerDenied`, `BrokerApprovalRequired`, `BrokerCircuitOpen`,
 * `RedactionCapacityError`, aborts, kill-switch trips) propagates unchanged. `onError` hooks of the
 * entered exchange interceptors run in reverse order and may only REPLACE the error by throwing
 * (the kill-switch scope translates errors raised while bound into the trip reason); `finalize`
 * hooks then run on every exit path. Nothing is swallowed.
 *
 * Binding contract (fail closed): an applicable bound stage without a hook, or a hook supplied for
 * a stage that does not apply to the protocol, throws before any stage runs.
 */
import {
  EXCHANGE_PIPELINE,
  HOP_PIPELINE,
  PROJECTORS,
  PROTOCOLS,
} from './spi.ts'
import type { BrokerExchangeResult, BrokerWebsocketResult, RawHttpResponse } from './broker.ts'
import type {
  BoundStageName,
  ExchangeCtx,
  ExchangeDeps,
  ExchangeHooks,
  ExchangeInterceptor,
  ExchangeProjector,
  ExchangeRequest,
  HopInterceptor,
  IntrinsicStageName,
  Protocol,
  StageName,
  Transport,
  TransportRegistry,
  WebsocketWireResult,
} from './spi.ts'

interface ProtocolStage {
  readonly name: StageName
  readonly appliesTo: readonly Protocol[]
}

const INTRINSIC_STAGES: ReadonlySet<StageName> = new Set<IntrinsicStageName>([
  'kill-switch-guard',
  'kill-switch-scope',
  'wire',
  'websocket-exchange-normalization',
])

/** Stages of `table` that apply to `protocol`, in table order. */
export function filterByProtocol<T extends ProtocolStage>(table: readonly T[], protocol: Protocol): T[] {
  return table.filter(stage => stage.appliesTo.includes(protocol))
}

/** Build the protocol -> Transport registry; every protocol must be covered exactly once. */
export function createTransportRegistry(transports: readonly Transport[]): TransportRegistry {
  const registry = new Map<Protocol, Transport>()
  for (const transport of transports) {
    if (registry.has(transport.protocol)) {
      throw new Error(`transport pipeline: duplicate transport for ${transport.protocol}`)
    }
    registry.set(transport.protocol, transport)
  }
  const missing = PROTOCOLS.filter(protocol => !registry.has(protocol))
  if (missing.length > 0) throw new Error(`transport pipeline: no transport registered for ${missing.join(', ')}`)
  return registry
}

/** Create a fresh pipeline context for one exchange. */
export function createExchangeCtx(input: {
  request: ExchangeRequest
  deps: ExchangeDeps
  hooks: ExchangeHooks
  hopLimit: number
}): ExchangeCtx {
  return {
    protocol: input.request.protocol,
    request: input.request,
    deps: input.deps,
    hooks: input.hooks,
    hop: {
      index: 0,
      limit: input.hopLimit,
      next: 'done',
      url: null,
      method: null,
      pinnedAddress: null,
      origins: [],
      wire: null,
      release: null,
      startedAt: Date.now(),
    },
    killSwitch: null,
    response: null,
    result: null,
    websocketResult: null,
    meta: {
      executedExchangeInterceptors: [],
      executedHopInterceptors: [],
      executedProjectors: [],
      skipped: [],
      shortCircuit: null,
      bag: new Map(),
    },
  }
}

/** Caller signal bound to the tenant kill switch (`kill-switch-scope` must have run). */
export function boundSignal(ctx: ExchangeCtx): AbortSignal {
  if (!ctx.killSwitch) throw new Error(`transport pipeline (${ctx.protocol}): kill-switch scope is not bound`)
  return ctx.killSwitch.signal
}

/** Raw HTTP response of the current hop (H1/H2 `wire` must have completed). */
export function httpResponse(ctx: ExchangeCtx): RawHttpResponse {
  const response = ctx.response
  if (!response || response.protocol === 'ws') throw new Error(`transport pipeline (${ctx.protocol}): no HTTP response`)
  return response.raw
}

/** Raw WebSocket wire outcome (WS `wire` must have completed). */
export function websocketResponse(ctx: ExchangeCtx): WebsocketWireResult {
  const response = ctx.response
  if (!response || response.protocol !== 'ws') throw new Error(`transport pipeline (${ctx.protocol}): no WebSocket response`)
  return response.raw
}

/** Projected exchange result; a completed pipeline that produced none is a wiring bug (fail closed). */
export function requireExchangeResult(ctx: ExchangeCtx): BrokerExchangeResult {
  if (!ctx.result) throw new Error(`transport pipeline (${ctx.protocol}): exchange produced no result`)
  return ctx.result
}

/** Projected WebSocket probe result (WS only). */
export function requireWebsocketResult(ctx: ExchangeCtx): BrokerWebsocketResult {
  if (!ctx.websocketResult) throw new Error(`transport pipeline (${ctx.protocol}): websocket probe produced no result`)
  return ctx.websocketResult
}

/** Fail closed when the supplied hooks do not match the declared protocol tables. */
export function assertStageBindings(ctx: ExchangeCtx): void {
  const all: ProtocolStage[] = [...EXCHANGE_PIPELINE, ...HOP_PIPELINE, ...PROJECTORS]
  const problems: string[] = []
  for (const stage of all) {
    if (INTRINSIC_STAGES.has(stage.name)) continue
    const hook = ctx.hooks.stages[stage.name as BoundStageName]
    const applies = stage.appliesTo.includes(ctx.protocol)
    if (applies && !hook) problems.push(`missing hook for ${stage.name}`)
    if (!applies && hook) problems.push(`hook supplied for ${stage.name}, which does not apply to ${ctx.protocol}`)
  }
  if (problems.length > 0) {
    throw new Error(`transport pipeline (${ctx.protocol}): ${problems.join('; ')}`)
  }
}

function recordSkipped(ctx: ExchangeCtx, table: readonly ProtocolStage[], reason: string): void {
  for (const stage of table) ctx.meta.skipped.push({ name: stage.name, protocol: ctx.protocol, reason })
}

function recordNotApplicable(ctx: ExchangeCtx): void {
  const all: ProtocolStage[] = [...EXCHANGE_PIPELINE, ...HOP_PIPELINE, ...PROJECTORS]
  recordSkipped(ctx, all.filter(stage => !stage.appliesTo.includes(ctx.protocol)), `not-applicable:${ctx.protocol}`)
}

/** Run one hop through the applicable hop stages. Stops early when a stage short-circuits. */
export async function runHopPipeline(ctx: ExchangeCtx, stages: readonly HopInterceptor[]): Promise<void> {
  ctx.hop.next = 'done'
  ctx.hop.wire = null
  for (let i = 0; i < stages.length; i += 1) {
    const stage = stages[i]!
    await stage.run(ctx)
    ctx.meta.executedHopInterceptors.push(stage.name)
    const short = ctx.meta.shortCircuit
    if (short) {
      recordSkipped(ctx, stages.slice(i + 1), `short-circuit:${short.by}`)
      return
    }
  }
}

/** Run every hop until no stage requests another one (bounded by `ctx.hop.limit`). */
async function runHops(ctx: ExchangeCtx, stages: readonly HopInterceptor[]): Promise<void> {
  for (;;) {
    await runHopPipeline(ctx, stages)
    if (ctx.meta.shortCircuit || ctx.hop.next !== 'redirect') return
    if (ctx.hop.index >= ctx.hop.limit) {
      if (ctx.hooks.onHopLimit) ctx.hooks.onHopLimit(ctx)
      throw new Error(`transport pipeline: hop limit ${ctx.hop.limit} exceeded`)
    }
    ctx.hop.index += 1
  }
}

/** Run the applicable projectors in order (skipped entirely after a short-circuit). */
export async function runProjectors(ctx: ExchangeCtx, projectors: readonly ExchangeProjector[]): Promise<void> {
  const short = ctx.meta.shortCircuit
  if (short) {
    recordSkipped(ctx, projectors, `short-circuit:${short.by}`)
    return
  }
  for (const projector of projectors) {
    await projector.project(ctx)
    ctx.meta.executedProjectors.push(projector.name)
  }
}

async function unwindOnError(ctx: ExchangeCtx, entered: readonly ExchangeInterceptor[], error: unknown): Promise<unknown> {
  let current = error
  for (let i = entered.length - 1; i >= 0; i -= 1) {
    const onError = entered[i]!.onError
    if (!onError) continue
    try {
      await onError(ctx, current)
    } catch (replacement) {
      current = replacement
    }
  }
  return current
}

async function finalizeEntered(ctx: ExchangeCtx, entered: readonly ExchangeInterceptor[]): Promise<void> {
  for (let i = entered.length - 1; i >= 0; i -= 1) await entered[i]!.finalize?.(ctx)
}

/**
 * Execute one exchange: EXCHANGE_PIPELINE.before -> hops -> EXCHANGE_PIPELINE.after (reverse) ->
 * PROJECTORS, with onError/finalize unwinding over the entered exchange interceptors.
 */
export async function runExchangePipeline(ctx: ExchangeCtx): Promise<ExchangeCtx> {
  assertStageBindings(ctx)
  recordNotApplicable(ctx)
  const exchange = filterByProtocol(EXCHANGE_PIPELINE, ctx.protocol)
  const hops = filterByProtocol(HOP_PIPELINE, ctx.protocol)
  const projectors = filterByProtocol(PROJECTORS, ctx.protocol)
  const entered: ExchangeInterceptor[] = []
  try {
    for (const interceptor of exchange) {
      await interceptor.before?.(ctx)
      entered.push(interceptor)
      ctx.meta.executedExchangeInterceptors.push(interceptor.name)
    }
    await runHops(ctx, hops)
    for (let i = entered.length - 1; i >= 0; i -= 1) await entered[i]!.after?.(ctx)
    await runProjectors(ctx, projectors)
    return ctx
  } catch (error) {
    throw await unwindOnError(ctx, entered, error)
  } finally {
    await finalizeEntered(ctx, entered)
  }
}

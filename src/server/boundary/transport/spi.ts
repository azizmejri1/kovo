/**
 * Section 3.2 transport SPI (Wave 2 stream W2-A, `boundary/transport`).
 *
 * One declarative pipeline drives every brokered exchange, whatever the protocol:
 *
 *   EXCHANGE_PIPELINE.before (in order)
 *     -> per hop: HOP_PIPELINE (in order; `wire` dispatches to the registered protocol `Transport`)
 *   EXCHANGE_PIPELINE.after (reverse order)
 *     -> PROJECTORS (in order)
 *   EXCHANGE_PIPELINE.onError / finalize (reverse order, entered stages only)
 *
 * Every stage declares the protocols it runs for in `appliesTo`. Those tables record how H1, H2 and
 * WS differ TODAY (H1 alone re-admits every redirect hop, binds CSRF tokens and follows redirects;
 * WS resolves vault headers during admission, has no session jar or re-auth retry, and closes its
 * kill-switch scope once the wire call returns). A stage that does not apply to a protocol is skipped
 * and recorded in `ctx.meta.skipped`; the tables are the single place to read or change that.
 *
 * Stages are either INTRINSIC (logic lives here: kill-switch guard/scope, wire dispatch, WS exchange
 * normalization) or BOUND (the logic needs broker-private state such as session jars, vault secrets,
 * circuit breakers and approvals, so `RequestBroker` supplies it per exchange through
 * `ctx.hooks.stages[name]`). `./pipeline.ts` fails closed when an applicable bound stage has no hook,
 * or when a hook is supplied for a stage whose `appliesTo` excludes the protocol, so the declared
 * tables and the live broker paths cannot drift apart silently.
 *
 * Confinement (WS-20, `tests/boundaries.test.ts`, `tests/contract-egress-gateway.test.ts`): this
 * module and `./pipeline.ts` / `./transports/*` never dial the network and never touch
 * `EgressGateway.egress*`. Wire calls go through the delegates `RequestBroker` injects.
 */
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  BrokerRaceBurstResult,
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
  BrokerWebsocketTurn,
  DnsInspectionResult,
  Grant,
  PublicAddress,
  RawHttpResponse,
  TlsInspectionResult,
  Transport as HttpWireTransport,
  WebsocketTransport,
} from './broker.ts'
import { websocketResultToExchange } from './wire-helpers.ts'

// ---------------------------------------------------------------------------------------------
// Protocols & per-exchange context
// ---------------------------------------------------------------------------------------------

export type Protocol = 'h1' | 'h2' | 'ws'

/** Every protocol the pipeline serves; a transport registry must cover each one exactly once. */
export const PROTOCOLS: readonly Protocol[] = Object.freeze(['h1', 'h2', 'ws'] as const)

/** Options the broker's HTTP wire transport (`Transport` in `./broker.ts`) accepts per hop. */
export type HttpWireOptions = NonNullable<Parameters<HttpWireTransport>[3]>
/** Options the broker's WebSocket wire transport accepts per probe. */
export type WebsocketWireOptions = Parameters<WebsocketTransport>[3]
/** Raw WebSocket wire outcome (pre-redaction frames + upgrade metadata). */
export type WebsocketWireResult = Awaited<ReturnType<WebsocketTransport>>

/** Protocol-tagged request input of one exchange. */
export type ExchangeRequest =
  | {
    readonly protocol: 'h1' | 'h2'
    readonly http: BrokerHttpRequest
    readonly grant: Grant
    /** Caller/run signal (before kill-switch binding). */
    readonly signal: AbortSignal
  }
  | {
    readonly protocol: 'ws'
    readonly websocket: BrokerWebsocketRequest
    readonly grant: Grant
    readonly signal: AbortSignal
  }

/** Per-hop wire request staged by the hop stages and consumed by the protocol `Transport`. */
export type WireRequest = WireRequestBase & (
  | {
    readonly protocol: 'h1'
    readonly options: HttpWireOptions
  }
  | {
    readonly protocol: 'h2'
    /** Full pinned set (the native HTTP/2 dialer pins every validated address). */
    readonly addresses: readonly PublicAddress[]
    readonly options: HttpWireOptions
    readonly allowLocalLab: boolean
    readonly timeoutMs: number
    readonly maxResponseBytes: number
  }
  | {
    readonly protocol: 'ws'
    readonly options: WebsocketWireOptions
    /** Multi-turn session plan (`wsSessionEnabled` + `turns`); `null` for the one-shot probe. */
    readonly session: { readonly turns: readonly BrokerWebsocketTurn[] } | null
  }
)

interface WireRequestBase {
  readonly url: URL
  readonly address: PublicAddress
  readonly deadline: AbortSignal
  /** Origin recorded in the `allowed` audit entry (H1/H2: hop origin; WS: admitted origin). */
  readonly auditOrigin: string
}

/** Normalized wire response of the current hop. */
export type WireResponse =
  | { readonly protocol: 'h1' | 'h2'; readonly raw: RawHttpResponse }
  | { readonly protocol: 'ws'; readonly raw: WebsocketWireResult }

/** Tracked per-hop state. `index` 0 is the initial request; n is the n-th followed redirect. */
export interface HopState {
  index: number
  /** Highest hop index the exchange may reach (H1: redirect limit; H2/WS: 0). */
  readonly limit: number
  /** Set by `redirect-follow` when another hop must run. */
  next: 'done' | 'redirect'
  /** Current hop target / method / pinned address (mirrored from the staged wire request). */
  url: URL | null
  method: string | null
  pinnedAddress: PublicAddress | null
  /** Origins dialed so far, in hop order. */
  readonly origins: string[]
  /** Staged wire request for the current hop (cleared when the next hop starts). */
  wire: WireRequest | null
  /** Concurrency / rate-limit lease of the current hop; released by `wire` on every exit path. */
  release: (() => void) | null
  readonly startedAt: number
}

/** Live kill-switch binding of one exchange (`kill-switch-scope`). */
export interface KillSwitchScope {
  /** Caller signal bound to the tenant kill switch; every later deadline derives from it. */
  readonly signal: AbortSignal
  readonly release: () => void
  /** False once released; errors raised after release are never translated. */
  active: boolean
}

/** Deterministic stage trace for observability and tests. */
export interface PipelineTrace {
  readonly executedExchangeInterceptors: string[]
  readonly executedHopInterceptors: string[]
  readonly executedProjectors: string[]
  readonly skipped: Array<{ name: string; protocol: Protocol; reason: string }>
  /** Set when a stage completed the exchange early (e.g. a re-auth retry produced the result). */
  shortCircuit: { by: string; reason: string } | null
  /** Typed-at-use extension bag for cross-stage coordination. */
  readonly bag: Map<string, unknown>
}

export type ExchangeStageName =
  | 'kill-switch-guard'
  | 'request-admission'
  | 'kill-switch-scope'
  | 'auth-mutation'
  | 'session-binding'
export type HopStageName =
  | 'hop-preflight'
  | 'dns-pin'
  | 'credential-injection'
  | 'csrf-binding'
  | 'rate-limit-lease'
  | 'wire'
  | 'response-capture'
  | 'session-refresh'
  | 'cookie-jar-capture'
  | 'redirect-follow'
export type ProjectorName = 'second-order-canary-scan' | 'redaction-projection' | 'websocket-exchange-normalization'
export type StageName = ExchangeStageName | HopStageName | ProjectorName

/** Stages whose logic lives in this SPI; every other stage is bound per exchange by the broker. */
export type IntrinsicStageName = 'kill-switch-guard' | 'kill-switch-scope' | 'wire' | 'websocket-exchange-normalization'
export type BoundStageName = Exclude<StageName, IntrinsicStageName>

export type StageHook = (ctx: ExchangeCtx) => void | Promise<void>

/** Broker-supplied stage implementations for one exchange. */
export interface ExchangeHooks {
  readonly stages: Readonly<Partial<Record<BoundStageName, StageHook>>>
  /** Wire-failure accounting (circuit breaker); runs before the wire error propagates unchanged. */
  readonly onWireError: ((ctx: ExchangeCtx, error: unknown) => void) | null
  /** Hop-limit overflow handler; must throw (the broker raises `BrokerDenied`). */
  readonly onHopLimit: ((ctx: ExchangeCtx) => never) | null
}

export interface ExchangeDeps {
  readonly killSwitch: GlobalKillSwitch
  readonly transports: TransportRegistry
}

/** Rich per-exchange pipeline context. */
export interface ExchangeCtx {
  readonly protocol: Protocol
  readonly request: ExchangeRequest
  readonly deps: ExchangeDeps
  readonly hooks: ExchangeHooks
  readonly hop: HopState
  killSwitch: KillSwitchScope | null
  response: WireResponse | null
  /** Projected exchange (H1/H2 directly; WS via `websocket-exchange-normalization`). */
  result: BrokerExchangeResult | null
  /** Projected WebSocket probe result (WS only). */
  websocketResult: BrokerWebsocketResult | null
  readonly meta: PipelineTrace
}

// ---------------------------------------------------------------------------------------------
// Stage / transport contracts
// ---------------------------------------------------------------------------------------------

interface StageDescriptor<N extends StageName> {
  readonly name: N
  readonly appliesTo: readonly Protocol[]
  /** Human-readable statement of what the stage does today (per protocol where they differ). */
  readonly summary: string
}

export interface HopInterceptor extends StageDescriptor<HopStageName> {
  run(ctx: ExchangeCtx): Promise<void> | void
}

export interface ExchangeInterceptor extends StageDescriptor<ExchangeStageName> {
  before?(ctx: ExchangeCtx): Promise<void> | void
  after?(ctx: ExchangeCtx): Promise<void> | void
  /** May throw a replacement error; otherwise the original error propagates unchanged. */
  onError?(ctx: ExchangeCtx, error: unknown): Promise<void> | void
  /** Runs on every exit path once `before` completed. */
  finalize?(ctx: ExchangeCtx): Promise<void> | void
}

export interface ExchangeProjector extends StageDescriptor<ProjectorName> {
  project(ctx: ExchangeCtx): Promise<void> | void
}

/** Protocol wire transport: sends `ctx.hop.wire` and stores the outcome in `ctx.response`. */
export interface Transport {
  readonly protocol: Protocol
  send(ctx: ExchangeCtx): Promise<void>
}

export type TransportRegistry = ReadonlyMap<Protocol, Transport>

/** Narrow port over the broker capabilities consumers rely on (`RequestBroker implements BrokerPort`). */
export interface BrokerPort {
  executeHttp(req: BrokerHttpRequest, grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult>
  /** Bounded R2-08 cleanup/restore request (the port exposes no concurrency-bypass option). */
  executeCleanupHttp(req: BrokerHttpRequest, grant: Grant, options?: { timeoutMs?: number }): Promise<BrokerExchangeResult>
  executeHttp2Exchange(req: BrokerHttpRequest, grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult>
  executeBatch(reqs: readonly BrokerHttpRequest[], grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult[]>
  executeRaceBurst(requests: readonly BrokerHttpRequest[], grant: Grant, signal: AbortSignal): Promise<BrokerRaceBurstResult>
  probeWebsocket(req: BrokerWebsocketRequest, grant: Grant, signal: AbortSignal): Promise<BrokerWebsocketResult>
  inspectDns(origin: string, grant: Grant, signal: AbortSignal): Promise<DnsInspectionResult>
  inspectTls(origin: string, grant: Grant, signal: AbortSignal): Promise<TlsInspectionResult>
  disposeRun(runId: string): void
}

// ---------------------------------------------------------------------------------------------
// Kill-switch scope policy (intrinsic stages)
// ---------------------------------------------------------------------------------------------

export interface KillSwitchScopePolicy {
  /** On error, re-assert the tenant kill switch when it is active (H1/H2 `withKillSwitch` semantics). */
  readonly reassertWhenActive: boolean
  /** Release the binding as soon as the wire call succeeds (WS); otherwise at exchange end. */
  readonly releaseAfterWire: boolean
}

/** Today's per-protocol kill-switch scope semantics, frozen. */
export const KILL_SWITCH_SCOPE_POLICY: Readonly<Record<Protocol, KillSwitchScopePolicy>> = Object.freeze({
  h1: Object.freeze({ reassertWhenActive: true, releaseAfterWire: false }),
  h2: Object.freeze({ reassertWhenActive: true, releaseAfterWire: false }),
  ws: Object.freeze({ reassertWhenActive: false, releaseAfterWire: true }),
})

function tenantOf(ctx: ExchangeCtx): string | null {
  return ctx.request.grant.tenantId ?? null
}

/** Release the exchange's kill-switch binding (idempotent). */
export function closeKillSwitchScope(ctx: ExchangeCtx): void {
  const scope = ctx.killSwitch
  if (!scope || !scope.active) return
  scope.active = false
  scope.release()
}

/** Run a bound stage hook; `./pipeline.ts` has already verified that the hook exists. */
function bound(name: BoundStageName): (ctx: ExchangeCtx) => void | Promise<void> {
  return ctx => {
    const hook = ctx.hooks.stages[name]
    if (!hook) throw new Error(`transport pipeline: stage "${name}" has no hook for protocol ${ctx.protocol}`)
    return hook(ctx)
  }
}

// ---------------------------------------------------------------------------------------------
// Declarative pipeline tables (frozen)
// ---------------------------------------------------------------------------------------------

export const EXCHANGE_PIPELINE: readonly ExchangeInterceptor[] = Object.freeze([
  Object.freeze<ExchangeInterceptor>({
    name: 'kill-switch-guard',
    appliesTo: Object.freeze(['h1', 'h2'] as const),
    summary: 'Fail fast on a tripped tenant kill switch before admission (WS checks when the scope binds).',
    before: ctx => ctx.deps.killSwitch.assertAllowed(tenantOf(ctx)),
  }),
  Object.freeze<ExchangeInterceptor>({
    name: 'request-admission',
    appliesTo: Object.freeze(['h1', 'h2', 'ws'] as const),
    summary: 'Grant + RequestAdmissionEngine scope/approval/denylist admission (H1/H2 prepare the request, ' +
      'reusing a batch/race/re-auth pre-admission; WS also validates subprotocols/Origin and resolves vault headers).',
    before: bound('request-admission'),
  }),
  Object.freeze<ExchangeInterceptor>({
    name: 'kill-switch-scope',
    appliesTo: Object.freeze(['h1', 'h2', 'ws'] as const),
    summary: 'Bind the caller signal to the tenant kill switch; translate errors raised while bound into the trip ' +
      'reason (H1/H2 also re-assert an active switch); release at exchange end (WS: right after the wire call).',
    before: ctx => {
      const bound = ctx.deps.killSwitch.bindSignal(ctx.request.signal, tenantOf(ctx))
      ctx.killSwitch = { signal: bound.signal, release: bound.release, active: true }
    },
    onError: ctx => {
      const scope = ctx.killSwitch
      if (!scope) return
      const policy = KILL_SWITCH_SCOPE_POLICY[ctx.protocol]
      if (!scope.active && policy.releaseAfterWire) return
      if (scope.signal.aborted && scope.signal.reason instanceof KillSwitchTrippedError) {
        throw scope.signal.reason
      }
      if (policy.reassertWhenActive && ctx.deps.killSwitch.isActive(tenantOf(ctx))) {
        ctx.deps.killSwitch.assertAllowed(tenantOf(ctx))
      }
    },
    finalize: closeKillSwitchScope,
  }),
  Object.freeze<ExchangeInterceptor>({
    name: 'auth-mutation',
    appliesTo: Object.freeze(['h1', 'h2'] as const),
    summary: 'Apply a requested JWT/cookie auth mutation to the prepared request (no WS equivalent).',
    before: bound('auth-mutation'),
  }),
  Object.freeze<ExchangeInterceptor>({
    name: 'session-binding',
    appliesTo: Object.freeze(['h1', 'h2'] as const),
    summary: 'Resolve effective persona headers (vault / isolated session), bind the session jar, start the ' +
      'request deadline (WS has no jar; its vault headers resolve during admission).',
    before: bound('session-binding'),
  }),
])

export const HOP_PIPELINE: readonly HopInterceptor[] = Object.freeze([
  Object.freeze<HopInterceptor>({
    name: 'hop-preflight',
    appliesTo: Object.freeze(['h1', 'h2'] as const),
    summary: 'Re-check kill switch + deadline (H1 also re-admits every hop through the scope engine and strips ' +
      'persona credentials on cross-origin hops; WS is single-hop and checks inside the wire stage).',
    run: bound('hop-preflight'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'dns-pin',
    appliesTo: Object.freeze(['h1', 'h2', 'ws'] as const),
    summary: 'Resolve + SSRF-check target addresses and pin them (H1 reuses race-burst pre-resolution on hop 0 and re-checks scope).',
    run: bound('dns-pin'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'credential-injection',
    appliesTo: Object.freeze(['h1', 'h2', 'ws'] as const),
    summary: 'Build outbound headers: vault/persona credentials, jar+vault cookie merge with session-sharing denial ' +
      '(H1/H2), H2 hop-by-hop stripping + header profile, WS persona headers on the upgrade request.',
    run: bound('credential-injection'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'csrf-binding',
    appliesTo: Object.freeze(['h1'] as const),
    summary: 'Same-origin automatic CSRF token binding (header + form/JSON/multipart field) and wire-credential provenance.',
    run: bound('csrf-binding'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'rate-limit-lease',
    appliesTo: Object.freeze(['h1', 'h2', 'ws'] as const),
    summary: 'Acquire the per-origin / per-route / aggregate concurrency + RPS lease (circuit-breaker gated) and stage the wire request.',
    run: bound('rate-limit-lease'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'wire',
    appliesTo: Object.freeze(['h1', 'h2', 'ws'] as const),
    summary: 'Dispatch the staged wire request to the registered protocol Transport; record transport failures ' +
      '(H1/H2) and release the lease on every exit path.',
    run: async ctx => {
      const wire = ctx.hop.wire
      if (!wire || wire.protocol !== ctx.protocol) {
        throw new Error(`transport pipeline: no ${ctx.protocol} wire request staged for hop ${ctx.hop.index}`)
      }
      const transport = ctx.deps.transports.get(ctx.protocol)
      if (!transport) throw new Error(`transport pipeline: no transport registered for ${ctx.protocol}`)
      ctx.hop.url = wire.url
      ctx.hop.pinnedAddress = wire.address
      ctx.hop.origins.push(wire.url.origin)
      try {
        await transport.send(ctx)
      } catch (err) {
        ctx.hooks.onWireError?.(ctx, err)
        throw err
      } finally {
        const release = ctx.hop.release
        ctx.hop.release = null
        release?.()
      }
      if (KILL_SWITCH_SCOPE_POLICY[ctx.protocol].releaseAfterWire) closeKillSwitchScope(ctx)
    },
  }),
  Object.freeze<HopInterceptor>({
    name: 'response-capture',
    appliesTo: Object.freeze(['h1', 'h2', 'ws'] as const),
    summary: 'Re-check kill switch/scope (H1/H2), audit `observed`, feed status into the origin/route circuit breakers ' +
      '(WS only when an upgrade status exists), build the public observation.',
    run: bound('response-capture'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'session-refresh',
    appliesTo: Object.freeze(['h1', 'h2'] as const),
    summary: 'Session-expiry auto re-auth: re-mint persona credentials once and retry the exchange (short-circuits).',
    run: bound('session-refresh'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'cookie-jar-capture',
    appliesTo: Object.freeze(['h1', 'h2'] as const),
    summary: 'Store Set-Cookie / CSRF tokens in the isolated session jar and collect retired/transient secrets.',
    run: bound('cookie-jar-capture'),
  }),
  Object.freeze<HopInterceptor>({
    name: 'redirect-follow',
    appliesTo: Object.freeze(['h1'] as const),
    summary: 'Follow 3xx within the redirect limit: local-lab containment, 301-303 method downgrade, 307/308 ' +
      'exact-target re-authorization, cross-origin header stripping.',
    run: bound('redirect-follow'),
  }),
])

export const PROJECTORS: readonly ExchangeProjector[] = Object.freeze([
  Object.freeze<ExchangeProjector>({
    name: 'second-order-canary-scan',
    appliesTo: Object.freeze(['h1', 'h2'] as const),
    summary: 'Scan the final pre-redaction body for second-order canary markers (run-scoped storage).',
    project: bound('second-order-canary-scan'),
  }),
  Object.freeze<ExchangeProjector>({
    name: 'redaction-projection',
    appliesTo: Object.freeze(['h1', 'h2', 'ws'] as const),
    summary: 'Redact secrets and project the result: ephemeral-token capture, raw-response host hook, secret matches, ' +
      'body hash, wire-credential provenance (H1/H2); redacted frames + upgrade headers (WS).',
    project: bound('redaction-projection'),
  }),
  Object.freeze<ExchangeProjector>({
    name: 'websocket-exchange-normalization',
    appliesTo: Object.freeze(['ws'] as const),
    summary: 'Normalize the redacted WebSocket probe result into a `WS` BrokerExchangeResult.',
    project: ctx => {
      if (!ctx.websocketResult) throw new Error('transport pipeline: websocket result missing before normalization')
      ctx.result = websocketResultToExchange(ctx.websocketResult)
    },
  }),
])

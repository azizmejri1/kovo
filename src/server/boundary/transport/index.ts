/**
 * Public surface of `boundary/transport` (Wave 2 W2-A): the request broker, its HTTP/WS wire
 * transport, request admission + approval judge, canary broker, brokered worker transport, and the
 * Section 3.2 transport SPI / pipeline / protocol transports.
 *
 * The SPI's protocol `Transport` interface is exported as `ProtocolTransport` so it never collides
 * with the broker's legacy `Transport` wire-function type (unchanged for backward compatibility).
 */
export * from './broker.ts'
export * from './transport.ts'
export * from './request-admission.ts'
export * from './approval-judge.ts'
export * from './canary-broker.ts'
export * from './exec-brokered-transport.ts'
export * from './pipeline.ts'
export * from './wire-helpers.ts'
export * from './transports/h1.ts'
export * from './transports/h2.ts'
export * from './transports/ws.ts'
export {
  closeKillSwitchScope,
  EXCHANGE_PIPELINE,
  HOP_PIPELINE,
  KILL_SWITCH_SCOPE_POLICY,
  PROJECTORS,
  PROTOCOLS,
} from './spi.ts'
export type {
  BoundStageName,
  BrokerPort,
  ExchangeCtx,
  ExchangeDeps,
  ExchangeHooks,
  ExchangeInterceptor,
  ExchangeProjector,
  ExchangeRequest,
  ExchangeStageName,
  HopInterceptor,
  HopStageName,
  HopState,
  HttpWireOptions,
  IntrinsicStageName,
  KillSwitchScope,
  KillSwitchScopePolicy,
  PipelineTrace,
  ProjectorName,
  Protocol,
  StageHook,
  StageName,
  Transport as ProtocolTransport,
  TransportRegistry,
  WebsocketWireOptions,
  WebsocketWireResult,
  WireRequest,
  WireResponse,
} from './spi.ts'

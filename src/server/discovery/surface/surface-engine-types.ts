import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import type { HttpMethod } from '../../../domain.ts'
import type { StopReason, SurfaceParamLocation } from '../../probes/context.ts'
import type { ProbeRunner } from './surface-engine-runner.ts'

export type SurfaceWordlistName =
  | 'api-routes'
  | 'nextjs-routes'
  | 'graphql-endpoints'
  | 'swagger-openapi'
  | 'well-known'
  | 'debug-actuator'
  | 'backup-config'

export interface SurfaceCalibration {
  ok: boolean
  statuses: number[]
  minBytes: number
  maxBytes: number
  shas: string[]
  bodies: string[]
  redirectPattern: string | null
  spaCatchall: boolean
  signature: string
  paths: string[]
}

export type Classification =
  | 'exists'
  | 'protected'
  | 'redirect'
  | 'method_not_allowed'
  | 'client_error'
  | 'server_error'

export interface ProbeSurfaceRequest {
  origin: string
  mode: 'paths' | 'params' | 'methods'
  wordlists?: SurfaceWordlistName[]
  paths?: string[]
  basePath?: string
  params?: string[]
  paramLocation?: SurfaceParamLocation
  batchSize?: number
  methods?: HttpMethod[]
  persona?: string
  session?: string
  maxRequests?: number
  timeoutMs?: number
  onExchange?: (exchange: BrokerExchangeResult) => string | void
}

export interface SurfaceAnomaly {
  kind: 'path' | 'param' | 'method'
  path: string
  method: string
  status: number
  classification:
    | Classification
    | 'reflected_param'
    | 'param_effect'
    | 'method_accepted'
    | 'allow_header'
  param?: string
  mediaType?: string
  bodyBytes?: number
  allow?: string
  approvalRequired?: boolean
  reasons: string[]
  bodyPreview?: string
  exchangeId?: string
}

export interface SurfaceTruncationRecord {
  category: string
  cap: number
  observed: number
  dropped: number
}

export interface ProbeSurfaceResult {
  mode: ProbeSurfaceRequest['mode']
  origin: string
  requestsSent: number
  maxRequests: number
  candidates: number
  suppressedAsBaseline: number
  suppressedNotFound: number
  deniedRequests: number
  anomalies: SurfaceAnomaly[]
  calibration: SurfaceCalibration | null
  baselineSignature: string
  stoppedReason: StopReason | null
  exchangeIds: string[]
  notes: string[]
  /** Structured truncation telemetry whenever a finite discovery cap is reached. */
  truncations?: SurfaceTruncationRecord[]
  durationMs: number
}

/** Mutable counters a surface probe mode fills in; read back by probeSurface after the mode ends. */
export interface SurfaceModeTally {
  candidates: number
  suppressedAsBaseline: number
  suppressedNotFound: number
  calibration: SurfaceCalibration | null
  baselineSignature: string
}

/** Shared per-call state handed to each probe_surface mode. */
export interface SurfaceModeContext {
  req: ProbeSurfaceRequest
  origin: string
  max: number
  runner: ProbeRunner
  anomalies: SurfaceAnomaly[]
  notes: string[]
  recordTruncation: (category: string, cap: number, observed: number) => void
  tally: SurfaceModeTally
}

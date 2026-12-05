/**
 * Trace-proof compiler shared types: the public trace/result shapes (re-exported by the facade) and the
 * internal binding-plan records shared across the compiler sub-modules.
 * Split verbatim out of `src/server/trace-proof-compiler.ts` (the public facade).
 */
import type { UniqueFreshRegistry } from '../script/trace-proof-unique-fresh.ts'

export interface RecordedRequestExchange {
  exchangeId: string
  origin: string
  method: string
  pathAndQuery: string
  persona?: string
  requestHeaders?: Record<string, string>
  requestBody?: string
  requestJson?: unknown
  followRedirects?: boolean
  status: number
  mediaType?: string
  responseHeaders?: Record<string, string>
  setCookies?: string[]
  responseBody?: string
  responseJson?: unknown
  timestampMs: number
}
export interface ExploitTraceSubmission {
  title: string
  vulnClass: string
  oracleFamily?: string
  exchangeIds: string[]
  terminalExchangeId?: string
  controlExchangeId?: string
  readbackExchangeId?: string
  reproNotes?: string
  attackerPersona?: string
  /** Audit #8 D1: victim-provisioning hops (owner persona's 2xx create preceding a different attacker's terminal), replayed `role:'setup'` as the owner. */
  ownerSetupExchangeIds?: string[]
}
export interface CompiledTraceResult {
  ok: boolean
  script?: string
  chainId: string
  terminalVulnClass: string
  inferredBindings: Array<{
    fromStep: number
    toStep: number
    kind: 'seal' | 'var'
    selector: string
    target: string
  }>
  controlSynthesized: boolean
  warnings: string[]
  uncompilableReasons: string[]
}
type BindingRecord = CompiledTraceResult['inferredBindings'][number]
type SourceKind = 'jsonPath' | 'setCookie' | 'locationQuery' | 'header' | 'jsonUrlQuery'
export type SealKind =
  | 'bearer_token'
  | 'api_token'
  | 'cookie'
  | 'header_secret'
  | 'signed_url'
  | 'generic_secret'
export interface ExtractedSource {
  stepIdx: number
  kind: SourceKind
  selector: string
  value: string
  jsAccess?: string
  cookieName?: string
  headerName?: string
  paramName?: string
  fromHash?: boolean
  isSecretKey?: boolean
  isIdKey?: boolean
  isUrlKey?: boolean
}
export interface SealSpec {
  varName: string
  slot: string
  source: ExtractedSource
  kind: SealKind
  defaultHeaderName?: string
  defaultCookieName?: string
}
export interface VarSpec {
  varName: string
  source: ExtractedSource
}
export interface PrimaryCapSpec {
  capVar: string
  target: 'bearer' | 'header' | 'cookie' | 'url'
  headerName?: string
  cookieName?: string
  queryParam?: string
}
export type CompiledEdge =
  | {
      kind: 'value_binding'
      fromStepIdx: number
      toStepIdx: number
      capVar?: string
      digestVar?: string
    }
  | { kind: 'state_transition_binding'; fromStepIdx: number; toStepIdx: number; entityExpr: string }
export interface StepPlan {
  exchange: RecordedRequestExchange
  stepNumber: number
  hopId: string
  seals: SealSpec[]
  vars: VarSpec[]
  freshIds: VarSpec[]
  primaryCapability?: PrimaryCapSpec
  signedUrlCapVar?: string
  entityIdExpr?: string
  omitPersona: boolean
  forceNoFollowRedirects: boolean
  pathExpr: string
  deltaPath: string
  headersExpr?: string
  bodyExpr?: string
  usesDynamicUrlOrBody: boolean
  dynamicDepSteps: Set<number>
  boundVars: Set<string>
  collectionFreshVars: Set<string>
  hasSealedUrlOrBodyDep: boolean
}
export interface CollectionArrayMatch {
  readonly arrayJsPath: string
  readonly idKey: string
  readonly statusKey?: string
  readonly itemCount?: number
}
export interface CollectionFreshIdPlan {
  varName: string
  candsVarName: string
  origId: string
  origin: string
  collectionPath: string
  listEx?: RecordedRequestExchange
  listStepIdx?: number
  listMatch?: CollectionArrayMatch
  listPlan?: StepPlan
  postCreatorEx?: RecordedRequestExchange
  postCreatorPlan?: StepPlan
  afterStepIdx: number
  firstConsumerStepIdx: number
  used: boolean
}
export interface BindingState {
  plans: StepPlan[]
  allowedSet: ReadonlySet<string> | undefined
  blocked: ReadonlySet<string>
  warnings: string[]
  inferredBindings: BindingRecord[]
  sealMap: Map<string, SealSpec>
  varMap: Map<string, VarSpec>
  freshIdMap: Map<string, VarSpec>
  valueIndex: Map<string, ExtractedSource>
  shortValueIndex: Map<string, ExtractedSource>
  freshIdIndex: Map<string, ExtractedSource>
  sealedValues: Map<string, number>
  collectionFreshList: CollectionFreshIdPlan[]
  collectionFreshByOrigId: Map<string, CollectionFreshIdPlan>
  edges: CompiledEdge[]
  edgeKeys: Map<string, number>
  needsSha256: boolean
  sealN: number
  varN: number
  freshIdN: number
  uniqueFresh: UniqueFreshRegistry
}
export interface CrossOwnerCompileCtx {
  readonly allow: boolean
  readonly vulnClass: string
  readonly oracleFamily?: string
  readonly targetTenant?: string | null
}

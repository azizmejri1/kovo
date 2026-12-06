import type { Phase0Host } from '../phase0-recon.ts'
import type { NextServerActionLedger } from '../../nextjs-server-actions.ts'
import type {
  RuntimeGraphqlCatalog,
  RuntimeGraphqlField,
  RuntimeOpenApiOperation,
  RuntimeSpaRoute,
} from '../../../invariant-synthesizer.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { ProgramGraph } from '../../graph/program-graph.ts'
import type { SiblingVerbOriginSnapshot } from '../phase0-sibling-verbs.ts'
import type {
  EdgeProtectedOriginRecord,
  EdgeProtectionVendor,
  Phase0ReconParams,
  Phase0ReconResult,
  Phase0TruncationRecord,
  RepoStaticExtractionSummary,
} from './types.ts'
import type { PagedReadMetric } from './surface-catalog.ts'
import type { CodeSliceHypothesis, Phase0CodeSliceSummary } from './route-ranking.ts'
import type { ParamDiscoverySummary, SoftNotFoundCalibration } from './param-provenance.ts'
import type { EndpointRow, Store } from '../../../store.ts'
import type { EndpointSource, ParamLocation } from '../../../../domain.ts'
import type { ResponseSignalEdgeKind } from '../../../resource-harvest.ts'
import type { BrokerExchangeResult } from '../../../boundary/transport/broker.ts'
import type { RouteMapParamBinding } from './js-harvest.ts'

export type Phase0StageId =
  | 'static_ast'
  | 'host_fingerprint'
  | 'crawl_state_graph'
  | 'api_templates'
  | 'auth_privileged'
  | 'param_discovery'

export interface Phase0RunCtx {
  params: Phase0ReconParams
  host: Phase0Host
  storage: Phase0ReconParams['storage']
  runId: Phase0ReconParams['runId']
  scopeRevision: Phase0ReconParams['scopeRevision']
  tier: Phase0ReconParams['tier']
  broker: Phase0ReconParams['broker']
  grant: Phase0ReconParams['grant']
  signal: Phase0ReconParams['signal']
  normalizedOrigins: string[]
  nextActionLedger: NextServerActionLedger
  /** origin -> GraphQL transport mounts declared by static `<mount>#gql:<kind>:<field>` operation routes. */
  staticGraphqlMounts: Map<string, Set<string>>
  perOriginCap: number
  navOverflow: number
  prepassCeiling: number
  prepassBlocked: number
  requestTimeoutMs: number
  requestsUsed: number
  endpointsDiscovered: number
  paramsDiscovered: number
  stoppedReason: string | null
  routeMapEndpoints: number
  jsRouterRoutes: number
  navigationRequests: number
  navigationEndpoints: number
  authRequests: number
  soft404Rejected: number
  paramSensitivity: { checked: number; passed: number; dropped: number }
  visibleToPersonasUnion: Map<string, Set<string>>
  privilegedSurface: Array<{
    method: string
    pathTemplate: string
    personas: string[]
    reason: string
  }>
  frameworksDetected: Set<string>
  techFingerprint: Set<string>
  dynamicPaths: Set<string>
  dynamicParams: Set<string>
  apqReadOnlyHashes: Set<string>
  runtimeOpenApiMap: Map<string, RuntimeOpenApiOperation>
  runtimeSpaMap: Map<string, RuntimeSpaRoute>
  runtimeGraphqlMap: Map<
    string,
    { endpoint: string; serviceOrigin: string; fields: Map<string, RuntimeGraphqlField> }
  >
  mergeRuntimeOpenApiOp: (op: RuntimeOpenApiOperation) => void
  mergeRuntimeSpaRoute: (route: RuntimeSpaRoute) => void
  mergeRuntimeGraphqlCatalog: (catalog: RuntimeGraphqlCatalog) => void
  readPagedMetrics: PagedReadMetric[]
  skippedDeadHosts: Array<{ origin: string; reason: string; requestsUsed: number }>
  edgeProtectedOrigins: EdgeProtectedOriginRecord[]
  skippedBrowserNonHtml: number
  staticSnapshot: StaticWorkspaceSnapshot | undefined
  truncations: Phase0TruncationRecord[]
  noteTruncation: (category: string, cap: number, observed: number, origin?: string) => void
  emitPhase0Stage: (
    stage: Phase0StageId,
    label: string,
    opts?: {
      origin?: string
      hostsDone?: number
      hostsTotal?: number
      force?: boolean
      skippedDeadHost?: boolean
      deadHostReason?: string
    },
  ) => void
  repoStaticExtraction: RepoStaticExtractionSummary | undefined
  phase0ProgramGraph: ProgramGraph | undefined
  codeToRuntimeHypotheses: CodeSliceHypothesis[] | undefined
  codeSlices: Phase0CodeSliceSummary
  probePlan: Phase0ReconResult['probePlan']
  declaredSurface: Phase0ReconResult['declaredSurface']
  siblingEndpoints: number
  methodHints: number
  siblingDerivationEnabled: boolean
  siblingDerivationSuppressed: 'declared_surface' | undefined
  hostsTotal: number
  originConcurrency: number
  browserSemaphore: {
    readonly active: number
    withPermit<T>(fn: () => Promise<T>, signal?: AbortSignal): Promise<T>
  }
  hostsDone: number
  hostsStarted: number
  siblingVerbOrigins: Map<string, SiblingVerbOriginSnapshot>
  visibleToPersonas: Record<string, string[]>
  paramDiscovery: ParamDiscoverySummary
  runtimeSpaRoutes: RuntimeSpaRoute[]
  runtimeGraphqlCatalogs: RuntimeGraphqlCatalog[]
  runtimeOpenApiOperations: RuntimeOpenApiOperation[]
}

/** A stage's dedicated per-origin request lane (`ceiling` from `run-safety-budgets.ts`; `used` counts its requests). */
export interface Phase0RequestLane {
  readonly ceiling: number
  used: number
}

export interface Phase0OriginCtx {
  origin: string
  originIndex: number
  originUsed: number
  consecutiveDeadResponses: number
  healthyResponses: number
  htmlResponsesObserved: number
  deadHostReason: string | null
  edgeWallDistinctPaths: Set<string>
  edgeWallMatch: {
    vendor: EdgeProtectionVendor
    reason: string
    status: number
    evidence: string[]
  } | null
  nonEdgeWallResponses: number
  edgeProtectedRecord: EdgeProtectedOriginRecord | null
  originNavigationRequests: number
  probedPaths: Set<string>
  jsQueue: string[]
  jsCursor: { i: number }
  jsPageByScript: Map<string, string>
  discoveredCandidatePaths: string[]
  discoveredTemplates: string[]
  idsByCollection: Map<string, string[]>
  jsonDocCandidates: string[]
  navSeeds: Array<{ path: string; depth: number }>
  writeOnlyPaths: Set<string>
  protectedPaths: Set<string>
  configBindings: Map<string, RouteMapParamBinding[]>
  paramEvidence: Map<string, { fields: Set<string>; redirectQuery: Set<string> }>
  evidenceFor: (template: string) => { fields: Set<string>; redirectQuery: Set<string> }
  observedFieldAttachments: number
  originHalted: boolean
  rejectedPersonas: Set<string>
  softCalibration: SoftNotFoundCalibration | null
  protectedPathsObserved: number
  jsonDocsObserved: number
  candidatePathsObserved: number
  templatesObserved: number
  jsQueueObserved: number
  jsRoutesObserved: number
  jsReqParamsObserved: number
  jsRouteTableObserved: number
  trpcProcsObserved: number
  MAX_PROTECTED_PATHS: number
  MAX_JSON_DOCS: number
  MAX_CANDIDATE_PATHS: number
  MAX_DISCOVERED_TEMPLATES: number
  MAX_JS_QUEUE: number
  MAX_JS_CHUNKS_FETCH: number
  MAX_JS_ROUTES_PER_CHUNK: number
  MAX_JS_REQ_PARAMS_PER_CHUNK: number
  MAX_JS_ROUTE_TABLE_PER_CHUNK: number
  MAX_TRPC_PROCS_PER_CHUNK: number
  readPaged: (phase: string, countUsed?: (rows: EndpointRow[]) => number) => EndpointRow[]
  recordEndpoint: (
    method: string,
    rawPath: string,
    source: EndpointSource,
    extra?: {
      framework?: string | null
      riskScore?: number
      authRequirement?: string | null
      targetOrigin?: string
    },
  ) => ReturnType<Store['upsertEndpoint']>
  personaForOrigin: (handle: string | undefined) => string | undefined
  orderedOriginPersonas: string[]
  lowPrivOriginPersonas: string[]
  nextUsablePersona: () => string | undefined
  isPersonaWideAuthInvalidation: (message: string) => boolean
  discoveryPersona: string | undefined
  harvestRedirectHop: (hopOrigin: string, targetUrl: URL) => void
  producerResponseSignals: Map<
    string,
    { method: string; template: string; signals: Map<string, ResponseSignalEdgeKind> }
  >
  noteDiscoveryResponse: (ex: BrokerExchangeResult) => void
  safeGet: (
    pathAndQuery: string,
    opts?: {
      method?: 'GET' | 'POST'
      body?: string
      headers?: Record<string, string>
      persona?: string
      anonymous?: boolean
      followRedirects?: boolean
      exceedCap?: boolean
      lane?: Phase0RequestLane
    },
  ) => Promise<BrokerExchangeResult | null>
  phase0Visibility: Map<string, Set<string>>
  pairedRoleKeys: Set<string>
  tagVisibility: (method: string, rawPath: string, who: string) => void
  recordParams: (
    endpointId: string,
    paramList: readonly { name: string; location: ParamLocation }[],
    source: string,
  ) => number
  queueJsonDoc: (cleanPath: string) => void
  queueDiscoveredRoute: (method: string, rawPath: string) => void
  queueJsChunk: (specifier: string, fromPath?: string) => void
  queuePageAssets: (scripts: readonly string[], body: string, page: string) => void
  softNotFoundResponse: (ex: BrokerExchangeResult) => boolean
  jsReserve: number
  seedBudget: number
  shortCircuitIfDeadHost: () => boolean
  processRootSurface: (
    status: number,
    mediaType: string,
    respHeaders: Record<string, string>,
    body: string,
    fromRecovery: boolean,
  ) => Promise<void>
  maxJsChunks: number
  jsFetched: number
  jsLateLane: boolean
  drainJs: () => Promise<void>
  parentProbes: string[]
  recordSiblingSurface: (rawCollection: string, sampleId?: string) => Promise<number>
  recordLocationSibling: (requestPath: string, ex: BrokerExchangeResult) => Promise<void>
  probeDiscovered: (candidate: string) => Promise<void>
  navVisited: Set<string>
  navQueue: { path: string; depth: number }[]
  navGetTemplates: string[]
  navCap: number
  navOriginCap: number
  attachObservedFields: (baseTemplate: string, body: string) => void
}

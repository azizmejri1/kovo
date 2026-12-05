import type { BrokerExchangeResult, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { Store } from '../../store.ts'

export interface SiblingVerbEndpointInput {
  origin: string
  method?: string
  /** Concrete path (e.g. `/api/items/123/action`) or templated path (e.g. `/api/items/:id/action`). */
  path: string
}

export interface SiblingVerbOriginIds {
  [collectionPath: string]: readonly string[]
}

export interface ExtractSiblingVerbOptions {
  /** Already-discovered endpoints across all approved origins. */
  endpoints: readonly SiblingVerbEndpointInput[]
  /**
   * Optional concrete paths observed during crawling/navigation/probing (per origin),
   * used to recover concrete IDs when stored endpoints were already normalized to `:id`.
   */
  observedConcretePathsByOrigin?:
    | ReadonlyMap<string, Iterable<string>>
    | Readonly<Record<string, readonly string[]>>
  /**
   * Optional concrete IDs harvested from JSON collection responses, keyed by origin -> collectionPath -> ids.
   */
  idsByOrigin?:
    | ReadonlyMap<string, ReadonlyMap<string, readonly string[]>>
    | Readonly<Record<string, SiblingVerbOriginIds>>
  /** Optional allowlist of approved origins; endpoints/origins outside it are ignored. */
  approvedOrigins?: readonly string[]
  /** Maximum candidates generated per origin (default 24). */
  maxCandidatesPerOrigin?: number
  /** Maximum total candidates generated across all origins (default 48). */
  maxTotalCandidates?: number
}

export interface SiblingVerbCandidate {
  origin: string
  /** API prefix preceding the resource segment (e.g. `/v1`, `/api`, or `''`). */
  prefix: string
  /** Target sibling resource segment (e.g. `widgets`). */
  resource: string
  /** Concrete harvested ID substituted into the candidate path (e.g. `456`). */
  concreteId: string
  /** Target-derived verb segment observed on another resource family (e.g. `action`). */
  verb: string
  /** Concrete request path to probe (e.g. `/api/widgets/456/action`). */
  concretePath: string
  /** Normalized route template to register if discovered (e.g. `/api/widgets/:id/action`). */
  templatePath: string
  /** Whether the verb was observed on the same origin or a sibling origin sharing `prefix`. */
  sourceScope: 'same_origin' | 'sibling_origin'
  /** HTTP methods observed on the source route(s) that contributed this verb (uppercase). */
  observedMethods: string[]
}

export interface SiblingVerbOriginState {
  requestsUsed: number
  perOriginCap: number
  halted?: boolean
  isSoftNotFound?: (ex: BrokerExchangeResult) => boolean
  persona?: string
}

export interface SiblingVerbOriginSnapshot extends SiblingVerbOriginState {
  idsByCollection: ReadonlyMap<string, readonly string[]>
  observedConcretePaths: readonly string[]
  probedKeys?: ReadonlySet<string>
}

export interface ProbeSiblingVerbParams {
  storage: Store
  runId: string
  scopeRevision: number
  broker: RequestBroker
  grant: Grant
  signal: AbortSignal
  candidates: readonly SiblingVerbCandidate[]
  /** Approved candidate personas; prober strictly selects a low-privilege persona (NEVER elevated/admin). */
  personas?: readonly string[]
  originStates?:
    | ReadonlyMap<string, SiblingVerbOriginState>
    | Readonly<Record<string, SiblingVerbOriginState>>
  defaultOriginBudget?: number
  maxTotalRequests?: number
  requestTimeoutMs?: number
  assignmentId?: string
  onExchange?: (ex: BrokerExchangeResult) => string | void
}

export interface DiscoveredSiblingVerbEndpoint {
  origin: string
  method: string
  pathTemplate: string
  concretePath: string
  status: number
  discoveredVia:
    | 'options_allow'
    | 'options_status'
    | 'get_allow'
    | 'get_405_inferred'
    | 'get_status'
  endpointId: string
}

export interface ProbeSiblingVerbResult {
  candidatesConsidered: number
  candidatesProbed: number
  requestsSent: number
  endpointsDiscovered: number
  paramsDiscovered: number
  skippedOutOfScope: number
  skippedBudget: number
  soft404Rejected: number
  discovered: DiscoveredSiblingVerbEndpoint[]
}

export interface Phase0SiblingVerbPassParams {
  storage: Store
  runId: string
  scopeRevision: number
  broker: RequestBroker
  grant: Grant
  signal: AbortSignal
  approvedOrigins: readonly string[]
  personas?: readonly string[]
  originSnapshots: ReadonlyMap<string, SiblingVerbOriginSnapshot>
  requestTimeoutMs?: number
  assignmentId?: string
  onExchange?: (ex: BrokerExchangeResult) => string | void
}

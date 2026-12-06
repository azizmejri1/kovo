import type { Store } from '../../../store.ts'
import type { CapabilityTier, CodeLocation, ParamLocation } from '../../../../domain.ts'
import type { CapturedWireVaultPort } from '../../../core/ports/run-graph.ts'
import type {
  BrokerExchangeResult,
  Grant,
  RequestBroker,
} from '../../../boundary/transport/broker.ts'
import type { ScopedBrowser } from '../../../boundary/browser/scoped-browser.ts'
import type { CanaryBroker } from '../../../boundary/transport/canary-broker.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type {
  RuntimeGraphqlCatalog,
  RuntimeOpenApiOperation,
  RuntimeSpaRoute,
} from '../../../invariant-synthesizer.ts'
import type { NextServerActionHint } from '../../nextjs-server-actions.ts'
import type { Phase0DiscoverySpiSummary, Phase0SurfacePersisted } from '../index.ts'
import type { ParamDiscoverySummary } from './param-provenance.ts'
import type { CodeSliceHypothesis, Phase0CodeSliceSummary } from './route-ranking.ts'
import type { ServiceOriginMapping } from '../../graph/program-graph.ts'
import type { PagedReadMetric } from './surface-catalog.ts'

export interface Phase0ReconParams {
  storage: Store
  runId: string
  scopeRevision: number
  tier: CapabilityTier
  origins: readonly string[]
  budgetRequests?: number
  reposDir?: string
  personas?: readonly string[]
  broker: RequestBroker
  browser?: ScopedBrowser
  canaryBroker?: CanaryBroker
  /** C24 Pass 1: run's Plane-1 lossless wire capture store (populated live by WireTap + AutorizeHarvester). */
  capturedWireVault?: CapturedWireVaultPort
  grant: Grant
  signal: AbortSignal
  assignmentId?: string
  onExchange?: (ex: BrokerExchangeResult) => string | void
  /** Passive CDN/static origins for browser asset hydration (never actively probed). */
  assetOrigins?: readonly string[]
  /** Exercise non-destructive SPA navigation during the crawl. Defaults to true. */
  interactiveTraversal?: boolean
  /** Read-only traversal mode (no form submits). Defaults to true. */
  readOnlyMode?: boolean
  /** Optional caller-owned eager slice budget (omitted = every route-bound hypothesis is sliced). */
  maxCodeSlices?: number
  /** Optional Phase A StaticWorkspaceSnapshot (reused across manifest, route, and graph extraction). */
  staticSnapshot?: StaticWorkspaceSnapshot
  /** Optional explicit per-origin request cap override (bypasses adaptive multi-host scaling). */
  perOriginCap?: number
  /** Optional per-request HTTP timeout in ms for Phase-0 recon probes (default `KOVO_PHASE0_REQUEST_TIMEOUT_MS`, else 8_000). */
  requestTimeoutMs?: number
}

export interface Phase0TruncationRecord {
  category: string
  cap: number
  observed: number
  dropped: number
  origin?: string
}

export interface Phase0ReconResult {
  requestsUsed: number
  perOriginCap: number
  endpointsDiscovered: number
  paramsDiscovered: number
  frameworksDetected: string[]
  techFingerprint: string[]
  /** Per-endpoint provenance totals for persisted `endpoint_params` (observed vs inferred). */
  paramDiscovery?: ParamDiscoverySummary
  dynamicWordlist: {
    paths: string[]
    params: string[]
  }
  stoppedReason: string | null
  /** Endpoints expanded from served route-map/config artifacts. */
  routeMapEndpoints?: number
  /** Client router-table literals harvested from bundles. */
  jsRouterRoutes?: number
  /** JSON navigation fetches performed during discovery. */
  navigationRequests?: number
  navigationEndpoints?: number
  /** Discovery fetches that carried approved-persona session material. */
  authRequests?: number
  /** Candidate routes rejected by soft-404 / SPA catch-all calibration. */
  soft404Rejected?: number
  /** Declared operations ingested offline from the imported OpenAPI/API reference. */
  declaredSurface?: DeclaredSurfaceSummary
  /** Sibling detail routes derived from observed collections / Location headers (passive, no probe). */
  siblingEndpoints?: number
  /** Allowed methods learned from OPTIONS/405 `Allow` headers and validation 400/422 bodies. */
  methodHints?: number
  /** Endpoint union visibility: `METHOD pathTemplate` -> persona handles (or `anonymous`). */
  visibleToPersonas?: Record<string, string[]>
  /** Admin/privileged or role-restricted routes surfaced immediately from the persona union. */
  privilegedEndpoints?: Array<{
    method: string
    pathTemplate: string
    personas: string[]
    reason: string
  }>
  /** Code-to-runtime hypotheses derived from the mounted Program Graph (planner/engine input). */
  codeToRuntimeHypotheses?: CodeSliceHypothesis[]
  /** Bounded attachment accounting for white-box dataflow slices stored on the hypotheses above (`codeSlice: 'unavailable'` = no graph/source; nothing fabricated). */
  codeSlices?: Phase0CodeSliceSummary
  /** Mounted-repo Program Graph extraction summary (AST primary, regex fallback). */
  repoStaticExtraction?: RepoStaticExtractionSummary
  /**
   * Ranked probe plan over the losslessly stored AST surface. Every route stays in the store;
   * this only reports the prioritized/sampled subset a consumer may probe first.
   */
  probePlan?: {
    totalRoutes: number
    priority: number
    schemaTyped: number
    longTail: number
    clusters: number
    representatives: number
    probeSubset: number
    /** First probe-subset keys (`METHOD pathTemplate`), bounded for artifact size. */
    sample: string[]
  }
  /** Set when speculative sibling derivation was disabled because declared/AST routes exist. */
  siblingDerivationSuppressed?: 'declared_surface'
  /** Cached Phase A StaticWorkspaceSnapshot built or reused during Phase 0. */
  staticSnapshot?: StaticWorkspaceSnapshot
  /** Origins short-circuited early due to consecutive transport timeouts/errors or 520–526 responses. */
  skippedDeadHosts?: Array<{ origin: string; reason: string; requestsUsed: number }>
  /** Origins short-circuited early due to uniform edge-protection walls across initial probes. */
  edgeProtectedOrigins?: EdgeProtectedOriginRecord[]
  /** Structured SPA routes harvested from JS bundles and browser state-graph crawl for InvariantSynthesizer. */
  runtimeSpaRoutes?: RuntimeSpaRoute[]
  /** Next.js Server Action `(actionId, exportName, pageRoute)` references extracted from client chunks. */
  runtimeServerActions?: NextServerActionHint[]
  /** Structured GraphQL catalogs harvested from introspection, SDL specs, and JS bundles. */
  runtimeGraphqlCatalogs?: RuntimeGraphqlCatalog[]
  /** Structured OpenAPI operations (preserving `security`, `operationId`, and auth hints) parsed in Phase 0. */
  runtimeOpenApiOperations?: RuntimeOpenApiOperation[]
  /** Structured truncation telemetry whenever a finite Phase-0 discovery cap was reached. */
  truncations?: Phase0TruncationRecord[]
  /** Discovery SPI pass (`DISCOVERY_PROVIDERS` + `DETECTORS` over the run's `DiscoveryEnv`): counts only. */
  discoverySpi?: Phase0DiscoverySpiSummary & { persisted: Phase0SurfacePersisted }
}

export type EdgeProtectionVendor =
  | 'vercel_deployment_protection'
  | 'cloudflare_access'
  | 'edge_auth_wall'

export interface EdgeProtectedOriginRecord {
  origin: string
  vendor: EdgeProtectionVendor
  reason: string
  status: number
  probesObserved: number
  requestsUsed: number
  evidence: string[]
}

export interface StaticServerActionHint {
  actionName: string
  framework: 'nextjs'
  /** Inferred importing or sibling Next.js App Router page route (invoked via POST <page> + Next-Action header). */
  pageRoute?: string
  headerHint: 'Next-Action'
  authRequirement: string | null
  ownershipGuard: string | null
  sinkKinds: string[]
  codeLocation: CodeLocation
}

export interface RepoStaticExtractionSummary {
  astRoutes: number
  regexFallbackRoutes: number
  mergedRoutes: number
  duplicateRoutes: number
  /** Count of multi-origin AST routes left explicitly unmapped instead of misattributing to origins[0]. */
  unmappedRoutes?: number
  frameworks: string[]
  /** Next.js `"use server"` functions recorded as metadata/hints (invoked via page route + `Next-Action` header, never synthetic `/_actions/*` routes). */
  serverActions?: StaticServerActionHint[]
  /** Service -> origin resolution reused for AST route attribution. */
  originMappings: ServiceOriginMapping[]
  /** `METHOD pathTemplate` -> origin provenance for AST routes (multi-origin targets). */
  routeOrigins: Record<
    string,
    {
      origin?: string
      pathPrefix?: string
      confidence: ServiceOriginMapping['confidence']
      service?: string
      evidence: string[]
    }
  >
  warnings: string[]
  /** Truncation records from repo file/service discovery caps, if any were hit. */
  truncations?: Phase0TruncationRecord[]
}

export interface CrawlStateGraphParams {
  storage: Store
  runId: string
  scopeRevision: number
  origin: string
  personas?: readonly string[]
  maxPages?: number
  maxDepth?: number
  budgetRemaining?: number
  browser: ScopedBrowser
  grant: Grant
  signal: AbortSignal
  assignmentId?: string
  onExchange?: (ex: BrokerExchangeResult) => string | void
  assetOrigins?: readonly string[]
  interactiveTraversal?: boolean
  readOnlyMode?: boolean
  /** Bundle-AST verified read-only APQ hashes, forwarded on every visit for the WireTap `apqVerifiedReadOnlyHashes` site. */
  apqVerifiedReadOnlyHashes?: ReadonlySet<string>
}

export interface CrawlStateGraphResult {
  origin: string
  pagesVisited: number
  endpointsDiscovered: number
  paramsDiscovered: number
  storageKeys: string[]
  hasPostMessageListener: boolean
  personasCrawled: string[]
  stoppedReason?: string
  /** Endpoints expanded from route-map/config documents captured in XHR/fetch response bodies. */
  routeMapEndpoints?: number
  /** Endpoint union visibility across every crawled persona (`METHOD pathTemplate` -> handles). */
  visibleToPersonas?: Record<string, string[]>
  /** Privileged/admin routes discovered through the persona union, surfaced immediately. */
  privilegedEndpoints?: Array<{
    method: string
    pathTemplate: string
    personas: string[]
    reason: string
  }>
  /** Full-surface paged read the crawl's route lookups ran against (see `phase0.crawl_paged`). */
  crawlPaged?: PagedReadMetric
  /** Structured SPA route summaries (route -> intercepted API calls + persona role gating). */
  spaRoutes?: RuntimeSpaRoute[]
  /** C14 SPA state explorer: paired-differential `role_restricted` keys + novelty-explorer termination telemetry. */
  roleRestrictedKeys?: string[]
  spaExplorer?: { statesExplored: number; starvedPersonas: number }
}

export interface StaticExtractedRoute {
  method: string
  pathTemplate: string
  framework: string
  authRequirement: string | null
  ownershipGuard: string | null
  sinkKinds: string[]
  riskScore: number
  params: Array<{ name: string; location: ParamLocation; isObjectId: boolean }>
  codeLocation: CodeLocation
  /** AST (Program Graph) extraction is authoritative; regex stays an explicit fallback. */
  extraction?: 'ast' | 'regex'
  /** Resolved auth/RBAC/tenant class for this route. */
  authClass?: 'admin' | 'tenant' | 'auth' | 'unguarded'
  /** Effective guard chain (router global -> mount -> route). */
  guards?: string[]
  /** Full middleware chain in declaration order. */
  middleware?: string[]
  /** Mount prefixes resolved by the AST. */
  mountedFrom?: string[]
  /** Monorepo service root that owns this route file. */
  service?: string
  /** Target origin this route was attributed to (multi-origin targets). */
  origin?: string
  /** How the origin attribution was established. */
  originConfidence?: ServiceOriginMapping['confidence']
  /** Program Graph route id (links code-to-runtime hypotheses back to the route). */
  routeId?: string
}

export type DeclaredSurfaceSummary = {
  specs: number
  endpoints: number
  params: number
  methods: Record<string, number>
  declaredOpsSeen: number
  declaredOpsMatched: number
  /** Malformed references whose tolerant scan was truncated by the safety cap. */
  declaredTolerantCapped: number
  /** Count of stored API specs dropped because `MAX_DECLARED_SPECS` was exceeded. */
  specsTruncated?: number
  /** Parsed OpenAPI operations (preserving `security` & `operationId`) for runtime invariant synthesis. */
  openApiOperations?: RuntimeOpenApiOperation[]
  /** Parsed GraphQL SDL catalogs from project specs. */
  graphqlCatalogs?: RuntimeGraphqlCatalog[]
}

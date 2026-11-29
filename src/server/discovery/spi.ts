/**
 * Discovery SPI (Wave 1 stream W1-D) — the contracts Wave 2-B (`phase0-recon` + `deterministic-engine`)
 * programs against. Type-only: every runtime piece lives behind a factory in its own module
 * (`graph/view.ts` -> `createGraphView`, `surface/http.ts` -> `createScopedHttpClient`,
 * `../boundary/browser/port.ts` -> `createBrowserPort`).
 *
 * Layer `discovery`: value-imports only `shared` / `core` / `boundary` / `discovery` (type-only
 * `storage`); never `kernel`, `runtime`, `verify`, `remediation`, `orchestration`, `app`, or `worker`.
 * This file is also the registry for the `discovery` extension seam (`scripts/layer-map.json`):
 * a new provider/detector lands as `discovery/providers/*.ts` or `discovery/detectors/*.ts` plus
 * at most four registry lines here.
 */
import type { BrowserPort } from '../boundary/browser/port.ts'
import type { DifferentialProbeClass, DifferentialResult, ProbeDifferentialRequest, SurfaceParamLocation } from '../probes/context.ts'
import type { ProgramEdge, ProgramGraph, ProgramNode, ProgramRoute, ProgramSinkKind, RouteSinkPath } from './graph/program-graph.ts'

export type { BrowserPort, DifferentialProbeClass, RouteSinkPath }

// ---------------------------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------------------------

/** Recursive structural read-only view (functions are kept as-is). */
export type DeepReadonly<T> =
  T extends (...args: never[]) => unknown ? T
    : T extends ReadonlyMap<infer K, infer V> ? ReadonlyMap<DeepReadonly<K>, DeepReadonly<V>>
      : T extends ReadonlySet<infer U> ? ReadonlySet<DeepReadonly<U>>
        : T extends readonly (infer U)[] ? readonly DeepReadonly<U>[]
          : T extends object ? { readonly [P in keyof T]: DeepReadonly<T[P]> }
            : T

/** Exact `file:line` code location (repo-relative POSIX path). */
export interface CodeLocation {
  readonly file: string
  readonly line: number
}

// ---------------------------------------------------------------------------------------------
// Surface model (what providers discover)
// ---------------------------------------------------------------------------------------------

/** One observed (or statically declared) HTTP endpoint, keyed by canonical route template. */
export interface EndpointObservation {
  /** Canonical origin (`scheme://host[:port]`). */
  readonly origin: string
  /** Upper-case HTTP method. */
  readonly method: string
  /** Concrete path as observed (query stripped by consumers through `routeTemplate`). */
  readonly path: string
  /** `normalizeRouteTemplate(path)` (`/api/orders/:id`). */
  readonly routeTemplate: string
  /** Provider id that produced the observation. */
  readonly source: string
  readonly status?: number
  readonly contentType?: string
  /** True when the response was classified as a soft 404 (catch-all 200 page). */
  readonly soft404?: boolean
  /** Code location when the endpoint was derived from the program graph. */
  readonly code?: CodeLocation
}

/** A parameter name worth probing, with where it travels and why it was proposed. */
export interface DiscoveredParamCandidate {
  readonly origin: string
  readonly method: string
  readonly routeTemplate: string
  readonly name: string
  readonly location: SurfaceParamLocation
  /** Provider id or static extractor that proposed the parameter. */
  readonly source: string
  /** Heuristic confidence in `[0, 1]`. */
  readonly confidence: number
}

export type ApiSchemaKind = 'openapi' | 'graphql' | 'grpc' | 'wsdl' | 'other'

/** Pointer to an API description document; the body stays in the artifact store. */
export interface ApiSchemaRef {
  readonly kind: ApiSchemaKind
  readonly origin: string
  /** Path the schema was fetched from, when it was fetched live. */
  readonly path?: string
  /** Artifact-store id for the raw document. */
  readonly artifactId?: string
  readonly version?: string
}

/** Additive program-graph contribution (e.g. routes recovered from a source map). */
export interface ProgramGraphPatch {
  readonly routes: readonly DeepReadonly<ProgramRoute>[]
  readonly nodes: readonly DeepReadonly<ProgramNode>[]
  readonly edges: readonly DeepReadonly<ProgramEdge>[]
  readonly warnings: readonly string[]
}

/** Structured truncation telemetry whenever a provider hits a run-safety ceiling. */
export interface Phase0TruncationRecord {
  readonly providerId: string
  /** Budget name (`maxRequests`, `maxPages`, `maxArtifacts`, ...). */
  readonly budget: string
  readonly limit: number
  /** How many items were dropped/not attempted (lower bound when unknown). */
  readonly dropped: number
  readonly reason?: string
}

/** Everything one provider contributes; merged by the Wave 2-B engine. */
export interface SurfaceDelta {
  readonly providerId: string
  readonly endpoints: readonly EndpointObservation[]
  readonly params: readonly DiscoveredParamCandidate[]
  readonly schemas: readonly ApiSchemaRef[]
  /** Newly discovered in-scope origins (e.g. passive subdomain enumeration). */
  readonly origins: readonly string[]
  readonly graphPatch: ProgramGraphPatch | null
  readonly truncations: readonly Phase0TruncationRecord[]
}

// ---------------------------------------------------------------------------------------------
// Program-graph view
// ---------------------------------------------------------------------------------------------

/** Read-only query surface over the static program graph. */
export interface GraphView {
  readonly graph: DeepReadonly<ProgramGraph>
  /** Route -> sink paths for a route template (`/api/orders/:id`) or `METHOD /path`. */
  routeSinks(routeTemplate: string): readonly RouteSinkPath[]
  /** Route whose declaration/handler covers `file:line` (falls back to reverse call-graph walk). */
  routeFor(file: string, line: number): ProgramRoute | null
}

// ---------------------------------------------------------------------------------------------
// Scoped discovery HTTP
// ---------------------------------------------------------------------------------------------

export interface DiscoveryRequest {
  /** Canonical origin (`scheme://host[:port]`); absolute-URL paths are rejected as out of scope. */
  readonly origin: string
  readonly method: string
  /** Origin-relative path (`/api/items?page=2`). */
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string | null
  /** Re-send even when `(origin, method, routeTemplate)` was already requested. Still budgeted. */
  readonly allowDuplicate?: boolean
  /** Provider id, for telemetry. */
  readonly providerId?: string
}

export interface DiscoveryExchange {
  readonly request: DiscoveryRequest
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  /** Bounded response body text. */
  readonly body: string
  /** True when `body` was cut at the transport's byte ceiling. */
  readonly truncated?: boolean
  /** Broker exchange id, when the transport records one. */
  readonly exchangeId?: string
  /** Soft-404 classification, set by the scoped client when a classifier is configured. */
  readonly soft404?: boolean
}

export interface DiscoverySkipped {
  readonly skipped: 'budget' | 'duplicate' | 'scope'
}

/** Discovery HTTP that is scope-checked, deduplicated, and budgeted before any byte leaves. */
export interface ScopedHttpClient {
  request(req: DiscoveryRequest): Promise<DiscoveryExchange | DiscoverySkipped>
}

// ---------------------------------------------------------------------------------------------
// Artifacts
// ---------------------------------------------------------------------------------------------

export interface HtmlFormSummary {
  readonly action: string
  readonly method: string
  readonly fields: readonly string[]
}

/** Parsed payload per artifact kind (bounded, value-free structural summaries). */
export interface ArtifactPayloads {
  html: { links: readonly string[]; forms: readonly HtmlFormSummary[]; scripts: readonly string[] }
  javascript: { endpoints: readonly string[]; sourceMapUrl: string | null }
  source_map: { sources: readonly string[] }
  openapi: { schema: ApiSchemaRef; endpoints: readonly EndpointObservation[] }
  graphql_schema: { schema: ApiSchemaRef; operations: readonly string[] }
  robots_txt: { disallow: readonly string[]; sitemaps: readonly string[] }
  sitemap: { urls: readonly string[] }
}

export type ArtifactKind = keyof ArtifactPayloads

export type ParsedArtifact<K extends ArtifactKind> = {
  readonly kind: K
  readonly artifactId: string
  /** True when the parser stopped at its size/entry ceiling. */
  readonly truncated: boolean
} & DeepReadonly<ArtifactPayloads[K]>

/** Parses artifacts already captured in the artifact store (no network). */
export interface ArtifactParser {
  parse<K extends ArtifactKind>(kind: K, artifactId: string, signal: AbortSignal): Promise<ParsedArtifact<K>>
}

// ---------------------------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------------------------

export interface DiscoveryEnv {
  readonly http: ScopedHttpClient
  readonly browser?: BrowserPort
  readonly artifacts: ArtifactParser
  readonly graph: GraphView
  readonly signal: AbortSignal
}

export interface DiscoveryTarget {
  readonly runId: string
  /** Approved in-scope origins (canonical). */
  readonly origins: readonly string[]
  /** Static workspace snapshot id when a repository is attached. */
  readonly repoSnapshotId?: string
  /** Persona ids available for authenticated discovery. */
  readonly personaIds?: readonly string[]
}

export type DiscoveryStage = 'static' | 'passive' | 'active' | 'crawl'
export type DiscoveryRequirement = 'repo' | 'browser' | 'personas'

export interface DiscoveryProvider {
  readonly id: string
  readonly stage: DiscoveryStage
  readonly requires: readonly DiscoveryRequirement[]
  discover(target: DiscoveryTarget, env: DiscoveryEnv): Promise<SurfaceDelta>
}

// ---------------------------------------------------------------------------------------------
// Detectors (hypothesis -> differential probe plan -> triage)
// ---------------------------------------------------------------------------------------------

/** A testable claim about one endpoint/parameter, generated from the graph and surface. */
export interface EngineHypothesis {
  readonly id: string
  readonly probeClass: DifferentialProbeClass
  readonly origin: string
  readonly method: string
  readonly routeTemplate: string
  readonly param?: DiscoveredParamCandidate
  /** Prior confidence in `[0, 1]`. */
  readonly confidence: number
  /** Short human-readable rationale (no raw probe strings). */
  readonly rationale: string
  /** Code anchor when derived from a route -> sink path. */
  readonly code?: CodeLocation & { readonly sinkKind?: ProgramSinkKind }
}

/** Benign control-vs-variant probe plan executed by the engine through the broker. */
export interface DifferentialProbePlan {
  readonly hypothesisId: string
  readonly probeClass: DifferentialProbeClass
  readonly request: DeepReadonly<ProbeDifferentialRequest>
  /** Hard request ceiling for this plan. */
  readonly maxRequests: number
}

/** Result of executing a plan. */
export interface ProbeObservation {
  readonly hypothesisId: string
  readonly result: DeepReadonly<DifferentialResult>
}

/** Read-only snapshot of the merged discovery surface. */
export interface SurfaceView {
  readonly origins: readonly string[]
  readonly endpoints: readonly EndpointObservation[]
  readonly params: readonly DiscoveredParamCandidate[]
  readonly schemas: readonly ApiSchemaRef[]
}

/** A triaged lead handed to verification; never a confirmed finding on its own. */
export interface LeadEvidence {
  readonly hypothesisId: string
  readonly detectorId: string
  readonly probeClass: DifferentialProbeClass
  readonly origin: string
  readonly method: string
  readonly routeTemplate: string
  readonly param?: string
  /** Posterior confidence in `[0, 1]`. */
  readonly confidence: number
  readonly summary: string
  /** Anomaly categories observed (e.g. `status_split`, `length_delta`). */
  readonly anomalyKinds: readonly string[]
  readonly exchangeIds: readonly string[]
  readonly code?: CodeLocation
}

export interface Detector<H extends EngineHypothesis = EngineHypothesis> {
  readonly id: string
  readonly probeClass: DifferentialProbeClass
  hypotheses(view: GraphView, surface: SurfaceView): readonly H[]
  plan(h: H): DifferentialProbePlan
  triage(h: H, obs: ProbeObservation): LeadEvidence | null
}

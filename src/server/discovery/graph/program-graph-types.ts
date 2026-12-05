/**
 * Program Graph — shared type declarations (public graph/slice/hypothesis shapes and the internal
 * extraction records). Re-exported unchanged through `program-graph.ts`.
 */

export type ProgramFramework =
  | 'express'
  | 'fastify'
  | 'nestjs'
  | 'nextjs'
  | 'fastapi'
  | 'django'
  | 'flask'
  | 'spring'
  | 'gin'
  | 'chi'
  | 'rails'
  | 'unknown'

export type ProgramSinkKind =
  | 'db_query'
  | 'outbound_fetch'
  | 'template'
  | 'file'
  | 'command'
  | 'redirect'
  | 'other'

export type ProgramExtractionMode = 'ast' | 'regex'

export interface ProgramRouteInput {
  /** Path-template parameter names (`:id`, `<int:pk>`, `{id}`). */
  params: string[]
  query: string[]
  body: string[]
  /** Framework-specific schema/validation references detected on the route. */
  schemas: string[]
}

export interface ProgramRoute {
  id: string
  framework: ProgramFramework
  method: string
  /** Fully mounted path (prefixes resolved, `{id}`/`<int:id>` normalised to `:id`). */
  path: string
  file: string
  line: number
  handler: string
  handlerFile?: string
  handlerLine?: number
  input: ProgramRouteInput
  /** Effective middleware chain in declaration order (router global -> mount -> route). */
  middleware: string[]
  /** Subset of middleware that looks like auth/RBAC/tenant enforcement. */
  guards: string[]
  /** Mount prefixes applied while resolving this route. */
  mountedFrom: string[]
  extraction: ProgramExtractionMode
}

export type ProgramNodeKind =
  | 'route'
  | 'function'
  | 'middleware'
  | 'sink'
  | 'service_endpoint'
  | 'async_channel'

export interface ProgramNode {
  id: string
  kind: ProgramNodeKind
  symbol: string
  file: string
  line: number
  endLine?: number
  routePath?: string
  httpMethod?: string
  sinkKind?: ProgramSinkKind
  guards: string[]
  calls: string[]
}

export type ProgramEdgeKind = 'route_handler' | 'call' | 'sink' | 'client_call' | 'async_dispatch'

export interface ProgramEdge {
  fromId: string
  toId: string
  file: string
  line: number
  /** Structural edge kind (`client_call` and `async_dispatch` connect cross-service/async chains). */
  kind?: ProgramEdgeKind
  /** Transport/channel protocol for cross-service and async edges. */
  protocol?: 'http' | 'rpc' | 'grpc' | 'queue' | 'webhook' | 'job' | 'event'
  /** Target service hint for cross-service calls (hostname, env var, RPC client). */
  targetService?: string
  /** Target route/endpoint path for cross-service calls. */
  targetPath?: string
  /** Queue, topic, event, job, or webhook channel name for async dispatches. */
  channel?: string
}

export interface ProgramGraph {
  repo?: string
  filesScanned: number
  frameworks: ProgramFramework[]
  routes: ProgramRoute[]
  nodes: ProgramNode[]
  edges: ProgramEdge[]
  globalMiddleware: string[]
  warnings: string[]
  /** Bounded, value-free secret/IaC hints per route module (v7 white-box evidence). */
  codeHints?: Record<string, CodeSliceHint[]>
  /** Bounded, value-free repository-wide secret & IaC static leads (v7 M2). */
  staticLeads?: StaticCodeLead[]
}

export interface RouteSinkPath {
  routeId: string
  route: ProgramRoute
  sinkId: string
  sinkKind: ProgramSinkKind
  sinkFile: string
  sinkLine: number
  /** route -> handler -> ... -> sink, each hop with exact file:line. */
  chain: Array<{
    id: string
    kind: ProgramNode['kind']
    symbol: string
    file: string
    line: number
  }>
  hops: number
  dominatingGuards: string[]
}

export type CodeHypothesisKind =
  | 'admin_route_missing_admin_guard'
  | 'tenant_param_without_scope'
  | 'unauthenticated_sink'
  | 'recent_diff_touches_sink'
  | 'middleware_policy_diff'
  | 'static_secret_or_iac'

export interface CodeToRuntimeHypothesis {
  id: string
  kind: CodeHypothesisKind
  severity: 'critical' | 'high' | 'medium' | 'low'
  confidence: number
  framework: ProgramFramework
  method?: string
  path?: string
  file: string
  line: number
  sinkKind?: ProgramSinkKind
  routeId?: string
  rationale: string
  evidence: string[]
  /** Suggested deterministic probe family (consumed by the Layer-2 floor). */
  probeClass: 'bola_bfla' | 'auth_bypass' | 'injection' | 'ssrf' | 'code_review'
}

export interface LineIndex {
  readonly newlineOffsets: readonly number[]
  readonly length: number
}

export interface DelimiterIndex {
  braceOpens: number[]
  braceClose: Map<number, number>
  parenClose: Map<number, number>
  bracketClose: Map<number, number>
}

// ============================================================================
// Function / sink extraction
// ============================================================================

export interface ProgramFunction {
  name: string
  file: string
  line: number
  endLine: number
  startIndex: number
  endIndex: number
  calls: string[]
  guardNames: string[]
}

export interface SinkPattern {
  kind: ProgramSinkKind
  re: RegExp
}

// ============================================================================
// Route extractors
// ============================================================================

export interface RawRoute {
  framework: ProgramFramework
  method: string
  path: string
  file: string
  line: number
  handler: string
  routerKey?: string
  middleware: string[]
  guards: string[]
  input: ProgramRouteInput
  extraction: ProgramExtractionMode
}

export interface RouterDef {
  key: string
  name: string
  file: string
  prefix: string
  middleware: string[]
  exported?: boolean
}

export interface MountSpec {
  parentKey?: string
  parentFile: string
  parentName: string
  childKey?: string
  childName: string
  childFile?: string
  prefix: string
  middleware: string[]
  file: string
  line: number
}

export interface Extraction {
  routes: RawRoute[]
  routers: RouterDef[]
  mounts: MountSpec[]
  functions: ProgramFunction[]
  globalMiddleware: string[]
  warnings: string[]
}

export interface FileExtractCtx {
  file: string
  delimiters: DelimiterIndex
  lineAt: (index: number) => number
  addWarning: (msg: string) => void
  addRoute: (route: RawRoute) => boolean
  addMount: (mount: MountSpec) => boolean
  routesRemaining: () => boolean
  /** Charge every call-site match attempt (including failed/unclosed openers) against the per-file budget. */
  consumeMatchAttempt: () => boolean
  /** O(1)-indexed, scan-budgeted call argument extractor for the current file. */
  argsAtCall: (openParenIndex: number, maxSpan?: number) => { args: string[]; closeIndex: number }
  /** O(1) brace-close lookup from the precomputed file delimiter index. */
  findBraceClose: (openBraceIndex: number) => number
}

// ============================================================================
// Cross-service HTTP/RPC (`client_call`) & async (`async_dispatch`) edges
// ============================================================================

export interface CrossServiceExtractContext {
  files: ReadonlyArray<{ path: string; content: string }>
  functions: readonly ProgramFunction[]
  routes: readonly ProgramRoute[]
  nodes: ProgramNode[]
  edges: ProgramEdge[]
  fnByFile: ReadonlyMap<string, ReadonlyMap<string, ProgramFunction>>
  fnByName: ReadonlyMap<string, readonly ProgramFunction[]>
  fnId: (fn: ProgramFunction) => string
  contentByFile: ReadonlyMap<string, string>
  newlineOffsetsByFile: Map<string, number[]>
  warningsOut: string[]
}

// ============================================================================
// Reverse call graph, route/sink paths, code-to-runtime hypotheses
// ============================================================================

export interface ReversePathOptions {
  /** Hop budget for route -> controller -> service -> repository chains (default 7). */
  maxDepth?: number
  /** Optional caller-owned result budget; omitted = every route/sink pair (no implicit path cliff). */
  maxPaths?: number
}

/** Lazily-built adjacency over one graph: `callersOf`/`calleesOf` are O(1) after a single O(E) pass per direction. */
export interface ProgramGraphIndex {
  nodeById: ReadonlyMap<string, ProgramNode>
  routeById: ReadonlyMap<string, ProgramRoute>
  callersOf(id: string): readonly ProgramEdge[]
  calleesOf(id: string): readonly ProgramEdge[]
}

export interface ResolvedRouteLocation {
  route: ProgramRoute
  chain: Array<{ symbol: string; file: string; line: number }>
  depth: number
  matchedBy: 'range' | 'nearest' | 'reverse'
}

export interface CodeSliceHint {
  /** `secret` = secret-shaped literal; `iac` = infrastructure exposure. */
  kind: 'secret' | 'iac'
  at: string
  /** Bounded, value-free description (never the secret itself). */
  note: string
}

export interface MiddlewarePolicyDiff {
  routeId: string
  method: string
  path: string
  file: string
  line: number
  module: string
  missingFamily: 'admin' | 'tenant' | 'auth'
  siblingGuard: string
  siblingRoute: string
  siblingAt: string
  guardedSiblings: number
  totalSiblings: number
  severity: 'high' | 'medium'
}

export interface StaticCodeLead {
  id: string
  kind: 'secret' | 'iac'
  file: string
  line: number
  at: string
  /** Bounded, value-free description; matched literal text is never copied. */
  note: string
  severity: 'high' | 'medium'
  module?: string
  routeId?: string
  method?: string
  path?: string
}

export interface SiblingGuardIndex {
  byModule: Map<
    string,
    Map<'admin' | 'tenant' | 'auth', { route: ProgramRoute; guard: string; guardedCount: number }>
  >
  moduleRouteCount: Map<string, number>
}

// ============================================================================
// Monorepo service -> origin mapping
// ============================================================================

export interface MonorepoService {
  name: string
  root?: string
  /** Host aliases harvested from compose/ingress/annotations. */
  hosts?: string[]
  ports?: number[]
}

export interface ServiceOriginMapping {
  service: string
  root?: string
  origin?: string
  /** Optional path prefix (e.g. `/api`, `/billing`) retained from ingress or reverse-proxy rules. */
  pathPrefix?: string
  confidence: 'exact' | 'host' | 'port' | 'path' | 'fallback' | 'unmapped'
  evidence: string[]
}

export interface MonorepoOriginInput {
  services: readonly MonorepoService[]
  origins: readonly string[]
  compose?: string
  /** All discovered compose files with relative paths (replaces single-file drop). */
  composeFiles?: ReadonlyArray<{ path: string; content: string }>
  ingress?: string
  /** All discovered ingress YAML files with relative paths (replaces single-file drop). */
  ingressFiles?: ReadonlyArray<{ path: string; content: string }>
  dockerfiles?: ReadonlyArray<{ path: string; content: string }>
  manifests?: ReadonlyArray<{ path: string; content: string }>
}

export interface ParsedComposeService {
  name: string
  hosts: string[]
  ports: number[]
  pathPrefixes: string[]
  /** Resolved build context / compose directory prefixes for accurate multi-file attribution. */
  rootHints: string[]
  sourceFiles: string[]
}

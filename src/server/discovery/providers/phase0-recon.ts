import { AsyncLocalStorage } from 'node:async_hooks'
import { join } from 'node:path'
import type { EndpointSource } from '../../../domain.ts'
import type { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import { operationLedgerForRun } from '../../boundary/ledger/operation-ledger.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../../boundary/transport/broker.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { classifySurface, type RuntimeSpaRoute } from '../../invariant-synthesizer.ts'
import type { EndpointRow, Store } from '../../store.ts'
import { accessKey, privilegeReasons } from '../explorer/access-verdict.ts'
import { persistLedgerFold } from '../explorer/ledger-fold.ts'
import { SpaStateExplorer } from '../explorer/spa-state-explorer.ts'
import type { Phase0SurfaceClassifier } from './index.ts'
import { mapOriginsWithConcurrency } from './phase0-concurrency.ts'
import type { Phase0OriginCtx, Phase0RunCtx, Phase0StageId } from './phase0/context.ts'
import { ingestDeclaredApiSurfaceWithDocs, safeExtractHtmlInWorker, safeParseJsonOrYamlInWorker } from './phase0/declared-surface.ts'
import { classifyEdgeProtectionWallResponse } from './phase0/edge-wall.ts'
import { bindPhase0Host } from './phase0/host.ts'
import {
  CSRF_PARAM_RE, extractAssetReferences, extractJsModuleImports, harvestJsRouteTable, hasPrototypePollutionSegment,
  hasUnexpandedJsTemplateArtifact, normalizeDiscoveryTemplate, OBJECT_ID_PARAM_RE, type JsRequestParam,
  type JsRequestSpec, type RouteMapParamBinding, type TrpcProcedure,
} from './phase0/js-harvest.ts'
import {
  extractJsonFieldNames, extractJsonLinkTargets, extractJsonRecordIds, harvestAllowMethods, inferXhrRequestShape,
} from './phase0/json-harvest.ts'
import { computeAdaptivePhase0PerOriginCap } from './phase0/origin-runtime.ts'
import { isUsefulParamForLocation, scoreParamDiscoveryConfidence } from './phase0/param-discovery.ts'
import {
  compareDiscoveredParams, paramProvenanceOfSource, paramSourceSensitivityPassed, type DiscoveredParamCandidate,
  type ParamDiscoveryEndpointMetric, type ParamDiscoverySummary,
} from './phase0/param-provenance.ts'
import { mergeStaticRouteExtractions, type RepoProgramGraphExtraction } from './phase0/program-graph-merge.ts'
import { readRepoManifests } from './phase0/repo-files.ts'
import { buildRepoProgramGraphExtraction } from './phase0/repo-graph.ts'
import { harvestRouteMapDocument, parseRouteMapDoc } from './phase0/route-map.ts'
import {
  attachCodeSlicesToPhase0Hypotheses, emptyCodeSliceSummary, type AstRouteCluster, type RankedAstProbePlan,
} from './phase0/route-ranking.ts'
import { indexPageTokens } from './phase0/static-routes.ts'
import {
  ENDPOINT_PAGE_SIZE, listEndpointsPaged, type PagedReadMetric, type ParsedOpenApiOperation, type RouteMapEntry,
  type RouteMapParamHints, type RouteMapParseOptions, type TolerantOpenApiOperation,
} from './phase0/surface-catalog.ts'
import { extractHtmlLinksAndScripts, parseJsonOrYaml, parseYamlLikeDocument, sanitizeSameOriginPath } from './phase0/surface-parsers.ts'
import type {
  CrawlStateGraphParams, CrawlStateGraphResult, DeclaredSurfaceSummary, EdgeProtectedOriginRecord,
  EdgeProtectionVendor, Phase0ReconParams, Phase0ReconResult, Phase0TruncationRecord, StaticExtractedRoute,
  StaticServerActionHint,
} from './phase0/types.ts'
import { phase0OriginQueues, phase0OriginSafeGet, phase0OriginSeedRoot } from './phase0/stages/origin-fetch.ts'
import { phase0OriginJsChunks, phase0OriginJsonDocsAndTemplates } from './phase0/stages/origin-js.ts'
import { phase0OriginParamDiscovery } from './phase0/stages/origin-params.ts'
import { phase0OriginCandidateProbes, phase0OriginNavigation } from './phase0/stages/origin-probes.ts'
import { phase0OriginParamRecorders, phase0OriginRootSurface, phase0OriginSeedPool } from './phase0/stages/origin-seed.ts'
import {
  phase0OriginOpen, phase0OriginReadHelpers, phase0OriginResponseObserver, phase0PrepareOriginPool,
} from './phase0/stages/origin-setup.ts'
import { phase0OriginApiDependencies, phase0OriginStatefulProbes } from './phase0/stages/origin-stateful.ts'
import {
  phase0OriginClose, phase0OriginCrawl, phase0OriginSiblingSurface, phase0ReserveBrowserSlice, type Phase0CrawlStreamFields,
  untilCrawlAborted,
} from './phase0/stages/origin-surface.ts'
import { phase0BuildResult, phase0FinalizeRun, phase0PersistRuntimeCatalogs, phase0StaticOnlyResult } from './phase0/stages/run-finalize.ts'
import { phase0DefineCatalogMergers, phase0PrepareRun, phase0PrepareRunTelemetry } from './phase0/stages/run-prepare.ts'
import { phase0ExtractStaticGraph, phase0IngestDeclaredSurface } from './phase0/stages/run-static.ts'

export { ingestDeclaredApiSurfaceAsync } from './phase0/declared-surface.ts'
export {
  extractAssetReferences, extractJsModuleImports, harvestJsRouteTable, hasPrototypePollutionSegment,
  hasUnexpandedJsTemplateArtifact, normalizeDiscoveryTemplate, type JsRequestParam, type JsRequestSpec,
  type RouteMapParamBinding, type TrpcProcedure,
} from './phase0/js-harvest.ts'
export { extractXmlHintTags, harvestConfigParamBindings, harvestJsRequestParams, harvestTrpcProcedures } from './phase0/js-params.ts'
export {
  extractJsonFieldNames, extractJsonLinkTargets, extractJsonRecordIds, harvestAllowMethods,
  harvestValidationFieldHints, inferXhrRequestShape,
} from './phase0/json-harvest.ts'
export { countTolerantOpenApiOperations, harvestTolerantOpenApiOperations, parseOpenApiDoc } from './phase0/openapi-doc.ts'
export { computeAdaptivePhase0PerOriginCap, resolveSpaCrawlMaxPages, type AdaptivePhase0CapInput } from './phase0/origin-runtime.ts'
export {
  deriveResponseFieldParams, isUsefulParamForLocation, isUsefulParamName, orderDiscoveredParams,
  paramCandidatesFromRedirect, routeParamVocabulary, summarizeParamDiscovery,
} from './phase0/param-discovery.ts'
export {
  bodyStructuralSignature, compareDiscoveredParams, isSoftNotFound, paramProvenanceOfSource,
  paramSourceSensitivityPassed, type DiscoveredParamCandidate, type ParamDiscoveryEndpointMetric,
  type ParamDiscoverySummary, type ParamProvenance, type SoftNotFoundCalibration,
} from './phase0/param-provenance.ts'
export { mergeStaticRouteExtractions, type RepoProgramGraphExtraction } from './phase0/program-graph-merge.ts'
export { readRepoManifests } from './phase0/repo-files.ts'
export { extractRepoProgramGraphInWorker } from './phase0/repo-graph.ts'
export { rankAndClusterAstRoutes } from './phase0/route-clusters.ts'
export { harvestRouteMapDocument, harvestRouteMapParamHints, parseRouteMapDoc } from './phase0/route-map.ts'
export {
  attachCodeSlicesToPhase0Hypotheses, emptyCodeSliceSummary, sliceRouteOnDemand, type AstRouteCluster,
  type CodeSliceHypothesis, type Phase0CodeSliceSummary, type RankedAstProbePlan,
} from './phase0/route-ranking.ts'
export {
  buildRuntimeGraphqlCatalogFromSchema, extractRuntimeGraphqlFieldsFromJs, extractRuntimeSpaRoutesFromJs,
} from './phase0/runtime-catalogs.ts'
export { extractStaticFrameworkRoutes } from './phase0/static-routes.ts'
export {
  ENDPOINT_PAGE_SIZE, listEndpointsPaged, type EndpointListFilter, type PagedReadMetric, type ParsedOpenApiOperation,
  type RouteMapEntry, type RouteMapParamHints, type RouteMapParseOptions, type TolerantOpenApiOperation,
} from './phase0/surface-catalog.ts'
export { extractHtmlLinksAndScripts, parseJsonOrYaml, parseYamlLikeDocument } from './phase0/surface-parsers.ts'
export type {
  CrawlStateGraphParams, CrawlStateGraphResult, DeclaredSurfaceSummary, EdgeProtectedOriginRecord,
  EdgeProtectionVendor, Phase0ReconParams, Phase0ReconResult, Phase0TruncationRecord, RepoStaticExtractionSummary,
  StaticExtractedRoute, StaticServerActionHint,
} from './phase0/types.ts'

/**
 * Explicit physical Phase-0 discovery parse ceilings (DoS / OOM guards on attacker-controlled HTML, JS, JSON,
 * OpenAPI and repo inputs). One table replaces the scattered item-count windows: every list window applied
 * through `phase0ParseCeiling` reports `noteTruncation(category, cap, observed)` to the active run when it trims, so
 * no tail is dropped silently and the run's `truncations` ledger names each ceiling that bit.
 */
// kovo-cap: physical:PHASE0_DISCOVERY_PARSE_CEILING
const PHASE0_DISCOVERY_PARSE_CEILINGS = Object.freeze({
  ranked_repo_routes: 24,
  js_request_params: 40,
  json_link_walk_items: 80,
  xhr_shape_params: 24,
  allow_methods: 6,
  validation_walk_items: 12,
  validation_field_hints: 8,
  query_param_names: 12,
  route_map_entry_params: 20,
  route_map_walk_items: 100,
  route_map_hint_walk_items: 80,
  route_map_param_hints: 60,
  route_map_hint_param_list: 40,
  route_map_doc_entries: 120,
  route_map_ranked_hints: 4,
  open_api_scopes: 4,
  open_api_roles: 4,
  spa_js_request_specs: 24,
  spa_js_route_table: 24,
  spa_attached_calls: 6,
  spa_route_actions: 8,
  graphql_js_field_names: 12,
  graphql_js_field_args: 12,
  graphql_schema_fields: 64,
  graphql_schema_field_args: 16,
  open_api_tags: 8,
  open_api_declared_params: 24,
  merged_spa_actions: 12,
  merged_spa_roles: 8,
  merged_graphql_args: 16,
  probe_plan_sample: 40,
  static_extraction_warnings: 8,
  recorded_params: 64,
  root_html_links: 160,
  spec_route_map_entries: 120,
  seed_route_map_entries: 120,
  js_body_keys: 48,
  next_server_actions: 10,
  unique_json_docs: 16,
  json_doc_list_items: 64,
  json_doc_route_map_entries: 120,
  template_protected_paths: 24,
  template_api_paths: 24,
  candidate_json_links: 8,
  candidate_form_inputs: 8,
  nav_seed_paths: 96,
  candidate_targets: 64,
  nav_queue: 96,
  field_attach_targets: 24,
  attached_field_names: 4,
  nav_collection_ids: 2,
  template_probe_ids: 2,
  xml_candidates: 3,
  graphql_root_args: 24,
  stateful_html_links: 60,
  async_consumers: 4,
  webhook_consumers: 4,
  storage_consumers: 4,
  lifecycle_subs: 2,
  param_probe_names: 6,
  privileged_surface_event: 20,
  runtime_spa_routes: 250,
  runtime_graphql_fields: 250,
  runtime_open_api_ops: 1000,
  result_dynamic_paths: 500,
  result_dynamic_params: 250,
  static_dynamic_paths: 500,
  static_dynamic_params: 250,
  stage_event_frameworks: 12,
  crawl_route_map_entries: 120,
  crawl_doc_links: 8,
  crawl_collection_ids: 2,
  repo_graph_files: 10_000,
  repo_dockerfiles: 128,
  repo_manifests: 256,
  repo_compose_files: 64,
  repo_ingress_files: 64,
  repo_graph_services: 128,
  param_discovery_active_probes: 6,
  tolerant_openapi_operations: 300,
  declared_specs_per_origin: 128,
  protected_paths: 48,
  json_docs: 24,
  candidate_paths: 160,
  discovered_templates: 96,
  js_queue: 128,
  js_chunks_fetch: 96,
  js_routes_per_chunk: 400,
  js_req_params_per_chunk: 120,
  js_route_table_per_chunk: 120,
  trpc_procs_per_chunk: 120,
})
type Phase0ParseCeilingId = keyof typeof PHASE0_DISCOVERY_PARSE_CEILINGS
type Phase0TruncationSink = (category: string, cap: number, observed: number) => void

/** Per-run truncation sink: async-context scoped so concurrently running recon runs never cross-attribute. */
const phase0TruncationScope = new AsyncLocalStorage<Phase0TruncationSink>()

/** Runs `fn` with `sink` receiving every parse-ceiling truncation raised inside it (sync or async). */
function runWithPhase0TruncationSink<R>(sink: Phase0TruncationSink, fn: () => R): R {
  return phase0TruncationScope.run(sink, fn)
}

/** List window bound to one named ceiling; trimming is reported to the active run's truncation sink. */
function phase0ParseCeiling(id: Phase0ParseCeilingId): <T>(xs: readonly T[]) => T[] {
  const cap = PHASE0_DISCOVERY_PARSE_CEILINGS[id]
  return <T>(xs: readonly T[]): T[] => {
    if (xs.length <= cap) return [...xs]
    phase0TruncationScope.getStore()?.(id, cap, xs.length)
    return xs.slice(0, cap)
  }
}

/**
 * Ratchet-tracked item-count windows and word-list patterns (`arbitrary-caps-baseline.json`,
 * `semantic-regex-ratchet.json`) applied by the extracted `phase0/*` modules. They are declared
 * here so the per-file ledgers keep counting every site; the modules reach them via `PHASE0_HOST`.
 */
const capRankedRepoRoutes = phase0ParseCeiling('ranked_repo_routes')
const capJsRequestParams = phase0ParseCeiling('js_request_params')
const capJsonLinkWalkItems = phase0ParseCeiling('json_link_walk_items')
const capXhrShapeParams = phase0ParseCeiling('xhr_shape_params')
const capAllowMethods = phase0ParseCeiling('allow_methods')
const capValidationWalkItems = phase0ParseCeiling('validation_walk_items')
const capValidationFieldHints = phase0ParseCeiling('validation_field_hints')
const capQueryParamNames = phase0ParseCeiling('query_param_names')
const capRouteMapEntryParams = phase0ParseCeiling('route_map_entry_params')
const capRouteMapWalkItems = phase0ParseCeiling('route_map_walk_items')
const capRouteMapHintWalkItems = phase0ParseCeiling('route_map_hint_walk_items')
const capRouteMapParamHints = phase0ParseCeiling('route_map_param_hints')
const capRouteMapHintParamList = phase0ParseCeiling('route_map_hint_param_list')
const capRouteMapDocEntries = phase0ParseCeiling('route_map_doc_entries')
const capRouteMapRankedHints = phase0ParseCeiling('route_map_ranked_hints')
const capOpenApiScopes = phase0ParseCeiling('open_api_scopes')
const capOpenApiRoles = phase0ParseCeiling('open_api_roles')
const capSpaJsRequestSpecs = phase0ParseCeiling('spa_js_request_specs')
const capSpaJsRouteTable = phase0ParseCeiling('spa_js_route_table')
const capSpaAttachedCalls = phase0ParseCeiling('spa_attached_calls')
const capSpaRouteActions = phase0ParseCeiling('spa_route_actions')
const capGraphqlJsFieldNames = phase0ParseCeiling('graphql_js_field_names')
const capGraphqlJsFieldArgs = phase0ParseCeiling('graphql_js_field_args')
const capGraphqlSchemaFields = phase0ParseCeiling('graphql_schema_fields')
const capGraphqlSchemaFieldArgs = phase0ParseCeiling('graphql_schema_field_args')
const capOpenApiTags = phase0ParseCeiling('open_api_tags')
const capOpenApiDeclaredParams = phase0ParseCeiling('open_api_declared_params')
const capCfRayHeader = (s: string): string => s.slice(0, 48)
const capVercelIdHeader = (s: string): string => s.slice(0, 48)
const capAwsWafActionHeader = (s: string): string => s.slice(0, 48)
const capEdgeAuthHeader = (s: string): string => s.slice(0, 48)
const capMergedSpaActions = phase0ParseCeiling('merged_spa_actions')
const capMergedSpaRoles = phase0ParseCeiling('merged_spa_roles')
const capMergedGraphqlArgs = phase0ParseCeiling('merged_graphql_args')
const capProbePlanSample = phase0ParseCeiling('probe_plan_sample')
const capStaticExtractionWarnings = phase0ParseCeiling('static_extraction_warnings')
const capRecordedParams = phase0ParseCeiling('recorded_params')
const capRootHtmlLinks = phase0ParseCeiling('root_html_links')
const capSpecRouteMapEntries = phase0ParseCeiling('spec_route_map_entries')
const capSeedRouteMapEntries = phase0ParseCeiling('seed_route_map_entries')
const capJsBodyKeys = phase0ParseCeiling('js_body_keys')
const capNextServerActions = phase0ParseCeiling('next_server_actions')
const capNextActionId = (s: string): string => s.slice(0, 40)
const capUniqueJsonDocs = phase0ParseCeiling('unique_json_docs')
const capJsonDocListItems = phase0ParseCeiling('json_doc_list_items')
const capJsonDocRouteMapEntries = phase0ParseCeiling('json_doc_route_map_entries')
const capTemplateProtectedPaths = phase0ParseCeiling('template_protected_paths')
const capTemplateApiPaths = phase0ParseCeiling('template_api_paths')
const capCandidateJsonLinks = phase0ParseCeiling('candidate_json_links')
const capCandidateFormInputs = phase0ParseCeiling('candidate_form_inputs')
const capNavSeedPaths = phase0ParseCeiling('nav_seed_paths')
const capCandidateTargets = phase0ParseCeiling('candidate_targets')
const capNavQueue = phase0ParseCeiling('nav_queue')
const capFieldAttachTargets = phase0ParseCeiling('field_attach_targets')
const capAttachedFieldNames = phase0ParseCeiling('attached_field_names')
const capNavCollectionIds = phase0ParseCeiling('nav_collection_ids')
const capTemplateProbeIds = phase0ParseCeiling('template_probe_ids')
const capXmlCandidates = phase0ParseCeiling('xml_candidates')
const capGraphqlRootArgs = phase0ParseCeiling('graphql_root_args')
const capStatefulHtmlLinks = phase0ParseCeiling('stateful_html_links')
const capAsyncConsumers = phase0ParseCeiling('async_consumers')
const capWebhookConsumers = phase0ParseCeiling('webhook_consumers')
const capStorageConsumers = phase0ParseCeiling('storage_consumers')
const capLifecycleSubs = phase0ParseCeiling('lifecycle_subs')
const capParamProbeNames = phase0ParseCeiling('param_probe_names')
const capPrivilegedSurfaceEvent = phase0ParseCeiling('privileged_surface_event')
const capRuntimeSpaRoutes = phase0ParseCeiling('runtime_spa_routes')
const capRuntimeGraphqlFields = phase0ParseCeiling('runtime_graphql_fields')
const capRuntimeOpenApiOps = phase0ParseCeiling('runtime_open_api_ops')
const capResultDynamicPaths = phase0ParseCeiling('result_dynamic_paths')
const capResultDynamicParams = phase0ParseCeiling('result_dynamic_params')
const capStaticDynamicPaths = phase0ParseCeiling('static_dynamic_paths')
const capStaticDynamicParams = phase0ParseCeiling('static_dynamic_params')
const capStageEventFrameworks = phase0ParseCeiling('stage_event_frameworks')
const capCrawlRouteMapEntries = phase0ParseCeiling('crawl_route_map_entries')
const capCrawlDocLinks = phase0ParseCeiling('crawl_doc_links')
const capCrawlCollectionIds = phase0ParseCeiling('crawl_collection_ids')
const GLOBAL_AUTH_GUARD_RE = /\b(?:auth|session|jwt|guard|login|authorize)/i
const XML_HINT_NOISE_TAG_RE = /^(?:error|errors|html|body|head|request|response|root|result|results|message|status|code|detail|details)$/i
const trpcClientCallRe = (): RegExp => /\btrpc[ \t]{0,8}\.[ \t]{0,8}([A-Za-z_$][\w$]{0,63})[ \t]{0,8}\.[ \t]{0,8}([A-Za-z_$][\w$]{0,63})[ \t]{0,8}\.[ \t]{0,8}(?:useQuery|useMutation|useInfiniteQuery|query|mutation|fetch|mutate)\b/g
const RESPONSE_ONLY_FIELD_RE = /^(?:html|output|error|errors|message|messages|ok|success|detail|error_description|authenticated)$/i
const tolerantOpenApiParamRe = (): RegExp => /"name"\s*:\s*"([A-Za-z0-9_.\-\[\]]{1,64})"[\s\S]{0,240}?"in"\s*:\s*"(query|path|header|formData|form|body|cookie)"/g
const JSON_CONFIG_DOC_PATH_RE = /(?:^|\/)(?:config|routes|route-map|manifest|endpoints|links|nav|menu|bootstrap)(?:\.|$)/i
const NON_TEXT_INPUT_TYPE_RE = /^(?:hidden|submit|button|reset|checkbox|radio|file|image)$/i
const INTERESTING_FIELD_NAME_RE = /(url|uri|link|callback|redirect|endpoint|token|role|plan|price|amount|name|query|filter|template)/i
const JSON_COLLECTION_BODY_RE = /"(?:items|data|results|rows|records|list|values)"\s*:\s*\[/
const XMLISH_PATH_RE = /(?:xml|soap|wsdl|saml|rss|atom|svg|import|upload|feed|sitemap)/i
const ASYNC_JOB_PATH_RE = /\/(?:status|poll|result|progress|export|job|task)(?:\/|$)/i
const configBindingUsageRe = (escaped: string): RegExp => new RegExp(`\\[[ \\t]{0,16}${escaped}[ \\t]{0,16}\\][ \\t]{0,16}=`)
const listParamSummaryEndpoints = (storage: Store, runId: string): EndpointRow[] => listEndpointsPaged(storage, runId)
const siblingDerivationRequestedByEnv = (): boolean => /^(?:1|true|on|yes)$/i.test((process.env.KOVO_RECON_SIBLINGS ?? '').trim())
const PARAM_DISCOVERY_ACTIVE_CAP = PHASE0_DISCOVERY_PARSE_CEILINGS.param_discovery_active_probes
/** Removes a dead inferred parameter (the sensitivity differential showed the target never reads it). */
const deleteDeadInferredParam = (
  storage: Store, runId: string, endpointId: string, param: { name: string; location: string },
): void => {
  storage.client.prepare('DELETE FROM endpoint_params WHERE run_id = ? AND endpoint_id = ? AND name = ? AND location = ?')
    .run(runId, endpointId, param.name, param.location)
}
const PHASE0_SURFACE_CLASSIFIER: Phase0SurfaceClassifier = { riskOf: (m, p) => scoreEndpointRisk(m, p), isCsrf: n => CSRF_PARAM_RE.test(n), isObjectId: n => OBJECT_ID_PARAM_RE.test(n), isUseful: (n, l) => isUsefulParamForLocation(n, l) }
const STATIC_ASSET_RE = /\.(?:css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|webm|mp3|zip|tar|gz|pdf)(?:\?|$)/i
// SQL/query fragments that surface as quoted literals in source (for example DB helpers named like
// HTTP verbs). They are never route paths, so structural route extraction must reject them.
const SQL_ROUTE_FRAGMENT_RE = /\b(?:select|insert|update|delete|from|where|join|having|union|values|into|pragma|drop|alter|truncate|limit|offset|order\s+by|group\s+by|create\s+(?:table|index|view))\b/i

/**
 * True when a quoted source literal can plausibly be an HTTP route path. Rejects SQL/query fragments,
 * prose, and other non-path literals while keeping framework token shapes (`:id`, `{id}`, `[id]`).
 */
export function isPathLikeRouteLiteral(raw: string): boolean {
  const literal = raw.trim()
  if (!literal || literal.length > 300) return false
  if (/\s/.test(literal)) return false
  if (/[<>\\"'`]/.test(literal)) return false
  if (/[?#=;,()]/.test(literal)) return false
  if (literal.startsWith('//')) return false
  if (!/^\/?[A-Za-z0-9._~:/@{}\[\]-]+$/.test(literal)) return false
  if (SQL_ROUTE_FRAGMENT_RE.test(literal)) return false
  return true
}
function sanitizePathCandidate(raw: string, baseOrigin: string): string | null {
  if (hasUnexpandedJsTemplateArtifact(raw)) return null
  const clean = sanitizeSameOriginPath(raw, baseOrigin)
  return clean && !hasUnexpandedJsTemplateArtifact(clean) ? clean : null
}

/**
 * Paths that conventionally expose administrative or privileged surface. Used only to surface
 * persona-union discoveries immediately (risk prioritization), never to skip coverage.
 */
export function isPrivilegedPathTemplate(pathTemplate: string): boolean {
  return /(?:^|\/)(?:admin|administrator|internal|debug|audit|staff|manage|management|console|superuser|settings|billing|roles?|permissions?|security|orgs?|tenants?)(?:\/|$)/i.test(pathTemplate)
}

export function scoreEndpointRisk(method: string, pathTemplate: string, sinkKinds: readonly string[] = [], authReq?: string | null): number {
  const lower = pathTemplate.toLowerCase(), mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase())
  let score = mutating ? 60 : 45 // state-mutating methods +15 over the plain read baseline
  if (/(?:admin|internal|debug|billing|invoice|payment|webhook|secret|export|upload|token|auth|oauth|graphql|transfer|refund|role|permission|config|user|org|tenant|order)/.test(lower)) score += 30
  else if (/(?:^|[^a-z])(?:search\w*|streams?|events?|automations?|deploy\w*|promot\w*|builds?|pipelines?|runners?|repos?|repositor\w*|sync\w*|previews?|disputes?|exports?|invit\w*|scim|jobs?|workflows?|integrations?|keys?|members?|sessions?)(?=$|[^a-z])/.test(lower)) score += 20
  // Static assets / liveness probes rank below every API route (never skipped, only de-prioritized).
  else if (!mutating && /(?:^|\/)(?:healthz?|health[_-]?check|readyz?|livez?|ping|favicon[^/]*|robots\.txt|static|assets|_next)(?:\/|$)|\.(?:css|js|map|png|jpe?g|gif|svg|ico|woff2?|ttf)$/.test(lower)) score -= 15
  if (/:[a-zA-Z0-9_]+|\{[a-zA-Z0-9_]+\}/.test(pathTemplate)) score += 8
  if (sinkKinds.length > 0) score += Math.min(20, sinkKinds.length * 7)
  if (authReq === 'none') score += 5
  return Math.max(10, Math.min(100, score))
}

function detectSinksAndGuards(code: string): {
  authRequirement: string | null
  ownershipGuard: string | null
  sinkKinds: string[]
} {
  const authMatch = /\b(requireAuth|authMiddleware|authMw|isAuthenticated|verifyJwt|authenticate|getServerSession|currentUser|@login_required|@PreAuthorize|Depends\([^)]*auth)\b/i.exec(code)
  const ownerMatch = /\b(orgId|tenantId|ownerId|userId\s*===|checkOwnership|authorizeResource|canAccess)\b/.exec(code)
  const sinks: string[] = []
  if (/\b(?:query|execute|rawQuery|\$queryRaw|SELECT\s+.+\s+FROM)\b/i.test(code)) sinks.push('db_query')
  if (/\b(?:fetch|axios|http\.get|requests\.get|urllib|RestTemplate)\b/.test(code)) sinks.push('outbound_fetch')
  if (/\b(?:exec|execSync|spawn|system|popen|subprocess)\b/.test(code)) sinks.push('command_exec')
  if (/\b(?:readFile|writeFile|createReadStream|open\(|send_file|os\.Open)\b/.test(code)) sinks.push('file_io')
  if (/\b(?:redirect|sendRedirect|RedirectResponse)\b/.test(code)) sinks.push('redirect')
  return {
    authRequirement: authMatch ? authMatch[1] : null,
    ownershipGuard: ownerMatch ? ownerMatch[1] : null,
    sinkKinds: [...new Set(sinks)],
  }
}

/**
 * Index Next.js App Router pages ONCE in O(pageBytes) so "use server" functions can link to their
 * importing page route in O(1) average lookup without O(actions * pageBytes) `.includes()` scans (R4-H-16).
 */
function buildServerActionPageRouteInferer(
  sourceEntries: ReadonlyArray<{ rel: string; code: string }>,
): (actionRel: string, actionName: string) => string | undefined {
  interface IndexedNextAppPage {
    readonly rel: string
    readonly pageRoute: string
    readonly repoRoot: string
    readonly tokens: Set<string>
  }
  const nextAppPages: IndexedNextAppPage[] = []
  const pagesByToken = new Map<string, number[]>()
  for (const entry of sourceEntries) {
    const pageMatch = /(?:^|\/)(?:src\/)?app((?:\/[^?#]*)?)\/page\.(?:ts|tsx|js|jsx|mjs)$/i.exec(entry.rel)
    if (!pageMatch) continue
    const rawPageRoute = (pageMatch[1] || '/').replace(/\/\([^)]+\)/g, '') || '/'
    const tokens = indexPageTokens(entry.code)
    const pageIdx = nextAppPages.length
    nextAppPages.push({
      rel: entry.rel,
      pageRoute: normalizeRouteTemplate(rawPageRoute),
      repoRoot: entry.rel.split('/')[0] ?? '',
      tokens,
    })
    for (const tok of tokens) {
      const list = pagesByToken.get(tok)
      if (list) list.push(pageIdx)
      else pagesByToken.set(tok, [pageIdx])
    }
  }
  const inferServerActionPageRoute = (actionRel: string, actionName: string): string | undefined => {
    const fileStem = (actionRel.split('/').pop() ?? '').replace(/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i, '')
    const repoPrefix = actionRel.split('/', 2).join('/')
    const actionRepoRoot = actionRel.split('/')[0] ?? ''
    const actionPages = pagesByToken.get(actionName)
    if (actionPages && actionPages.length > 0) {
      const stemPages = fileStem ? pagesByToken.get(fileStem) : undefined
      if (!fileStem || (stemPages && stemPages.length > 0)) {
        const candidates = stemPages && stemPages.length < actionPages.length ? stemPages : actionPages
        const checkAction = candidates === stemPages
        for (const idx of candidates) {
          const p = nextAppPages[idx]!
          if (
            (p.rel.startsWith(`${repoPrefix}/`) || actionRepoRoot === p.repoRoot)
            && (checkAction ? p.tokens.has(actionName) : (!fileStem || p.tokens.has(fileStem)))
          ) {
            return p.pageRoute
          }
        }
      }
    }
    const appDirMatch = /(?:^|\/)(?:src\/)?app((?:\/[^?#]*)?)\/[^/]+\.(?:ts|tsx|js|jsx|mjs)$/i.exec(actionRel)
    if (appDirMatch) {
      const rawRoute = (appDirMatch[1] || '/').replace(/\/\([^)]+\)/g, '') || '/'
      return normalizeRouteTemplate(rawRoute)
    }
    return undefined
  }
  return inferServerActionPageRoute
}

/** Guard-chain classifiers mirroring the Program Graph's middleware taxonomy. */
const ADMIN_CHAIN_RE = /\b(?:admin\w*|isAdmin|requireAdmin\w*|superuser\w*|staff\w*|role\w*|rbac|permission\w*|privilege\w*|policy\w*|hasRole|hasAuthority)/i
const TENANT_CHAIN_RE = /(?:tenant|organization|organisation|orgId|org_id|account|workspace|membership|ownership|ownerId|owner_id|scopeCheck|belongsTo)/i

const MAX_REPO_GRAPH_FILES = PHASE0_DISCOVERY_PARSE_CEILINGS.repo_graph_files
const MAX_REPO_DOCKERFILES = PHASE0_DISCOVERY_PARSE_CEILINGS.repo_dockerfiles
const MAX_REPO_MANIFESTS = PHASE0_DISCOVERY_PARSE_CEILINGS.repo_manifests
const MAX_REPO_COMPOSE_FILES = PHASE0_DISCOVERY_PARSE_CEILINGS.repo_compose_files
const MAX_REPO_INGRESS_FILES = PHASE0_DISCOVERY_PARSE_CEILINGS.repo_ingress_files
const MAX_REPO_GRAPH_SERVICES = PHASE0_DISCOVERY_PARSE_CEILINGS.repo_graph_services

/**
 * Structural clustering signature. The first path segment (API root) is preserved; deeper
 * literal segments collapse to `{lit}` and parameters to `:p`, so CRUD boilerplate across
 * resources (`/rest/projects/:id`, `/rest/billing-docs/:docId`) shares one cluster. Guard
 * chains are part of the signature: an unguarded sibling must never be sampled away by a
 * guarded representative.
 */
export function astRouteClusterSignature(route: StaticExtractedRoute): string {
  const segments = route.pathTemplate.split('?')[0]!.split('/').filter(Boolean)
  const shape = segments.map((segment, index) => {
    if (/^[:{<]/.test(segment) || segment.startsWith('[')) return ':p'
    return index === 0 ? segment.toLowerCase() : '{lit}'
  }).join('/')
  const guards = [...(route.guards ?? [])].sort().join('>')
  return `${route.framework}|${route.method.toUpperCase()}|/${shape}|${guards}`
}

/**
 * AST-primary route extraction for a mounted/synced repo. Returns `null` when no repository
 * source is present so callers fall back to the regex scanner unchanged.
 */
export function extractRepoProgramGraph(
  input: Parameters<typeof buildRepoProgramGraphExtraction>[0],
): RepoProgramGraphExtraction | null {
  return buildRepoProgramGraphExtraction(input)
}

const JS_RESERVED_BODY_KEYS = /^(?:query|variables|operationName|method|headers|body|mode|credentials|cache|redirect|referrer|integrity|keepalive|signal|url|data|params)$/i

const JSON_LINK_KEYS = /^(?:href|url|uri|link|links|self|next|prev|first|last|path|endpoint|action|resource|target|location|canonical|_links|@id)$/i

/** Parameter-name confidence (0-100) by discovery source; see `scoreParamDiscoveryConfidence`. */
export function paramDiscoveryConfidence(source: string): number {
  return scoreParamDiscoveryConfidence(source)
}

/** JS/UI noise literals that look like names but can never be request parameters. */
const PARAM_NOISE_RE = /^(?:undefined|null|true|false|nan|this|self|window|document|console|function|return|then|catch|finally|length|prototype|constructor|tostring|valueof|hasownproperty|appendchild|addeventlistener|preventdefault|stoppropagation|innerhtml|textcontent|classname|queryselector|queryselectorall|getelementbyid|setattribute|getattribute|removeattribute|classlist|dataset|style|children|props|component|render|mount|unmount|jsx|css)$/i

const SEARCH_ROUTE_HINT = /(?:^|[/_.-])(?:search|searches|lookup|find|filter|query|queries|browse|catalog)(?:$|[/_.-])/i
const FILE_ROUTE_HINT = /(?:^|[/_.-])(?:download|downloads|file|files|asset|assets|view|serve|log|logs|journal|journals|billing[-_]?docs?|document|documents|attachment|attachments|backup|backups|archive|archives)(?:$|[/_.-])/i
const URL_ROUTE_HINT = /(?:^|[/_.-])(?:avatar|avatars|image|images|photo|photos|logo|logos|media|thumbnail|webhook|webhooks|hook|hooks|callback|callbacks|integration|integrations|connector|connectors|proxy|proxies|fetch|remote|link|links|manifest|manifests)(?:$|[/_.-])/i
const REDIRECT_ROUTE_HINT = /(?:^|[/_.-])(?:redirect|return|callback|continue|resume|sso|oauth|authorize|checkout|download|export|next)(?:$|[/_.-])/i
const SPA_ROLE_GUARD_PATTERNS: readonly RegExp[] = [
  /\b(?:requiredRoles?|allowedRoles?|roles?)\s*[:=]\s*\[\s*([^\]]{1,120})\]/g,
  /\b(?:requiredRole|minRole|roleGuard|allowRole)\s*[:=(]\s*["'`]([A-Za-z0-9_:-]{2,32})["'`]/g,
  /\b(?:hasRole|requireRole|checkRole|isRole)\s*\(\s*["'`]([A-Za-z0-9_:-]{2,32})["'`]/g,
  /\b(?:requiresAdmin|requireAdmin|adminOnly|isAdmin|isOwner|isStaff)\b/g,
]
const GQL_PRIVILEGED_FIELD_RE = /(?:admin|internal|role|grant|revoke|impersonat|secret|key|config|billing|export|audit|delete|mutat|transfer|approve)/i

/** Cap for malformed/truncated references only; the lossless JSON/YAML path stays uncapped. */
export const DEFAULT_TOLERANT_OP_CAP: number = PHASE0_DISCOVERY_PARSE_CEILINGS.tolerant_openapi_operations

/** Generous DoS ceiling on stored project API specs per origin (replaces hard 6-spec drop). */
const MAX_DECLARED_SPECS = PHASE0_DISCOVERY_PARSE_CEILINGS.declared_specs_per_origin

/**
 * Offline ingestion of the grey-box API reference (OpenAPI/Swagger) that the harness imported for
 * this project. Every declared operation is kept with its declared method — including DELETE,
 * PATCH and body-only POST routes — without requiring an id segment or a known body field.
 * Deduped by (origin, METHOD, pathTemplate). No network request is made here.
 */
export function ingestDeclaredApiSurface(input: {
  storage: Store
  runId: string
  scopeRevision: number
  origin: string
  dynamicPaths?: Set<string>
  dynamicParams?: Set<string>
}): DeclaredSurfaceSummary {
  return ingestDeclaredApiSurfaceWithDocs(input)
}

/** Throttled `phase0.stage` progress events: a stage advance always emits, repeats at most once a second. */
function createPhase0StageEmitter(run: Phase0RunCtx): Phase0RunCtx['emitPhase0Stage'] {
  const { frameworksDetected, storage, runId } = run
  const stageRank: Record<Phase0StageId, number> = {
    static_ast: 0,
    host_fingerprint: 1,
    crawl_state_graph: 2,
    api_templates: 3,
    auth_privileged: 4,
    param_discovery: 5,
  }
  let maxStageRankSeen = -1
  let lastStageEmitAt = 0
  const emitPhase0Stage = (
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
  ) => {
    const now = Date.now()
    const rank = stageRank[stage]
    const stageAdvanced = rank > maxStageRankSeen
    if (!opts?.force && !stageAdvanced && now - lastStageEmitAt < 1000) return
    if (stageAdvanced) maxStageRankSeen = rank
    lastStageEmitAt = now
    const frameworks = capStageEventFrameworks([...frameworksDetected])
    storage.event(runId, 'phase0.stage', label, {
      stage,
      label,
      ...(opts?.origin ? { origin: opts.origin } : {}),
      ...(opts?.hostsDone !== undefined ? { hostsDone: opts.hostsDone } : {}),
      ...(opts?.hostsTotal !== undefined ? { hostsTotal: opts.hostsTotal } : {}),
      ...(opts?.skippedDeadHost ? { skippedDeadHost: true } : {}),
      ...(opts?.deadHostReason ? { deadHostReason: opts.deadHostReason } : {}),
      endpointsDiscovered: run.endpointsDiscovered,
      paramsDiscovered: run.paramsDiscovered,
      requestsUsed: run.requestsUsed,
      ...(frameworks.length > 0 ? { frameworks } : {}),
    })
  }
  return emitPhase0Stage
}

/** Tier-0 (static only) `phase0.discovery` counts event. */
function emitStaticPhase0DiscoveryCounts(run: Phase0RunCtx): void {
  const { storage, runId, perOriginCap, frameworksDetected, truncations } = run
  storage.event(runId, 'phase0.discovery', 'Phase-0 discovery counts (static only).', {
    requestsUsed: 0,
    perOriginCap,
    endpointsDiscovered: run.endpointsDiscovered,
    paramsDiscovered: run.paramsDiscovered,
    frameworksDetected: [...frameworksDetected],
    ...(truncations.length > 0 ? { truncations } : {}),
  })
}

function phase0OriginDiscoveryCaps(_run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  oc.MAX_PROTECTED_PATHS = PHASE0_DISCOVERY_PARSE_CEILINGS.protected_paths
  oc.MAX_JSON_DOCS = PHASE0_DISCOVERY_PARSE_CEILINGS.json_docs
  oc.MAX_CANDIDATE_PATHS = PHASE0_DISCOVERY_PARSE_CEILINGS.candidate_paths
  oc.MAX_DISCOVERED_TEMPLATES = PHASE0_DISCOVERY_PARSE_CEILINGS.discovered_templates
  oc.MAX_JS_QUEUE = PHASE0_DISCOVERY_PARSE_CEILINGS.js_queue
  oc.MAX_JS_CHUNKS_FETCH = PHASE0_DISCOVERY_PARSE_CEILINGS.js_chunks_fetch
  oc.MAX_JS_ROUTES_PER_CHUNK = PHASE0_DISCOVERY_PARSE_CEILINGS.js_routes_per_chunk
  oc.MAX_JS_REQ_PARAMS_PER_CHUNK = PHASE0_DISCOVERY_PARSE_CEILINGS.js_req_params_per_chunk
  oc.MAX_JS_ROUTE_TABLE_PER_CHUNK = PHASE0_DISCOVERY_PARSE_CEILINGS.js_route_table_per_chunk
  oc.MAX_TRPC_PROCS_PER_CHUNK = PHASE0_DISCOVERY_PARSE_CEILINGS.trpc_procs_per_chunk
}

/**
 * Facade-pinned helpers the extracted `phase0/stages/*` modules call back through. They stay in this
 * file because path-keyed ratchets (arbitrary caps, semantic regex) pin them here; one frozen port
 * keeps the stage modules free of a runtime import cycle back to the facade.
 */
const PHASE0_HOST = Object.freeze({
  astRouteClusterSignature, deleteDeadInferredParam, runWithPhase0TruncationSink,
  ADMIN_CHAIN_RE, ASYNC_JOB_PATH_RE, buildServerActionPageRouteInferer, capAllowMethods, capAsyncConsumers,
  capAttachedFieldNames, capAwsWafActionHeader, capCandidateFormInputs, capCandidateJsonLinks, capCandidateTargets,
  capCfRayHeader, capEdgeAuthHeader, capFieldAttachTargets, capGraphqlJsFieldArgs, capGraphqlJsFieldNames,
  capGraphqlRootArgs, capGraphqlSchemaFieldArgs, capGraphqlSchemaFields, capJsBodyKeys, capJsonDocListItems,
  capJsonDocRouteMapEntries, capJsonLinkWalkItems, capJsRequestParams, capLifecycleSubs, capMergedGraphqlArgs,
  capMergedSpaActions, capMergedSpaRoles, capNavCollectionIds, capNavQueue, capNavSeedPaths, capNextActionId,
  capNextServerActions, capOpenApiDeclaredParams, capOpenApiRoles, capOpenApiScopes, capOpenApiTags,
  capParamProbeNames, capPrivilegedSurfaceEvent, capProbePlanSample, capQueryParamNames, capRankedRepoRoutes,
  capRecordedParams, capResultDynamicParams, capResultDynamicPaths, capRootHtmlLinks, capRouteMapDocEntries,
  capRouteMapEntryParams, capRouteMapHintParamList, capRouteMapHintWalkItems, capRouteMapParamHints,
  capRouteMapRankedHints, capRouteMapWalkItems, capRuntimeGraphqlFields, capRuntimeOpenApiOps, capRuntimeSpaRoutes,
  capSeedRouteMapEntries, capSpaAttachedCalls, capSpaJsRequestSpecs, capSpaJsRouteTable, capSpaRouteActions,
  capSpecRouteMapEntries, capStatefulHtmlLinks, capStaticDynamicParams, capStaticDynamicPaths,
  capStaticExtractionWarnings, capStorageConsumers, capTemplateApiPaths, capTemplateProbeIds,
  capTemplateProtectedPaths, capUniqueJsonDocs, capValidationFieldHints, capValidationWalkItems, capVercelIdHeader,
  capWebhookConsumers, capXhrShapeParams, capXmlCandidates, classifyEdgeProtectionWallResponse, configBindingUsageRe,
  crawlStateGraph, createPhase0StageEmitter, DEFAULT_TOLERANT_OP_CAP, detectSinksAndGuards,
  emitStaticPhase0DiscoveryCounts, extractJsonFieldNames, FILE_ROUTE_HINT, GLOBAL_AUTH_GUARD_RE,
  GQL_PRIVILEGED_FIELD_RE, harvestAllowMethods, INTERESTING_FIELD_NAME_RE, isPathLikeRouteLiteral,
  isPrivilegedPathTemplate, JS_RESERVED_BODY_KEYS, JSON_COLLECTION_BODY_RE, JSON_CONFIG_DOC_PATH_RE, JSON_LINK_KEYS,
  listParamSummaryEndpoints, MAX_DECLARED_SPECS, MAX_REPO_COMPOSE_FILES, MAX_REPO_DOCKERFILES, MAX_REPO_GRAPH_FILES,
  MAX_REPO_GRAPH_SERVICES, MAX_REPO_INGRESS_FILES, MAX_REPO_MANIFESTS, NON_TEXT_INPUT_TYPE_RE,
  PARAM_DISCOVERY_ACTIVE_CAP, PARAM_NOISE_RE, PHASE0_SURFACE_CLASSIFIER, REDIRECT_ROUTE_HINT, RESPONSE_ONLY_FIELD_RE,
  sanitizePathCandidate, scoreEndpointRisk, SEARCH_ROUTE_HINT, siblingDerivationRequestedByEnv,
  SPA_ROLE_GUARD_PATTERNS, STATIC_ASSET_RE, TENANT_CHAIN_RE, tolerantOpenApiParamRe, trpcClientCallRe, URL_ROUTE_HINT,
  XML_HINT_NOISE_TAG_RE, XMLISH_PATH_RE,
})
bindPhase0Host(PHASE0_HOST)
export type Phase0Host = typeof PHASE0_HOST

async function runPhase0OriginStages(run: Phase0RunCtx, origin: string, originIndex: number): Promise<void> {
  const oc = { origin, originIndex } as Phase0OriginCtx
  if (phase0OriginOpen(run, oc)) return
  phase0OriginDiscoveryCaps(run, oc)
  phase0OriginReadHelpers(run, oc)
  phase0OriginResponseObserver(run, oc)
  phase0OriginSafeGet(run, oc)
  phase0OriginParamRecorders(run, oc)
  phase0OriginQueues(run, oc)
  phase0OriginRootSurface(run, oc)
  if (await phase0OriginSeedRoot(run, oc)) return
  phase0ReserveBrowserSlice(run, oc)
  await phase0OriginSeedPool(run, oc)
  if (await phase0OriginJsChunks(run, oc)) return
  await phase0OriginJsonDocsAndTemplates(run, oc)
  await phase0OriginSiblingSurface(run, oc)
  await phase0OriginCandidateProbes(run, oc)
  await phase0OriginNavigation(run, oc)
  await phase0OriginStatefulProbes(run, oc)
  await phase0OriginCrawl(run, oc)
  phase0OriginApiDependencies(run, oc)
  await phase0OriginParamDiscovery(run, oc)
  phase0OriginClose(run, oc)
}

/**
 * Zero-LLM Phase-0 deterministic surface mapper (SPEC-v4 §4.3A).
 * Enforces adaptive per-origin request budget (`computeAdaptivePhase0PerOriginCap`),
 * skips live HTTP at Tier 0, runs 11-framework static route extraction, harvests JS/OpenAPI/GraphQL,
 * synthesizes deduplicated dynamic wordlists, and populates SQLite `endpoints` + `endpoint_params`.
 */
export async function runPhase0Recon(params: Phase0ReconParams): Promise<Phase0ReconResult> {
  const run = { params, host: PHASE0_HOST } as Phase0RunCtx
  const sink: Phase0TruncationSink = (category, cap, observed) => run.noteTruncation?.(category, cap, observed)
  return await runWithPhase0TruncationSink(sink, () => runPhase0ReconStages(run))
}

async function runPhase0ReconStages(run: Phase0RunCtx): Promise<Phase0ReconResult> {
  phase0PrepareRun(run)
  phase0DefineCatalogMergers(run)
  await phase0PrepareRunTelemetry(run)
  await phase0ExtractStaticGraph(run)
  await phase0IngestDeclaredSurface(run)
  const early = phase0StaticOnlyResult(run)
  if (early) return early
  phase0PrepareOriginPool(run)
  await mapOriginsWithConcurrency(
    run.normalizedOrigins,
    async (origin, originIndex) => runPhase0OriginStages(run, origin, originIndex),
    { concurrency: run.originConcurrency, shouldStop: () => run.signal.aborted },
  )
  await phase0FinalizeRun(run)
  phase0PersistRuntimeCatalogs(run)
  return await phase0BuildResult(run)
}

/**
 * Stateful multi-persona SPA explorer (`crawl_state_graph`, SPEC-v4 §4.3A).
 * Crawls anonymous + approved personas through 100%-brokered ScopedBrowser,
 * enforcing maxPages, maxDepth, budgetRemaining, and strict origin scope,
 * and populates SQLite `endpoints` + `endpoint_params` (including CSRF flags,
 * XHR/fetch/GraphQL/Next-Action traffic, postMessage listeners, and key-only storage inventory).
 */
export async function crawlStateGraph(params: CrawlStateGraphParams & Phase0CrawlStreamFields): Promise<CrawlStateGraphResult> {
  const { storage, runId, scopeRevision, browser, grant, signal } = params
  const normalizedOrigin = new URL(params.origin).origin
  const requestedMaxPages = Math.max(1, Math.min(params.maxPages ?? 25, 60))
  const effectiveMaxPages = params.budgetRemaining !== undefined
    ? Math.max(0, Math.min(requestedMaxPages, Math.floor(params.budgetRemaining)))
    : requestedMaxPages
  const maxDepth = Math.max(0, Math.min(params.maxDepth ?? 3, 4))

  const personaList: Array<string | undefined> = [undefined]
  for (const p of params.personas ?? []) {
    if (p && !personaList.includes(p)) personaList.push(p)
  }
  const authenticatedPersonas = personaList.filter((p): p is string => Boolean(p))
  // Reserve most of the page budget for authenticated personas so anonymous pagination cannot
  // starve the views that render authenticated XHR traffic.
  const anonymousPageCap = authenticatedPersonas.length > 0
    ? Math.max(1, Math.floor(effectiveMaxPages * 0.4))
    : effectiveMaxPages

  let pagesVisited = 0
  let endpointsDiscovered = 0
  let paramsDiscovered = 0
  let routeMapEndpoints = 0
  const crawlDynamicPaths = new Set<string>()
  const crawlDynamicParams = new Set<string>()
  const idsByCollection = new Map<string, string[]>()
  const parsedXhrDocuments = new Set<string>()
  const crawlTemplates = new Set<string>()
  const storageKeySet = new Set<string>()
  let hasPostMessageListener = false
  const personasCrawled: string[] = []
  let stoppedReason: string | undefined
  const visibility = new Map<string, Set<string>>()
  const privilegedByKey = new Map<string, { method: string; pathTemplate: string; personas: string[]; reason: string }>()
  const crawlSpaMap = new Map<string, {
    apiCalls: Map<string, { method: string; path: string; surface: ReturnType<typeof classifySurface>; serviceOrigin?: string }>
    stateActions: Set<string>
    personas: Set<string>
  }>()
  const noteCrawlSpaPage = (
    pageTemplate: string,
    who: string,
    call?: { method: string; path: string; serviceOrigin?: string },
    actionText?: string,
  ): void => {
    let entry = crawlSpaMap.get(pageTemplate)
    if (!entry) {
      if (crawlSpaMap.size >= 48) return
      entry = { apiCalls: new Map(), stateActions: new Set(), personas: new Set() }
      crawlSpaMap.set(pageTemplate, entry)
    }
    entry.personas.add(who)
    if (call && entry.apiCalls.size < 10) {
      const key = `${call.serviceOrigin ?? normalizedOrigin}|${call.method}|${call.path}`
      if (!entry.apiCalls.has(key)) {
        entry.apiCalls.set(key, {
          method: call.method,
          path: call.path,
          surface: classifySurface(call.path, call.method),
          ...(call.serviceOrigin && call.serviceOrigin !== normalizedOrigin ? { serviceOrigin: call.serviceOrigin } : {}),
        })
      }
    }
    if (call && /^(?:POST|PUT|PATCH|DELETE)$/i.test(call.method) && entry.stateActions.size < 10) {
      const tail = call.path.split('/').filter(s => s && !/^[:{]/.test(s)).pop()?.toLowerCase()
      if (tail) entry.stateActions.add(tail)
    }
  }

  // Intercepted-query, Next-Action and persona-union lookups must see the whole stored surface.
  // `storage.listEndpoints(runId, { origin })` pages at the store default (500 rows) and silently
  // truncates large apps, so those lookups go through one paged index in the store's stable
  // (risk, coverage, id) order and report a `phase0.crawl_paged` metric.
  const crawlPagedMetric: PagedReadMetric = {
    phase: 'state_graph',
    origin: normalizedOrigin,
    considered: 0,
    used: 0,
    truncated: false,
    reads: 0,
    pages: 0,
  }
  const crawlRouteKey = (method: string, pathTemplate: string): string =>
    `${method.trim().toUpperCase()} ${pathTemplate.trim()}`
  let crawlSurfaceIndex: Map<string, EndpointRow> | null = null
  let crawlPagedKeys = new Set<string>()
  const crawlResolvedKeys = new Set<string>()
  /** Load the full-origin index once; later upserts are folded in by `noteCrawlEndpoint`. */
  const crawlSurface = (): Map<string, EndpointRow> => {
    if (crawlSurfaceIndex) return crawlSurfaceIndex
    const rows = listEndpointsPaged(storage, runId, { origin: normalizedOrigin })
    const index = new Map<string, EndpointRow>()
    const pagedKeys = new Set<string>()
    // Paged order is deterministic (risk desc, coverage asc, id asc); first row wins a duplicate
    // route key so the index keeps the store's priority order and never double-counts a route.
    for (const row of rows) {
      const key = crawlRouteKey(row.method, row.pathTemplate)
      if (!index.has(key)) index.set(key, row)
      pagedKeys.add(key)
    }
    crawlSurfaceIndex = index
    crawlPagedKeys = pagedKeys
    crawlPagedMetric.considered += rows.length
    crawlPagedMetric.reads += 1
    crawlPagedMetric.pages += Math.max(1, Math.ceil(rows.length / ENDPOINT_PAGE_SIZE))
    return index
  }
  /** Keep a freshly upserted row visible to later lookups without re-reading the whole surface. */
  const noteCrawlEndpoint = (row: EndpointRow): EndpointRow => {
    if (crawlSurfaceIndex) crawlSurfaceIndex.set(crawlRouteKey(row.method, row.pathTemplate), row)
    return row
  }
  const findCrawlEndpoint = (method: string, pathTemplate: string): EndpointRow | undefined => {
    const key = crawlRouteKey(method, pathTemplate)
    const hit = crawlSurface().get(key)
    if (hit && crawlPagedKeys.has(key)) crawlResolvedKeys.add(key)
    return hit
  }

  const tagVisibility = (method: string, rawPath: string, who: string): void => {
    const key = accessKey(method, rawPath)
    const set = visibility.get(key) ?? new Set<string>()
    set.add(who)
    visibility.set(key, set)
  }

  const recordFormAndParams = (
    actionRaw: string,
    methodRaw: string,
    inputNames: readonly string[],
    who: string,
  ) => {
    const cleanAction = sanitizePathCandidate(actionRaw || '/', normalizedOrigin)
    if (!cleanAction) return
    const method = (methodRaw || 'GET').toUpperCase()
    const pathTemplate = normalizeRouteTemplate(cleanAction)
    const ep = noteCrawlEndpoint(storage.upsertEndpoint({
      runId,
      scopeRevision,
      origin: normalizedOrigin,
      method,
      pathTemplate,
      source: 'spa_crawl',
      riskScore: scoreEndpointRisk(method, pathTemplate),
    }))
    tagVisibility(method, pathTemplate, who)
    endpointsDiscovered += 1
    for (const name of inputNames) {
      if (!name) continue
      storage.upsertEndpointParam({
        runId,
        endpointId: ep.id,
        name,
        location: method === 'GET' ? 'query' : 'form',
        isCsrf: CSRF_PARAM_RE.test(name),
        isObjectId: OBJECT_ID_PARAM_RE.test(name),
        source: 'spa_crawl',
      })
      paramsDiscovered += 1
    }
  }

  const explorer = new SpaStateExplorer({
    origin: normalizedOrigin, maxDepth, ledgerRows: () => operationLedgerForRun(runId).snapshot().rows,
    clean: raw => { const clean = sanitizePathCandidate(raw, normalizedOrigin); return clean && !STATIC_ASSET_RE.test(clean) ? clean : null },
  })
  for (let personaIndex = 0; personaIndex < personaList.length; personaIndex += 1) {
    const persona = personaList[personaIndex]
    if (signal.aborted) { stoppedReason = 'aborted'; break }
    if (effectiveMaxPages === 0) break
    if (!grant.canRead(normalizedOrigin)) { stoppedReason = 'scope_revoked'; break }

    explorer.beginPersona(persona)
    // Static App Router / JS router-table page seeds join authenticated frontiers (anonymous only when crawling alone).
    if (persona || authenticatedPersonas.length === 0) for (const seed of params.seedPaths ?? []) explorer.enqueue(seed, 1)
    let personaPages = 0
    // Fair per-persona share: no single persona may consume the whole page budget, otherwise the
    // admin/privileged pass never runs and the persona union collapses to persona[0].
    const remainingPages = params.budgetRemaining !== undefined
      ? Math.max(1, effectiveMaxPages - pagesVisited)
      : requestedMaxPages
    const remainingSlots = Math.max(1, personaList.length - personaIndex)
    const fairShare = Math.max(1, Math.floor(remainingPages / remainingSlots))
    const personaPageCap = persona
      ? Math.max(1, Math.min(fairShare, Math.max(1, effectiveMaxPages - pagesVisited)))
      : Math.max(1, Math.min(anonymousPageCap, fairShare, Math.max(1, effectiveMaxPages - pagesVisited)))

    if (params.budgetRemaining !== undefined && pagesVisited >= effectiveMaxPages) break

    let personaTouched = false
    while (personaPages < personaPageCap) {
      if (params.budgetRemaining !== undefined && pagesVisited >= effectiveMaxPages) break
      if (signal.aborted) { stoppedReason = 'aborted'; break }
      if (!grant.canRead(normalizedOrigin)) { stoppedReason = 'scope_revoked'; break }
      // Single frontier: exact-URL dedupe + route-template caps (legacy) or novelty-driven UI states (C14).
      const next = explorer.next()
      if (!next) break

      const who = persona ?? 'anonymous'
      let visit
      try {
        const visitRequest = {
          origin: normalizedOrigin,
          pathAndQuery: next.pathAndQuery,
          persona,
          runId,
          assignmentId: params.assignmentId,
          waitAfterLoadMs: 120,
          interactiveTraversal: params.interactiveTraversal !== false,
          readOnlyMode: params.readOnlyMode !== false,
          ...(params.assetOrigins ? { assetOrigins: params.assetOrigins } : {}),
          ...(params.onExchange ? { onExchange: params.onExchange } : {}),
          ...(params.apqVerifiedReadOnlyHashes?.size ? { apqVerifiedReadOnlyHashes: params.apqVerifiedReadOnlyHashes } : {}),
        }
        const pooledBrowser = browser as unknown as { visitPages?: ScopedBrowser['visitPages'] }
        if (typeof pooledBrowser.visitPages === 'function') {
          const visits = await pooledBrowser.visitPages([visitRequest], grant, signal)
          visit = visits[0]
        } else {
          visit = await browser.visitPage(visitRequest, grant, signal)
        }
        if (!visit) { stoppedReason = 'browser_unavailable'; break }
      } catch (err) {
        if (err instanceof BrokerCircuitOpen && err.scope !== 'route') {
          stoppedReason = 'circuit_open'
          break
        }
        if (err instanceof BrokerDenied) {
          stoppedReason = 'denied'
          break
        }
        continue
      }

      personaTouched = true
      personaPages += 1
      pagesVisited += 1

      // Harvest object IDs from every intercepted XHR/fetch/page exchange for this persona
      // (including anonymous crawl passes) so cross-persona BOLA queues have concrete samples.
      for (const ex of visit.exchanges) {
        if (ex.origin !== normalizedOrigin) continue
        params.onVisitExchange?.(ex, next.pathAndQuery, persona)
        storage.trackExchangeResources({
          runId,
          scopeRevision,
          exchange: ex,
          source: 'spa_crawl',
        })
      }
      if (visit.domSnippet) {
        storage.trackExchangeResources({
          runId,
          scopeRevision,
          exchange: {
            origin: normalizedOrigin,
            method: 'GET',
            pathAndQuery: next.pathAndQuery,
            personaHandle: persona ?? null,
            status: 200,
            mediaType: 'text/html',
            body: visit.domSnippet,
          },
          source: 'spa_crawl',
        })
      }

      // Record visited route
      const routeTemplate = normalizeRouteTemplate(next.pathAndQuery)
      const routeEp = noteCrawlEndpoint(storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin: normalizedOrigin,
        method: 'GET',
        pathTemplate: routeTemplate,
        source: 'spa_crawl',
        authRequirement: persona ? `persona:${persona}` : null,
        riskScore: scoreEndpointRisk('GET', routeTemplate),
      }))
      tagVisibility('GET', routeTemplate, who)
      noteCrawlSpaPage(routeTemplate, who, undefined, routeTemplate)
      endpointsDiscovered += 1

      // Record query params from URL
      try {
        const u = new URL(next.pathAndQuery, normalizedOrigin)
        for (const qk of u.searchParams.keys()) {
          storage.upsertEndpointParam({
            runId,
            endpointId: routeEp.id,
            name: qk,
            location: 'query',
            isCsrf: CSRF_PARAM_RE.test(qk),
            isObjectId: OBJECT_ID_PARAM_RE.test(qk),
            source: 'spa_crawl',
          })
          paramsDiscovered += 1
        }
      } catch { /* ignore */ }

      // Record storage key names ONLY (never values!)
      for (const key of [...visit.localStorageKeys, ...visit.sessionStorageKeys]) {
        if (key) storageKeySet.add(key)
      }
      if (visit.postMessageListeners.count > 0 || visit.postMessageListeners.hasOnMessage) {
        hasPostMessageListener = true
      }

      // Record HTML forms & inputs (including CSRF fields)
      for (const form of visit.forms) {
        recordFormAndParams(form.action, form.method, form.inputNames, who)
      }
      // Also parse raw domSnippet forms in case hidden inputs weren't captured
      if (visit.domSnippet && /<form\b/i.test(visit.domSnippet)) {
        const parsedHtml = await untilCrawlAborted(safeExtractHtmlInWorker(visit.domSnippet, normalizedOrigin, signal), signal)
        for (const f of parsedHtml?.forms ?? []) {
          recordFormAndParams(f.action, f.method, f.inputs, who)
        }
      }

      // Record intercepted XHR / fetch / WebSocket / GraphQL / Next-Action calls, including query
      // parameters and (when the browser record exposes it) request-body shape.
      const intercepted = [...visit.xhrRequests, ...(visit.allRequests ?? [])]
      const pageDocs: Array<{ entries: RouteMapEntry[]; ids: string[]; links: string[]; detailPaths: string[] }> = []
      for (const req of intercepted) {
        if (req.origin !== normalizedOrigin) continue
        if (!['xhr', 'fetch', 'websocket'].includes(req.resourceType) && !/\/api\/|\/graphql|\/trpc/i.test(req.url)) {
          continue
        }
        const clean = sanitizePathCandidate(req.url, normalizedOrigin)
        if (!clean || STATIC_ASSET_RE.test(clean)) continue
        // Same-origin JSON bodies captured by the scoped browser may be route maps/config tables or
        // navigation listings: expand them structurally instead of only recording the call itself.
        const bodyPreview = (req as { bodyPreview?: string }).bodyPreview
        if (bodyPreview) {
          const docKey = `${clean.split('?')[0]}|${bodyPreview.length}|${bodyPreview.slice(0, 48)}`
          if (!parsedXhrDocuments.has(docKey) &&
              (/json|yaml/i.test(req.mediaType ?? '') || /^\s*[{[]/.test(bodyPreview.slice(0, 64)))) {
            parsedXhrDocuments.add(docKey)
            const doc = await untilCrawlAborted(safeParseJsonOrYamlInWorker(bodyPreview, signal), signal)
            if (doc && typeof doc === 'object') {
              const expanded = parseRouteMapDoc(
                bodyPreview, normalizedOrigin, storage, runId, scopeRevision, crawlDynamicPaths, crawlDynamicParams,
                { parsedDoc: doc },
              )
              endpointsDiscovered += expanded.endpoints
              paramsDiscovered += expanded.params
              routeMapEndpoints += expanded.endpoints
              const ids = extractJsonRecordIds(bodyPreview)
              const entries = capCrawlRouteMapEntries(harvestRouteMapDocument(doc))
              const isCollection = /"(?:items|data|results|rows|records|list|values)"\s*:\s*\[/.test(bodyPreview)
              pageDocs.push({
                entries,
                ids,
                links: extractJsonLinkTargets(bodyPreview, normalizedOrigin),
                detailPaths: isCollection && ids[0]
                  ? [`${(clean.split('?')[0] || '/').replace(/\/+$/, '')}/${encodeURIComponent(ids[0])}`]
                  : [],
              })
              for (const entry of entries) {
                if (entry.method !== 'GET' && entry.method !== 'HEAD') continue
                const tmpl = normalizeDiscoveryTemplate(entry.path)
                if (/:[A-Za-z_][A-Za-z0-9_-]*/.test(tmpl)) crawlTemplates.add(tmpl)
              }
              if (ids.length > 0) {
                idsByCollection.set(normalizeDiscoveryTemplate(clean.split('?')[0] || '/'), ids)
              }
            }
          }
        }
        const record = req as { body?: unknown; postData?: unknown }
        const rawBody = typeof record.body === 'string' ? record.body : typeof record.postData === 'string' ? record.postData : null
        const shape = inferXhrRequestShape({ url: req.url, method: req.method, body: rawBody })
        if (!shape || hasUnexpandedJsTemplateArtifact(shape.path)) continue
        const tmpl = normalizeRouteTemplate(shape.path)
        if (hasUnexpandedJsTemplateArtifact(tmpl)) continue
        const src: EndpointSource = /graphql|trpc/i.test(tmpl) ? 'graphql' : 'spa_crawl'
        const ep = noteCrawlEndpoint(storage.upsertEndpoint({
          runId,
          scopeRevision,
          origin: normalizedOrigin,
          method: shape.method,
          pathTemplate: tmpl,
          source: src,
          authRequirement: persona ? `persona:${persona}` : null,
          riskScore: scoreEndpointRisk(shape.method, tmpl),
        }))
        tagVisibility(shape.method, tmpl, who)
        noteCrawlSpaPage(routeTemplate, who, { method: shape.method, path: tmpl }, tmpl)
        endpointsDiscovered += 1
        for (const p of shape.params) {
          storage.upsertEndpointParam({
            runId,
            endpointId: ep.id,
            name: p.name,
            location: p.location,
            isCsrf: CSRF_PARAM_RE.test(p.name),
            isObjectId: OBJECT_ID_PARAM_RE.test(p.name),
            source: 'spa_crawl',
          })
          paramsDiscovered += 1
        }
      }
      // Broker exchanges expose the concrete query string of every intercepted call even when the
      // browser record only carries the URL; keep those parameter names too.
      for (const ex of visit.exchanges) {
        if (ex.origin !== normalizedOrigin) continue
        const tmpl = normalizeRouteTemplate(ex.pathAndQuery)
        const known = findCrawlEndpoint(ex.method, tmpl)
        if (known) {
          const shape = inferXhrRequestShape({ url: ex.pathAndQuery, method: ex.method })
          for (const p of shape?.params ?? []) {
            if (p.location !== 'query') continue
            storage.upsertEndpointParam({
              runId,
              endpointId: known.id,
              name: p.name,
              location: 'query',
              isCsrf: CSRF_PARAM_RE.test(p.name),
              isObjectId: OBJECT_ID_PARAM_RE.test(p.name),
              source: 'spa_crawl',
            })
            paramsDiscovered += 1
          }
        }
        const nextAction = ex.reqHeaders['next-action']
        if (nextAction) {
          noteCrawlEndpoint(storage.upsertEndpoint({
            runId,
            scopeRevision,
            origin: normalizedOrigin,
            method: ex.method.toUpperCase(),
            pathTemplate: tmpl,
            source: 'spa_crawl',
            framework: 'nextjs',
            sinkKinds: ['server_action'],
            riskScore: 88,
          }))
          endpointsDiscovered += 1
          const actionEp = findCrawlEndpoint(ex.method, tmpl)
          if (actionEp) {
            storage.upsertEndpointParam({
              runId,
              endpointId: actionEp.id,
              name: 'Next-Action',
              location: 'header',
              isCsrf: false,
              isObjectId: false,
              source: 'spa_crawl',
            })
          }
        }
      }

      // Enqueue same-origin links strictly within maxDepth
      if (explorer.observe(next, visit) && next.depth < maxDepth) {
        const enqueuePath = (rawPath: string) => explorer.enqueue(rawPath, next.depth + 1)
        for (const href of visit.links) enqueuePath(href)
        // JSON navigation/detail responses: follow HATEOAS links and walk collection ids into the
        // templated detail routes the same documents advertise.
        for (const doc of pageDocs) {
          for (const link of capCrawlDocLinks(doc.links)) enqueuePath(link)
          for (const detailPath of doc.detailPaths) enqueuePath(detailPath)
          for (const entry of doc.entries) {
            if (entry.method !== 'GET' && entry.method !== 'HEAD') continue
            const tmpl = normalizeDiscoveryTemplate(entry.path)
            if (!/:|\{/.test(tmpl)) { enqueuePath(entry.path); continue }
          }
        }
        // Templates learned on an earlier page become probeable once a listing supplied record ids.
        for (const tmpl of crawlTemplates) {
          const templateMatch = /^(.*?)\/:[A-Za-z_][A-Za-z0-9_-]*(.*)$/.exec(tmpl)
          if (!templateMatch) continue
          const [, base = '', rest = ''] = templateMatch
          for (const id of capCrawlCollectionIds(idsByCollection.get(normalizeDiscoveryTemplate(base)) ?? [])) {
            enqueuePath(`${base}/${encodeURIComponent(id)}${rest}`)
          }
        }
      }
    }

    if (personaTouched) personasCrawled.push(persona ?? 'anonymous')
    if (stoppedReason === 'circuit_open' || stoppedReason === 'scope_revoked' || stoppedReason === 'aborted') {
      break
    }
  }

  // C14: SPA operations fold onto their TRUE origin (API-only origins included); `role_restricted` needs a paired proof.
  const ledgerFold = explorer.ledgerFold(), pairedRoleKeys = explorer.roleRestrictedKeys()
  endpointsDiscovered += persistLedgerFold(ledgerFold, {
    storage, runId, scopeRevision, source: 'spa_crawl', canRead: o => grant.canRead(o), riskScore: scoreEndpointRisk }).endpoints
  const visibleToPersonas: Record<string, string[]> = {}
  for (const [key, set] of visibility) {
    const spaceAt = key.indexOf(' ')
    const method = key.slice(0, spaceAt)
    const pathTemplate = key.slice(spaceAt + 1)
    const personas = [...set].sort()
    visibleToPersonas[key] = personas
    const rolePersonas = personas.filter(handle => handle !== 'anonymous')
    const reasons = privilegeReasons({ key, personas, privilegedPath: isPrivilegedPathTemplate(pathTemplate), minPersonas: 1, paired: pairedRoleKeys })
    if (reasons.length === 0) continue
    privilegedByKey.set(key, { method, pathTemplate, personas, reason: reasons.join('+') })
    try {
      const existing = findCrawlEndpoint(method, pathTemplate)
      if (existing) {
        noteCrawlEndpoint(storage.upsertEndpoint({
          runId,
          scopeRevision,
          origin: normalizedOrigin,
          method,
          pathTemplate,
          source: existing.source,
          authRequirement: rolePersonas.map(handle => `persona:${handle}`).join(',') || null,
          riskScore: isPrivilegedPathTemplate(pathTemplate) ? Math.max(existing.riskScore, 85) : existing.riskScore,
        }))
      }
    } catch { /* visibility tagging is best-effort */ }
  }
  const privilegedEndpoints = [...privilegedByKey.values()]
  if (privilegedEndpoints.length > 0) {
    storage.event(runId, 'phase0.privileged_surface',
      `Persona union surfaced ${privilegedEndpoints.length} privileged/role-restricted route(s).`,
      { origin: normalizedOrigin, routes: capPrivilegedSurfaceEvent(privilegedEndpoints) })
  }
  // Crawl-read accounting: `considered` is every stored row the index paged through, `used` is the
  // distinct route keys a lookup resolved from it, and `truncated` is always false because the read
  // pages until a short page proves completeness. Routes inserted during the crawl are folded into
  // the index without re-paging, so they never inflate `used` beyond what the paged read supplied.
  crawlPagedMetric.used = crawlResolvedKeys.size
  if (crawlPagedMetric.reads > 0) {
    storage.event(runId, 'phase0.crawl_paged',
      `State-graph crawl read ${crawlPagedMetric.considered} endpoint row(s) across ${crawlPagedMetric.pages} page(s); ${crawlPagedMetric.used} route(s) resolved.`,
      crawlPagedMetric)
  }

  const spaRoutes: RuntimeSpaRoute[] = []
  for (const [pagePath, entry] of crawlSpaMap) {
    const apiCalls = [...entry.apiCalls.values()]
    const stateActions = [...entry.stateActions]
    const personas = [...entry.personas]
    const rolePersonas = personas.filter(p => p !== 'anonymous')
    const requiredRoles: string[] = []
    if (privilegeReasons({ key: accessKey('GET', pagePath), personas, privilegedPath: false, minPersonas: 1, paired: pairedRoleKeys }).length > 0) {
      for (const handle of rolePersonas) requiredRoles.push(handle)
    } else if (isPrivilegedPathTemplate(pagePath)) {
      requiredRoles.push('admin')
    }
    if (apiCalls.length === 0 && stateActions.length === 0 && requiredRoles.length === 0) continue
    spaRoutes.push({
      path: pagePath,
      serviceOrigin: normalizedOrigin,
      ...(apiCalls.length > 0 ? { apiCalls } : {}),
      ...(stateActions.length > 0 ? { stateActions } : {}),
      ...(requiredRoles.length > 0 ? { requiredRoles } : {}),
    })
  }

  return {
    origin: normalizedOrigin,
    pagesVisited,
    endpointsDiscovered,
    paramsDiscovered,
    storageKeys: [...storageKeySet],
    hasPostMessageListener,
    personasCrawled,
    routeMapEndpoints,
    visibleToPersonas,
    ...(crawlPagedMetric.reads > 0 ? { crawlPaged: { ...crawlPagedMetric } } : {}),
    ...(privilegedEndpoints.length > 0 ? { privilegedEndpoints } : {}),
    ...(spaRoutes.length > 0 ? { spaRoutes } : {}),
    roleRestrictedKeys: [...pairedRoleKeys].sort(), spaExplorer: explorer.summary(),
    ...(stoppedReason ? { stoppedReason } : {}),
  }
}

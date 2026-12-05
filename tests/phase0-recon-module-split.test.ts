/**
 * Phase-0 recon module split: `phase0-recon.ts` stays the backward-compatible facade while the
 * per-origin pipeline runs as sequential stage functions over typed run/origin contexts
 * (`phase0/context.ts`, `phase0/stages/*`). These checks pin the facade's public bindings to the
 * extracted modules and exercise the origin-open stage's early exits.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import * as facade from '../src/server/discovery/providers/phase0-recon.ts'
import type {
  Phase0OriginCtx,
  Phase0RunCtx,
} from '../src/server/discovery/providers/phase0/context.ts'
import * as declaredSurface from '../src/server/discovery/providers/phase0/declared-surface.ts'
import { phase0Host } from '../src/server/discovery/providers/phase0/host.ts'
import * as jsHarvest from '../src/server/discovery/providers/phase0/js-harvest.ts'
import * as jsParams from '../src/server/discovery/providers/phase0/js-params.ts'
import * as jsonHarvest from '../src/server/discovery/providers/phase0/json-harvest.ts'
import * as openApiDoc from '../src/server/discovery/providers/phase0/openapi-doc.ts'
import * as paramDiscovery from '../src/server/discovery/providers/phase0/param-discovery.ts'
import * as originRuntime from '../src/server/discovery/providers/phase0/origin-runtime.ts'
import * as paramProvenance from '../src/server/discovery/providers/phase0/param-provenance.ts'
import * as programGraphMerge from '../src/server/discovery/providers/phase0/program-graph-merge.ts'
import * as repoFiles from '../src/server/discovery/providers/phase0/repo-files.ts'
import * as repoGraph from '../src/server/discovery/providers/phase0/repo-graph.ts'
import * as routeClusters from '../src/server/discovery/providers/phase0/route-clusters.ts'
import * as routeMap from '../src/server/discovery/providers/phase0/route-map.ts'
import * as routeRanking from '../src/server/discovery/providers/phase0/route-ranking.ts'
import * as runtimeCatalogs from '../src/server/discovery/providers/phase0/runtime-catalogs.ts'
import * as staticRoutes from '../src/server/discovery/providers/phase0/static-routes.ts'
import * as surfaceCatalog from '../src/server/discovery/providers/phase0/surface-catalog.ts'
import { phase0OriginOpen } from '../src/server/discovery/providers/phase0/stages/origin-setup.ts'

const ORIGIN = 'https://app.example.test'

/** Every runtime export the facade carried before the split (values only; types are erased). */
const FACADE_VALUE_EXPORTS = [
  'DEFAULT_TOLERANT_OP_CAP',
  'ENDPOINT_PAGE_SIZE',
  'astRouteClusterSignature',
  'attachCodeSlicesToPhase0Hypotheses',
  'bodyStructuralSignature',
  'buildRuntimeGraphqlCatalogFromSchema',
  'compareDiscoveredParams',
  'computeAdaptivePhase0PerOriginCap',
  'countTolerantOpenApiOperations',
  'crawlStateGraph',
  'deriveResponseFieldParams',
  'emptyCodeSliceSummary',
  'extractAssetReferences',
  'extractHtmlLinksAndScripts',
  'extractJsModuleImports',
  'extractJsonFieldNames',
  'extractJsonLinkTargets',
  'extractJsonRecordIds',
  'extractRepoProgramGraph',
  'extractRepoProgramGraphInWorker',
  'extractRuntimeGraphqlFieldsFromJs',
  'extractRuntimeSpaRoutesFromJs',
  'extractStaticFrameworkRoutes',
  'extractXmlHintTags',
  'harvestAllowMethods',
  'harvestConfigParamBindings',
  'harvestJsRequestParams',
  'harvestJsRouteTable',
  'harvestRouteMapDocument',
  'harvestRouteMapParamHints',
  'harvestTolerantOpenApiOperations',
  'harvestTrpcProcedures',
  'harvestValidationFieldHints',
  'hasPrototypePollutionSegment',
  'hasUnexpandedJsTemplateArtifact',
  'inferXhrRequestShape',
  'ingestDeclaredApiSurface',
  'ingestDeclaredApiSurfaceAsync',
  'isPathLikeRouteLiteral',
  'isPrivilegedPathTemplate',
  'isSoftNotFound',
  'isUsefulParamForLocation',
  'isUsefulParamName',
  'listEndpointsPaged',
  'mergeStaticRouteExtractions',
  'normalizeDiscoveryTemplate',
  'orderDiscoveredParams',
  'paramCandidatesFromRedirect',
  'paramDiscoveryConfidence',
  'paramProvenanceOfSource',
  'paramSourceSensitivityPassed',
  'parseJsonOrYaml',
  'parseOpenApiDoc',
  'parseRouteMapDoc',
  'parseYamlLikeDocument',
  'rankAndClusterAstRoutes',
  'readRepoManifests',
  'resolveSpaCrawlMaxPages',
  'routeParamVocabulary',
  'runPhase0Recon',
  'scoreEndpointRisk',
  'sliceRouteOnDemand',
  'summarizeParamDiscovery',
] as const

function grantFor(allowed: boolean): Grant {
  return { canRead: () => allowed } as unknown as Grant
}

function runCtx(opts: { aborted?: boolean; allowed?: boolean }): {
  run: Phase0RunCtx
  stages: string[]
} {
  const controller = new AbortController()
  if (opts.aborted) controller.abort()
  const stages: string[] = []
  const run = {
    signal: controller.signal,
    grant: grantFor(opts.allowed ?? true),
    hostsTotal: 2,
    hostsDone: 0,
    hostsStarted: 0,
    stoppedReason: null,
    emitPhase0Stage: (stage: string) => {
      stages.push(stage)
    },
  } as unknown as Phase0RunCtx
  return { run, stages }
}

describe('phase0-recon facade keeps its public surface', () => {
  test('every pre-split runtime export is still exported from the facade', () => {
    const exported = facade as unknown as Record<string, unknown>
    for (const name of FACADE_VALUE_EXPORTS)
      assert.notEqual(exported[name], undefined, `${name} missing from facade`)
  })

  test('re-exported helpers are the same bindings as the extracted modules', () => {
    assert.equal(facade.normalizeDiscoveryTemplate, jsHarvest.normalizeDiscoveryTemplate)
    assert.equal(facade.harvestJsRouteTable, jsHarvest.harvestJsRouteTable)
    assert.equal(
      facade.computeAdaptivePhase0PerOriginCap,
      originRuntime.computeAdaptivePhase0PerOriginCap,
    )
    assert.equal(facade.resolveSpaCrawlMaxPages, originRuntime.resolveSpaCrawlMaxPages)
    assert.equal(facade.isSoftNotFound, paramProvenance.isSoftNotFound)
    assert.equal(facade.mergeStaticRouteExtractions, programGraphMerge.mergeStaticRouteExtractions)
    assert.equal(facade.readRepoManifests, repoFiles.readRepoManifests)
    assert.equal(
      facade.attachCodeSlicesToPhase0Hypotheses,
      routeRanking.attachCodeSlicesToPhase0Hypotheses,
    )
    assert.equal(facade.listEndpointsPaged, surfaceCatalog.listEndpointsPaged)
    assert.equal(facade.ENDPOINT_PAGE_SIZE, surfaceCatalog.ENDPOINT_PAGE_SIZE)
  })
})

describe('extracted phase0 modules reach the facade-pinned helpers through the bound host', () => {
  test('moved functions are re-exported from the facade as the same bindings', () => {
    const pairs: Array<[unknown, unknown]> = [
      [facade.extractStaticFrameworkRoutes, staticRoutes.extractStaticFrameworkRoutes],
      [facade.extractRepoProgramGraphInWorker, repoGraph.extractRepoProgramGraphInWorker],
      [facade.rankAndClusterAstRoutes, routeClusters.rankAndClusterAstRoutes],
      [facade.harvestJsRequestParams, jsParams.harvestJsRequestParams],
      [facade.harvestTrpcProcedures, jsParams.harvestTrpcProcedures],
      [facade.extractJsonRecordIds, jsonHarvest.extractJsonRecordIds],
      [facade.harvestAllowMethods, jsonHarvest.harvestAllowMethods],
      [facade.summarizeParamDiscovery, paramDiscovery.summarizeParamDiscovery],
      [facade.isUsefulParamName, paramDiscovery.isUsefulParamName],
      [facade.harvestRouteMapDocument, routeMap.harvestRouteMapDocument],
      [facade.extractRuntimeSpaRoutesFromJs, runtimeCatalogs.extractRuntimeSpaRoutesFromJs],
      [facade.parseOpenApiDoc, openApiDoc.parseOpenApiDoc],
      [facade.harvestTolerantOpenApiOperations, openApiDoc.harvestTolerantOpenApiOperations],
      [facade.ingestDeclaredApiSurfaceAsync, declaredSurface.ingestDeclaredApiSurfaceAsync],
    ]
    for (const [viaFacade, viaModule] of pairs) assert.equal(viaFacade, viaModule)
  })

  test('the bound host is the frozen facade port and exposes its pinned helpers', () => {
    const host = phase0Host()
    assert.ok(Object.isFrozen(host))
    assert.equal(host.scoreEndpointRisk, facade.scoreEndpointRisk)
    assert.equal(host.isPrivilegedPathTemplate, facade.isPrivilegedPathTemplate)
    assert.equal(host.crawlStateGraph, facade.crawlStateGraph)
    assert.equal(host.DEFAULT_TOLERANT_OP_CAP, facade.DEFAULT_TOLERANT_OP_CAP)
  })

  test('moved code applies the facade word lists and count windows unchanged', () => {
    assert.equal(facade.isUsefulParamName('undefined'), false)
    assert.equal(facade.isUsefulParamName('accountId'), true)
    const allow = facade.harvestAllowMethods({
      allow: 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD, TRACE, CONNECT, PURGE',
    })
    assert.ok(allow.length <= 6, `Allow-header methods stay windowed (got ${allow.length})`)
    assert.ok(!allow.includes('OPTIONS') && !allow.includes('HEAD'))
    assert.deepEqual(facade.paramDiscoveryConfidence('observed:url_query'), 95)
  })
})

describe('phase0 origin-open stage', () => {
  test('an aborted run stops the origin before it is counted as started', () => {
    const { run, stages } = runCtx({ aborted: true })
    const oc = { origin: ORIGIN, originIndex: 0 } as Phase0OriginCtx
    assert.equal(phase0OriginOpen(run, oc), true)
    assert.equal(run.stoppedReason, 'aborted')
    assert.equal(run.hostsStarted, 0)
    assert.deepEqual(stages, [])
  })

  test('a revoked scope counts the origin as done and halts it', () => {
    const { run, stages } = runCtx({ allowed: false })
    const oc = { origin: ORIGIN, originIndex: 0 } as Phase0OriginCtx
    assert.equal(phase0OriginOpen(run, oc), true)
    assert.equal(run.stoppedReason, 'scope_revoked')
    assert.equal(run.hostsDone, 1)
    assert.deepEqual(stages, [])
  })

  test('an in-scope origin starts with fresh per-origin state shared through the context', () => {
    const { run, stages } = runCtx({})
    const oc = { origin: ORIGIN, originIndex: 0 } as Phase0OriginCtx
    assert.equal(phase0OriginOpen(run, oc), undefined)
    assert.equal(run.hostsStarted, 1)
    assert.equal(run.stoppedReason, null)
    assert.deepEqual(stages, ['host_fingerprint'])
    assert.equal(oc.originUsed, 0)
    assert.equal(oc.originHalted, false)
    assert.equal(oc.jsCursor.i, 0)
    oc.jsQueue.push('/static/app.js')
    assert.deepEqual(oc.jsQueue, ['/static/app.js'])
    assert.deepEqual(oc.evidenceFor('/api/items/:id').fields, new Set())
    assert.equal(
      oc.evidenceFor('/api/items/:id'),
      oc.evidenceFor('/api/items/:id'),
      'evidence is memoized per template',
    )
  })
})

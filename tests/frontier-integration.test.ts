/**
 * Frontier integration (Council 7 Plan B2): FrontierStore/MemoryFrontier + FrontierLedger + focused 1-item dossier selection run
 * end-to-end on the Option-7 asset-owner path (`AssetFrontier` / `drainAssetFrontier`), and `--no-llm` + agentic share
 * the same slot-frontier primitives (`executeMatrixSweep` -> `formatMatrixSweepSummary` -> `matrixSweepFrontierCoverage`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { triageCrownJewelAssetsDetailed, type CodeAuditHypothesis } from '../src/server/engine/asset-triage.ts'
import { enrichMatrixSweepRoutes, runOption7MatrixSweepPipeline, seedAuthenticatedBaselines } from '../src/server/engine/matrix-sweep-confirm.ts'
import { runOption7V9Engine } from '../src/server/engine/option7-coordinator.ts'
import { executeMatrixSweep, formatMatrixSweepSummary, type MatrixSweepHttpRequest, type MatrixSweepHttpResponse } from '../src/server/engine/matrix-sweep.ts'
import {
  AssetFrontier, drainAssetFrontier, frontierTelemetry, isFrontierV2Enabled, matrixSweepFrontierCoverage, MATRIX_SLOT_CAP_ID,
  MATRIX_SLOT_UNROUTABLE_GUARD_ID, operationFrontierId, TRIAGE_WAVE_CAP_ID,
} from '../src/server/engine/option7-frontier-wiring.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const ORIGIN = 'http://127.0.0.1:4999'
const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org-a:owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [ORIGIN] },
  { id: 'org-a:member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [ORIGIN] },
  { id: 'org-b:owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [ORIGIN] },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})

const DOMAINS = [
  'alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf', 'hotel', 'india', 'juliet', 'kilo', 'lima', 'mike', 'november', 'oscar',
  'papa', 'quebec', 'romeo', 'sierra', 'tango', 'uniform', 'victor', 'whiskey', 'xray', 'yankee', 'zulu', 'ember', 'quartz', 'nimbus', 'cobalt',
]

/** 300 distinct operations: 30 opaque resource domains x 10 operations (REST + tRPC), plus one code-audit hypothesis on 6 domains. */
function surface300(): { routes: GridRoute[]; hyps: CodeAuditHypothesis[] } {
  const routes: GridRoute[] = []
  for (const d of DOMAINS) {
    routes.push(
      route('GET', `/api/${d}/items`), route('POST', `/api/${d}/items`), route('GET', `/api/${d}/items/:id`), route('PUT', `/api/${d}/items/:id`),
      route('DELETE', `/api/${d}/items/:id`), route('GET', `/api/${d}/items/:id/history`), route('POST', `/api/${d}/items/:id/share`),
      route('GET', `/api/${d}/settings`), route('GET', `/api/trpc/${d}.get`), route('POST', `/api/trpc/${d}.delete`),
    )
  }
  const hyps = DOMAINS.slice(0, 6).map((d, i): CodeAuditHypothesis => ({ id: `h_${d}`, origin: ORIGIN, method: 'PUT', pathTemplate: `/api/${d}/items/:id`, summary: `guard gap ${i}`, priority: 60 }))
  return { routes, hyps }
}

test('300-op surface: AssetFrontier + FrontierLedger account every operation with zero silent drops (default flag-off path)', async () => {
  const { routes, hyps } = surface300()
  assert.equal(new Set(routes.map(r => operationFrontierId(r))).size, 300)
  const triage = triageCrownJewelAssetsDetailed({ routes, principals: [...PRINCIPALS], codeAuditHypotheses: hyps })
  assert.ok(triage.omittedAssetCards.length > 0, 'the triage wave size leaves an omitted tail')
  assert.equal(triage.omittedAssetCards.length, triage.omittedAssets.length)
  assert.equal(new Set([...triage.assets, ...triage.omittedAssetCards].flatMap(a => a.routes.map(operationFrontierId))).size, 300, 'every operation sits in a triaged card')

  const frontier = new AssetFrontier({ triage, frontierV2: false })
  const order: string[] = []
  const snap = await drainAssetFrontier(frontier, { concurrency: 4, stopReason: () => null, runAsset: async ({ asset }) => { order.push(asset.assetId); await Promise.resolve(); return { confirmed: false } } })
  assert.deepEqual([...order].sort(), triage.assets.map(a => a.assetId).sort(), 'flag-off runs exactly the triage wave')
  assert.deepEqual(order.slice(0, 4), triage.assets.slice(0, 4).map(a => a.assetId), 'best-first pull reproduces the triage wave order')
  const ops = snap.operations.totals
  assert.equal(snap.operations.discoveredTotal, 300)
  assert.equal(ops.queued + ops.inFlight, 0)
  assert.equal(ops.probed + ops.physicallyTruncated + ops.droppedByArbitraryCap, 300, 'all 300 ops accounted for in the FrontierLedger')
  assert.ok(ops.droppedByArbitraryCap > 0 && snap.operations.droppedByArbitraryCapById[TRIAGE_WAVE_CAP_ID] === ops.droppedByArbitraryCap, 'the omitted tail is attributed to the wave cap, never silent')
  assert.equal(snap.assets.discoveredTotal, triage.assets.length + triage.omittedAssetCards.length)
  assert.equal(snap.assets.totals.probed, triage.assets.length)
  assert.ok(snap.focusedSelections > 0)
  assert.equal(snap.focusedSelections, triage.assets.filter(a => (a.codeAuditHypotheses?.length ?? 0) === 1).length, 'single-hypothesis assets are selected as focused 1-item dossiers')
})

test('KOVO_FRONTIER_V2 drains the omitted tail through the durable SQLite FrontierStore: all 300 ops probed, stop reasons preserved', async () => {
  assert.equal(isFrontierV2Enabled({}), false, 'default OFF')
  assert.equal(isFrontierV2Enabled({ KOVO_FRONTIER_V2: '1' }), true)
  const { routes, hyps } = surface300()
  const triage = triageCrownJewelAssetsDetailed({ routes, principals: [...PRINCIPALS], codeAuditHypotheses: hyps })
  const total = triage.assets.length + triage.omittedAssetCards.length

  const v2 = new AssetFrontier({ triage, frontierV2: true, store: { db: ':memory:', runId: 'c7-run' } })
  const seen = new Set<string>()
  const snap = await drainAssetFrontier(v2, { concurrency: 4, stopReason: () => null, runAsset: async ({ asset }) => { assert.ok(!seen.has(asset.assetId), 'no asset is pulled twice'); seen.add(asset.assetId); return { confirmed: asset.assetId === triage.assets[0]!.assetId } } })
  assert.equal(seen.size, total)
  assert.equal(snap.operations.totals.probed, 300)
  assert.equal(snap.operations.droppedByArbitraryCap + snap.operations.totals.physicallyTruncated, 0)
  assert.equal(snap.assets.totals.confirmed, 1)
  assert.equal(snap.operations.stopReason, 'frontier_exhausted')

  // A physical run envelope stops the drain: the remainder stays QUEUED (visible), never dropped.
  const stopped = new AssetFrontier({ triage, frontierV2: true })
  let pulls = 0
  const cut = await drainAssetFrontier(stopped, { concurrency: 2, stopReason: () => (pulls >= 5 ? 'budget_usd' : null), runAsset: async () => { pulls += 1; return { confirmed: false } } })
  assert.equal(cut.assets.stopReason, 'budget_exhausted')
  assert.equal(cut.assets.totals.queued, total - pulls)
  const t = cut.operations.totals
  assert.equal(t.probed + t.queued + t.inFlight, 300)
  assert.ok(t.queued > 0)
})

test('Option-7 asset-owner path reports the conserved asset frontier end-to-end (flag off: exact wave; V2: the tail drains)', async () => {
  const { routes } = surface300()
  const run = (frontierV2: boolean) => runOption7V9Engine({
    runId: `run_frontier_${frontierV2 ? 'v2' : 'v1'}`, leadMarketEnabled: false, matrixSweepEnabled: false, routes, principals: [...PRINCIPALS], maxAssets: 3, assetConcurrency: 2, frontierV2,
    transport: async () => ({ status: 404, exchangeId: 'ex_none', bodyText: '{}' }), verifier: async () => ({ verified: false, reason: 'none' }),
    turnDriver: async () => [{ tool: 'complete', summary: 'done' }],
  })
  const off = await run(false)
  assert.equal(off.assets.length, 3, 'flag-off keeps the exact triage wave')
  const f = off.assetFrontier!
  assert.equal(f.operations.discoveredTotal, 300, 'every operation of the triaged surface is discovered in the ledger')
  const t = f.operations.totals
  assert.equal(t.probed + t.droppedByArbitraryCap + t.physicallyTruncated + t.queued + t.inFlight, 300)
  assert.equal(t.queued + t.inFlight, 0)
  assert.equal(f.assets.totals.probed, 3)
  assert.ok(f.operations.droppedByArbitraryCapById[TRIAGE_WAVE_CAP_ID]! > 0)

  const on = await run(true)
  assert.equal(on.assets.length, f.assets.discoveredTotal, 'V2 runs every triaged asset')
  assert.equal(on.assetFrontier!.operations.totals.probed, 300)
  assert.equal(on.assetFrontier!.operations.droppedByArbitraryCap, 0)
})

test('matrixSweepFrontierCoverage conserves slots across completion, the planner cap, and run-envelope stops', () => {
  const done = matrixSweepFrontierCoverage({ slotsPlanned: 10, slotsExecuted: 8, slotsTotal: 10, slotsUnreached: 0, stopReason: 'completed' })
  assert.equal(done.totals.probed, 8); assert.equal(done.physicallyTruncatedByGuard[MATRIX_SLOT_UNROUTABLE_GUARD_ID], 2); assert.equal(done.stopReason, 'frontier_exhausted')
  const capped = matrixSweepFrontierCoverage({ slotsPlanned: 10, slotsExecuted: 10, slotsTotal: 25, slotsUnreached: 15, stopReason: 'slot_budget' })
  assert.equal(capped.droppedByArbitraryCapById[MATRIX_SLOT_CAP_ID], 15); assert.equal(capped.discoveredTotal, 25)
  const cut = matrixSweepFrontierCoverage({ slotsPlanned: 40, slotsExecuted: 12, slotsTotal: 40, slotsUnreached: 27, stopReason: 'request_budget' })
  assert.equal(cut.totals.queued, 27); assert.equal(cut.totals.probed, 12); assert.equal(cut.stopReason, 'budget_exhausted')
})

test('seam parity: --no-llm and agentic share the same slot planner + slot-frontier projection on the same surface', async () => {
  // The no-llm cutover composition (enrich -> seed -> executeMatrixSweep -> formatMatrixSweepSummary) vs the agentic pipeline.
  const { routes } = surface300()
  const transport = async (_req: MatrixSweepHttpRequest): Promise<MatrixSweepHttpResponse> => ({ status: 403, exchangeId: 'ex_deny', headers: { 'content-type': 'application/json' }, bodyText: '{"error":"forbidden"}' })
  const agenticRun = await runOption7MatrixSweepPipeline({ allowedOrigins: [ORIGIN], routes, principals: PRINCIPALS, transport, wireCatalog: new WireTemplateCatalog(), personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }) })

  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS }), catalog = new WireTemplateCatalog()
  const enriched = enrichMatrixSweepRoutes({ baseRoutes: routes, primaryOrigin: ORIGIN, obligations: [], policyLeads: [], sdlOperations: [] })
  await seedAuthenticatedBaselines({ transport, routes: enriched, principals: PRINCIPALS, allowedOrigins: [ORIGIN], wireCatalog: catalog, personaLedger: ledger, sdlOperations: [] })
  const noLlmSweep = await executeMatrixSweep({ enabled: true, allowedOrigins: [ORIGIN], routes: enriched, principals: PRINCIPALS, transport, wireCatalog: catalog, personaLedger: ledger, obligations: [], policyLeads: [], sdlOperations: [], repoDir: undefined })
  const noLlmTel = formatMatrixSweepSummary(noLlmSweep, ORIGIN).fact.data

  assert.ok((agenticRun.result.slotsTotal ?? 0) > 0, 'the surface plans matrix slots')
  assert.equal(noLlmSweep.slotsTotal, agenticRun.result.slotsTotal)
  assert.equal(noLlmSweep.slotsPlanned, agenticRun.result.slotsPlanned)
  assert.deepEqual(noLlmTel.frontier, agenticRun.telemetry.fact.data.frontier, 'identical slot-frontier accounting in both modes')
  assert.deepEqual(noLlmTel.frontier, frontierTelemetry(matrixSweepFrontierCoverage(noLlmSweep)))
  const f = noLlmTel.frontier as ReturnType<typeof frontierTelemetry>
  assert.equal(f.discovered, noLlmSweep.slotsTotal)
  assert.equal(f.probed + f.queued + f.inFlight + f.physicallyTruncated + f.droppedByArbitraryCap, f.discovered)
})

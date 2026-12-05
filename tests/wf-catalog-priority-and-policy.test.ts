/**
 * Regression suite for `wf-fix-phase0-catalog-and-lead-priority`:
 *   1. LeadMarket priority weight for white-box categories (`identity_access`, `tenant_isolation`,
 *      `weak_guard_bfla`, `privileged_read_bola`), origin-scoped `dedupKey` & frontier `seen` keys,
 *      and `{ requeue: true }` on first kernel reject before Tier-2 escalation threshold.
 *   2. Phase-0 persisted `runtime_graphql_catalog`, `runtime_openapi_catalog`, and
 *      `runtime_api_dependencies` loaded from storage and merged into `sdlOperations` + `routes` in `live-adapters.ts`.
 *   3. `DENY_SIGNAL_RE` in `policy-model-extractor.ts` excludes 401 `unauthorized`/`unauthorised` (authn != authz)
 *      while keeping genuine authz deny signals (`forbidden`, `403`, `access_denied`, `permission_denied`, `authorize`).
 *   4. `hasPostFetchTenantCheck` in `data-access-obligations.ts` scans strictly after `callLine` (`i + 1 > callLine`)
 *      and rejects comparisons against `null`/`undefined`/`None`/`nil`/booleans/literals across ORM adapters.
 */
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import {
  collectDataAccessObligations,
  hasPostFetchTenantCheck,
  type GraphqlSdlOperation,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import { tsPrismaTypeormAdapter } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { LeadMarket } from '../src/server/engine/lead-market.ts'
import {
  buildV9LiveSeam,
  loadPhase0RuntimeCatalogsFromStorage,
  mergeGraphqlSdlOperations,
  mergePhase0CatalogRoutes,
} from '../src/server/engine/live-adapters.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildUncoveredFrontierLeads, executeLeadMarketSweep } from '../src/server/engine/specialist-auditors.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN_A = 'https://app-a.example'
const ORIGIN_B = 'https://app-b.example'
const PRINCIPALS: GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org_a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org_b_member', tenantId: 'org_b', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
]

// ---- 1. LeadMarket priority, origin-scoped dedupKey/frontier, and 1st kernel reject requeue ---------------------

test('1a: canonical white-box categories outrank generic unmapped sink leads in LeadMarket', () => {
  const market = new LeadMarket()
  const routes: GridRoute[] = [
    { routeKey: `${ORIGIN_A} POST /api/sink`, origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/sink', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${ORIGIN_A} POST /api/admin/members`, origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/admin/members', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${ORIGIN_A} GET /api/projects/:id`, origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/projects/:id', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${ORIGIN_A} POST /api/settings`, origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/settings', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${ORIGIN_A} GET /api/audit-logs`, origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/audit-logs', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  market.seedFromDiscovery({
    routes,
    principals: PRINCIPALS,
    codeAuditHypotheses: [
      { id: 'sink_1', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/sink', category: 'db_query_or_orm', priority: 85, summary: 'generic unmapped program-graph sink' },
      { id: 'wb_id', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/admin/members', category: 'identity_access', priority: 75, summary: 'identity access guard gap' },
      { id: 'wb_ten', origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/projects/:id', category: 'tenant_isolation', priority: 75, summary: 'tenant isolation gap' },
      { id: 'wb_bfla', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/settings', category: 'weak_guard_bfla', priority: 75, summary: 'weak guard bfla' },
      { id: 'wb_bola', origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/audit-logs', category: 'privileged_read_bola', priority: 75, summary: 'privileged read bola' },
    ],
  })

  const ordered = market.listQueued()
  assert.equal(ordered.length, 5)
  const sinkIdx = ordered.findIndex(l => l.id === 'hyp_sink_1')
  assert.equal(sinkIdx, 4, `generic unmapped sink lead must rank last, got order: ${ordered.map(l => `${l.vulnClass}(${l.priorityScore})`).join(', ')}`)
  for (const cat of ['identity_access', 'tenant_isolation', 'weak_guard_bfla', 'privileged_read_bola']) {
    const lead = ordered.find(l => l.vulnClass === cat)!
    assert.ok(lead.severityWeight >= 9.0, `${cat} must carry explicit severityWeight >= 9.0 (got ${lead.severityWeight})`)
    assert.ok(lead.priorityScore > ordered[sinkIdx]!.priorityScore, `${cat} (${lead.priorityScore}) must outrank unmapped sink (${ordered[sinkIdx]!.priorityScore})`)
  }
})

test('1a2: multi-step workflow plan cost never ranks a workflow lead below raw single-shot leads of equal class weight', () => {
  for (const planCost of [0.11, 0.12, 0.14]) {
    const market = new LeadMarket()
    market.enqueue({ id: 'raw_guard', operationKey: 'PATCH /membership', origin: ORIGIN_A, vulnClass: 'weak_guard_bfla', targetOracle: 'authz', evidenceStrength: 0.55 })
    market.enqueue({ id: 'raw_peer', operationKey: 'POST /api/peer', origin: ORIGIN_A, vulnClass: 'bfla', targetOracle: 'authz', severityWeight: 9.5, evidenceStrength: 0.9 })
    const wf = market.enqueue({ id: 'wf_plan', operationKey: 'PATCH /memberships/:id/role', origin: ORIGIN_A, vulnClass: 'bfla', targetOracle: 'authz',
      severityWeight: 9.5, evidenceStrength: 0.9, expectedCostUsd: planCost, specialistId: 'workflow_synthesizer' }).lead!
    assert.equal(wf.expectedCostUsd, planCost, 'planned step cost is kept for budgeting')
    assert.equal(wf.priorityScore, market.getLead('raw_peer')!.priorityScore, `cost ${planCost}: ranks at the oracle single-shot cost`)
    assert.ok(wf.priorityScore > market.getLead('raw_guard')!.priorityScore, `cost ${planCost}: workflow lead outranks the weaker raw guard lead`)
  }
})

test('1b: LeadMarket dedupKey and buildUncoveredFrontierLeads preserve distinct origins (and fallback to *)', () => {
  const market = new LeadMarket()
  const a1 = market.enqueue({ operationKey: 'GET /api/items/:id', origin: 'HTTPS://APP-A.EXAMPLE', vulnClass: 'bola', targetOracle: 'authz' })
  const b1 = market.enqueue({ operationKey: 'GET /api/items/:id', origin: ORIGIN_B, vulnClass: 'bola', targetOracle: 'authz' })
  const aDup = market.enqueue({ operationKey: 'GET /api/items/:id', origin: ORIGIN_A, vulnClass: 'bola', targetOracle: 'authz' })
  const star1 = market.enqueue({ operationKey: 'GET /api/items/:id', vulnClass: 'bola', targetOracle: 'authz' })
  const starDup = market.enqueue({ operationKey: 'GET /api/items/:id', origin: '   ', vulnClass: 'bola', targetOracle: 'authz' })

  assert.equal(a1.accepted, true)
  assert.equal(a1.deduplicated, undefined)
  assert.equal(b1.accepted, true)
  assert.equal(b1.deduplicated, undefined, 'same op on a second origin must NOT collapse into origin A')
  assert.equal(aDup.deduplicated, true, 'case-insensitive same origin must deduplicate')
  assert.equal(star1.accepted, true)
  assert.equal(star1.deduplicated, undefined, 'origin-less lead uses * and stays distinct from origin-scoped leads')
  assert.equal(starDup.deduplicated, true, 'blank origin normalizes to * and deduplicates')
  assert.equal(market.size(), 3)

  const multiOriginRoutes: GridRoute[] = [
    { routeKey: `${ORIGIN_A} GET /api/items/:id`, origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/items/:id', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${ORIGIN_B} GET /api/items/:id`, origin: ORIGIN_B, method: 'GET', pathTemplate: '/api/items/:id', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  const allFrontier = buildUncoveredFrontierLeads({ routes: multiOriginRoutes, principals: PRINCIPALS }, new Set())
  assert.equal(allFrontier.length, 2, 'identical path across two origins must produce two frontier leads')
  assert.deepEqual(allFrontier.map(l => l.origin).sort(), [ORIGIN_A, ORIGIN_B])

  const afterOriginA = buildUncoveredFrontierLeads({ routes: multiOriginRoutes, principals: PRINCIPALS }, new Set([`${ORIGIN_A}|GET /api/items/:id`]))
  assert.equal(afterOriginA.length, 1, 'attempting origin A must leave origin B uncovered')
  assert.equal(afterOriginA[0]!.origin, ORIGIN_B)
})

test('1c: executeLeadMarketSweep re-queues on 1st kernel reject below threshold instead of prematurely refuting', async () => {
  const routes: GridRoute[] = [
    { routeKey: `${ORIGIN_A} GET /api/docs/:id`, origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/docs/:id', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  let attempts = 0
  let tier2Calls = 0
  const notes: string[] = []
  const turnDriver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    if (req.branchId.startsWith('tier2_')) {
      return [{ tool: 'submit_verify_script', title: 'tier2 proof', vulnClass: 'bola', script: 'export default async function (ctx) { return ctx.result({ title: "ok", severity: "high", description: "ok" }) }' } as unknown as InvestigatorAction]
    }
    return [{ tool: 'complete', summary: 'no hunter leads' } as InvestigatorAction]
  }

  const res = await executeLeadMarketSweep({
    routes,
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN_A],
    budgetUsd: 5,
    seedLeads: [{
      id: 'lead_med_conf',
      operationKey: 'GET /api/docs/:id',
      origin: ORIGIN_A,
      method: 'GET',
      pathTemplate: '/api/docs/:id',
      vulnClass: 'bola',
      targetOracle: 'script_proof', // authz leads hand off to prove_hypothesis; the re-queue threshold is oracle-agnostic
      evidenceStrength: 0.55, // < 0.7 => escalation threshold = 2
    }],
    turnDriver,
    submitVerifyScript: async () => {
      tier2Calls += 1
      return { confirmed: true, reason: 'confirmed by tier-2 after 2nd reject' }
    },
    onNote: n => notes.push(n),
    runFocusedAsset: async (_asset, lead) => {
      if (lead.id !== 'lead_med_conf') return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [] }
      attempts += 1
      return {
        confirmedDelta: 0,
        kernelRejectReasons: [attempts === 1 ? 'missing clean denied control' : 'missing cross-tenant readback'],
        failedTrace: [{ exchangeId: `ex_${attempts}`, method: 'GET', origin: ORIGIN_A, path: '/api/docs/42', status: 200 }],
      }
    },
  })

  assert.equal(attempts, 2, 'lead must be re-queued after 1st kernel reject and run a 2nd attempt')
  assert.equal(tier2Calls, 1, '2nd kernel reject must reach Tier-2 ProofSynthesizer instead of premature refute')
  assert.equal(res.market.totalConfirmed, 1)
  assert.ok(notes.some(n => n.includes("lead 'lead_med_conf' re-queued after kernel reject 1/2 (not refuted)")), `expected requeue note, got: ${JSON.stringify(notes)}`)
  assert.ok(notes.some(n => n.includes('tier-2 proof-synthesizer on lead_med_conf: confirmed=true')), `expected tier-2 confirm note, got: ${JSON.stringify(notes)}`)
})

// ---- 2. Phase-0 runtime catalogs loaded & merged in live-adapters.ts --------------------------------------------

test('2a: loadPhase0RuntimeCatalogsFromStorage, mergeGraphqlSdlOperations, and mergePhase0CatalogRoutes hydrate all 3 Phase-0 catalogs', () => {
  const mockStorage = {
    listFacts: () => [
      {
        id: 'f_gql', kind: 'note', origin: ORIGIN_A, tainted: false,
        data: {
          subkind: 'runtime_graphql_catalog',
          origin: ORIGIN_A,
          graphqlCatalog: {
            endpoint: '/metadata',
            serviceOrigin: ORIGIN_A,
            fields: [
              { name: 'workspaceMembers', kind: 'query' },
              { name: 'promoteMember', kind: 'mutation' },
              { name: 'workspaceMembers', kind: 'query' }, // duplicate
            ],
          },
        },
      },
      {
        id: 'f_tainted', kind: 'note', origin: ORIGIN_A, tainted: true,
        data: {
          subkind: 'runtime_graphql_catalog',
          origin: ORIGIN_A,
          graphqlCatalog: { endpoint: '/graphql', fields: [{ name: 'taintedOp', kind: 'query' }] },
        },
      },
      {
        id: 'f_openapi', kind: 'note', origin: ORIGIN_A, tainted: false,
        data: {
          subkind: 'runtime_openapi_catalog',
          origin: ORIGIN_A,
          openApiOperations: [
            { method: 'post', path: '/api/v2/invoices', operationId: 'createInvoice', serviceOrigin: ORIGIN_A },
            { method: 'GET', path: '/api/v2/evil', serviceOrigin: 'https://out-of-scope.example' },
          ],
        },
      },
      {
        id: 'f_deps', kind: 'note', origin: ORIGIN_A, tainted: false,
        data: {
          subkind: 'runtime_api_dependencies',
          origin: ORIGIN_A,
          apiDependencies: [
            { producer: 'POST /api/v2/projects', consumer: 'DELETE /api/v2/projects/:id', resourceKey: 'projectId', producerOrigin: ORIGIN_A, consumerOrigin: ORIGIN_A },
          ],
        },
      },
    ],
  }

  const catalogs = loadPhase0RuntimeCatalogsFromStorage(mockStorage, 'run_1')
  assert.deepEqual(
    catalogs.sdlOperations.map(o => `${o.type}:${o.field}@${o.file}`),
    ['Query:workspaceMembers@runtime:/metadata', 'Mutation:promoteMember@runtime:/metadata'],
    'runtime_graphql_catalog fields must load, normalize kind, dedup, and exclude tainted facts',
  )
  assert.equal(catalogs.openApiOperations.length, 2)
  assert.equal(catalogs.apiDependencies.length, 1)

  const diskOps: GraphqlSdlOperation[] = [
    { type: 'Query', field: 'workspaceMembers', file: 'schema/members.graphql', line: 12 },
    { type: 'Query', field: 'viewer', file: 'schema/viewer.graphql', line: 4 },
  ]
  const mergedSdl = mergeGraphqlSdlOperations(diskOps, catalogs.sdlOperations)
  assert.deepEqual(
    mergedSdl.map(o => `${o.type}:${o.field}@${o.file}:${o.line}`),
    [
      'Query:workspaceMembers@schema/members.graphql:12',
      'Query:viewer@schema/viewer.graphql:4',
      'Mutation:promoteMember@runtime:/metadata:0',
    ],
    'on-disk SDL citations win on duplicates while runtime-only ops are merged in',
  )

  const mergedRoutes = mergePhase0CatalogRoutes([], catalogs, [ORIGIN_A])
  const keys = mergedRoutes.map(r => r.routeKey).sort()
  assert.deepEqual(keys, [
    `${ORIGIN_A} DELETE /api/v2/projects/:id`,
    `${ORIGIN_A} POST /api/v2/invoices`,
    `${ORIGIN_A} POST /api/v2/projects`,
    `${ORIGIN_A} POST /metadata`,
  ], 'in-scope GraphQL, OpenAPI, and API dependency routes must be merged and out-of-scope origins dropped')
})

test('2b: buildV9LiveSeam merges Phase-0 persisted runtime_graphql_catalog with on-disk SDL (and works black-box without repoDir)', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-wf-phase0-catalog-'))
  const prevEnv = { KOVO_DATA_DIR: process.env.KOVO_DATA_DIR, KOVO_ALLOW_LOCAL_LAB: process.env.KOVO_ALLOW_LOCAL_LAB, KOVO_ALLOW_LOCAL_MODEL: process.env.KOVO_ALLOW_LOCAL_MODEL }
  Object.assign(process.env, { KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const storage = new Store(dataDir)
  const origin = 'http://127.0.0.1:45123'
  try {
    await saveModelProfile({
      name: 'WF-Catalog-Mock', endpoint: 'http://127.0.0.1:49991/v1', model: 'kovo-wf-mock', protocol: 'responses',
      key: `sk-wf-cat-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096,
      thinkingLevel: 'medium', roleAffinity: 'tactical', inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [origin], tier: 2, budgetUsd: 2, budgetRequests: 50 })
    const run = storage.run(setup.runId)
    const worker = storage.makeWorker(run, 'discovery', run.candidates[0], 'Phase-0 Recon', 'Persist runtime catalogs')
    storage.addFact(run, worker, {
      kind: 'note', origin, summary: 'Phase-0 runtime GraphQL catalog',
      data: {
        subkind: 'runtime_graphql_catalog', origin,
        graphqlCatalog: {
          endpoint: '/graphql', serviceOrigin: origin,
          fields: [{ name: 'orgInvoices', kind: 'query' }, { name: 'deleteWorkspace', kind: 'mutation' }],
        },
      },
      secrets: [],
    })
    storage.addFact(run, worker, {
      kind: 'note', origin, summary: 'Phase-0 runtime OpenAPI catalog',
      data: { subkind: 'runtime_openapi_catalog', origin, openApiOperations: [{ method: 'PATCH', path: '/api/v1/billing/plan', serviceOrigin: origin }] },
      secrets: [],
    })
    storage.addFact(run, worker, {
      kind: 'note', origin, summary: 'Phase-0 runtime API dependency graph',
      data: { subkind: 'runtime_api_dependencies', origin, apiDependencies: [{ producer: 'POST /api/v1/keys', consumer: 'DELETE /api/v1/keys/:id', resourceKey: 'keyId', producerOrigin: origin, consumerOrigin: origin }] },
      secrets: [],
    })

    const makeHost = () => ({
      storage, broker: {} as never, canaryBroker: {} as never, maxDurationMs: 600_000, permitted: () => true,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      profiles: privateModelProfiles(storage), signal: new AbortController().signal,
    })

    // Black-box (no mounted repoDir): Phase-0 runtime catalogs must STILL hydrate sdlOperations + routes
    const bbSeam = buildLiveTestSeam(makeHost(), storage.run(setup.runId))
    assert.deepEqual(
      (bbSeam.sdlOperations ?? []).map(o => `${o.type}:${o.field}`),
      ['Query:orgInvoices', 'Mutation:deleteWorkspace'],
      'black-box live seam must preserve Phase-0 runtime_graphql_catalog operations',
    )
    const bbRouteKeys = new Set((bbSeam.routes ?? []).map(r => r.routeKey))
    assert.ok(bbRouteKeys.has(`${origin} POST /graphql`), 'runtime GraphQL endpoint merged into routes')
    assert.ok(bbRouteKeys.has(`${origin} PATCH /api/v1/billing/plan`), 'runtime OpenAPI operation merged into routes')
    assert.ok(bbRouteKeys.has(`${origin} DELETE /api/v1/keys/:id`), 'runtime API dependency consumer merged into routes')

    // White-box (with on-disk .graphql): merges disk + runtime without duplicates
    const appDir = join(projectReposDir(dataDir, setup.projectId), 'acme', 'gql-app')
    mkdirSync(appDir, { recursive: true })
    writeFileSync(join(appDir, 'schema.graphql'), 'type Query {\n  orgInvoices: [String!]!\n  viewer: String!\n}\n', 'utf8')
    const wbSeam = buildLiveTestSeam(makeHost(), storage.run(setup.runId))
    assert.deepEqual(
      (wbSeam.sdlOperations ?? []).map(o => `${o.type}:${o.field}`),
      ['Query:orgInvoices', 'Query:viewer', 'Mutation:deleteWorkspace'],
      'white-box live seam must merge disk SDL and Phase-0 runtime GraphQL ops without duplicates',
    )
    assert.equal(wbSeam.sdlOperations!.find(o => o.field === 'orgInvoices')!.file, 'schema.graphql')
    wbSeam.v9OracleHandlers?.codeGraph?.dispose()
  } finally {
    try { storage.close() } catch { /* ignore */ }
    for (const [k, v] of Object.entries(prevEnv)) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
    rmSync(dataDir, { recursive: true, force: true })
  }
})

// ---- 3. DENY_SIGNAL_RE excludes 401 unauthorized while preserving genuine authz deny signals --------------------

test('3: DENY_SIGNAL_RE does not suppress BFLA leads on 401 Unauthorized, but still suppresses genuine 403/Forbidden authz denials', () => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-wf-deny-signal-'))
  try {
    mkdirSync(join(repo, 'src', 'controllers'), { recursive: true })
    writeFileSync(join(repo, 'src', 'controllers', 'workspace.controller.ts'), [
      'export class WorkspaceController {',
      '  @UseGuards(AdminGuard)',
      '  @Post("/api/workspaces/invite")',
      '  async inviteMember(req, res) {',
      '    return res.json({ invited: true })',
      '  }',
      '',
      '  @UseGuards(AdminGuard)',
      '  @Patch("/api/workspaces/role")',
      '  async updateRole(req, res) {',
      '    return res.json({ updated: true })',
      '  }',
      '',
      '  // Authn-only 401 Unauthorized must NOT be treated as an authz deny signal!',
      '  @Delete("/api/workspaces/delete")',
      '  async deleteWorkspace(req, res) {',
      '    if (!req.user) return res.status(401).json({ error: "Unauthorized" })',
      '    return db.workspace.delete({ where: { id: req.params.id } })',
      '  }',
      '',
      '  // Genuine 403 Forbidden authz check must STILL suppress false-positive BFLA leads',
      '  @Post("/api/workspaces/transfer")',
      '  async transferOwnership(req, res) {',
      '    if (req.user.role !== "owner") return res.status(403).json({ error: "Forbidden" })',
      '    return db.workspace.update({ where: { id: req.params.id }, data: { ownerId: req.body.ownerId } })',
      '  }',
      '',
      '  // Genuine access_denied / permission_denied / authorize() must STILL suppress false-positive BFLA leads',
      '  @Post("/api/workspaces/rotate-key")',
      '  async rotateApiKey(req, res) {',
      '    if (!canRotate(req.user)) throw new Error("permission_denied")',
      '    return db.apiKey.rotate(req.params.id)',
      '  }',
      '}',
      '',
    ].join('\n'), 'utf8')

    const model = extractPolicyModel({ repoRoot: repo })
    const leadNames = model.missingGuardLeads.map(l => l.enclosingSymbol)
    assert.ok(leadNames.includes('deleteWorkspace'), `401 Unauthorized handler must emit BFLA missing-guard lead, got: ${JSON.stringify(leadNames)}`)
    assert.ok(!leadNames.includes('transferOwnership'), '403 Forbidden handler must stay suppressed (0 FP)')
    assert.ok(!leadNames.includes('rotateApiKey'), 'permission_denied handler must stay suppressed (0 FP)')
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

// ---- 4. hasPostFetchTenantCheck strictly post-fetch & excludes null/undefined/None/nil/boolean/literals ---------

test('4a: hasPostFetchTenantCheck rejects pre-fetch lines and null/undefined/None/nil/boolean/literal comparisons while accepting genuine tenant checks', () => {
  // Pre-fetch tenant comparison must NOT satisfy a post-fetch obligation
  const preFetch = [
    'async function getDoc(id, user) {',
    '  if (user.tenantId !== expectedTenantId) return null',
    '  const doc = await db.doc.findUnique({ where: { id } })',
    '  return doc',
    '}',
  ]
  assert.equal(hasPostFetchTenantCheck(preFetch, 1, 3), false, 'pre-fetch comparison must not suppress obligation')

  // Null / undefined / None / nil / boolean / string / numeric literal checks AFTER callLine must NOT suppress
  const spuriousChecks = [
    '  if (user === null) return 401',
    '  if (doc.tenantId !== undefined) return doc',
    '  if doc.organization_id == None: return None',
    '  if tenant != nil { return doc }',
    '  if (user.isActive === true) return doc',
    '  if (account.disabled !== false) return doc',
    "  if (user.role === 'admin') return doc",
    '  if (org.status !== "suspended") return doc',
    '  if (org.tier === 0) return doc',
    '  if (user.getRole().equals("ADMIN")) return doc',
    '  if (user.equals(null)) return doc',
  ]
  for (const checkLine of spuriousChecks) {
    const lines = [
      'async function getDoc(id, user) {',
      '  const doc = await db.doc.findUnique({ where: { id } })',
      checkLine,
      '  return doc',
      '}',
    ]
    assert.equal(hasPostFetchTenantCheck(lines, 1, 2), false, `spurious comparison must return false: ${checkLine.trim()}`)
  }

  // Genuine post-fetch tenant checks across languages must STILL return true (0 FP)
  const genuineChecks = [
    '  if (doc.tenantId !== user.tenantId) throw new ForbiddenException()',
    '  if (doc != null && doc.organizationId === session.organizationId) return doc',
    '  if doc.owner_id != request.user.id: raise PermissionDenied()',
    '  if doc.WorkspaceID != currentUser.WorkspaceID { return nil }',
    '  if (!doc.tenantId.equals(actor.tenantId)) return null',
    '  if (Objects.equals(doc.orgId, principal.orgId)) return doc',
  ]
  for (const checkLine of genuineChecks) {
    const lines = [
      'async function getDoc(id, user) {',
      '  const doc = await db.doc.findUnique({ where: { id } })',
      checkLine,
      '  return doc',
      '}',
    ]
    assert.equal(hasPostFetchTenantCheck(lines, 1, 2), true, `genuine post-fetch tenant check must return true: ${checkLine.trim()}`)
  }
})

test('4b: ORM obligation collection keeps unscoped_entity_lookup when only pre-fetch or null/boolean checks exist (and stays 0 FP on clean twin)', () => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-wf-postfetch-orm-'))
  try {
    mkdirSync(join(repo, 'prisma'), { recursive: true })
    mkdirSync(join(repo, 'src'), { recursive: true })
    writeFileSync(join(repo, 'prisma', 'schema.prisma'), [
      'model Invoice {',
      '  id             String @id',
      '  organizationId String',
      '  amount         Int',
      '}',
      '',
    ].join('\n'), 'utf8')
    writeFileSync(join(repo, 'src', 'invoices-vuln.ts'), [
      'export async function getInvoiceVulnerable(id: string, user: { id: string; organizationId: string; active: boolean } | null) {',
      '  if (user === null) return null',
      '  const invoice = await prisma.invoice.findUnique({ where: { id } })',
      '  if (invoice === null || user.active === true) return invoice',
      '  return invoice',
      '}',
      '',
    ].join('\n'), 'utf8')
    writeFileSync(join(repo, 'src', 'invoices-clean.ts'), [
      'export async function getInvoiceClean(id: string, user: { id: string; organizationId: string }) {',
      '  const invoice = await prisma.invoice.findUnique({ where: { id } })',
      '  if (!invoice || invoice.organizationId !== user.organizationId) throw new Error("forbidden")',
      '  return invoice',
      '}',
      '',
    ].join('\n'), 'utf8')

    const report = collectDataAccessObligations(repo, { adapters: [tsPrismaTypeormAdapter] })
    const unscopedSymbols = report.obligations.filter(o => o.kind === 'unscoped_entity_lookup').map(o => o.enclosingSymbol)
    assert.deepEqual(unscopedSymbols, ['getInvoiceVulnerable'], 'vulnerable handler must emit unscoped_entity_lookup; clean twin must emit none')
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

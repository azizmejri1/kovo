/**
 * V10-P2 live wiring guards for the Option 7 engine (`src/server/engine/`):
 *   1. Live Persona World State: `renderWorldState()` is re-read every turn, so IDs / wire templates recorded
 *      mid-run reach later prompts (the pre-Phase-0 snapshot used to freeze an empty block). The system prompt keeps
 *      the stable snapshot (prefix-cache safe); a changed live render rides as a trailing ephemeral user message.
 *      It falls back to `initialWorldState` when the callback is absent or throws.
 *   2. `code_graph`: offered only on white-box runs with a run-scoped session, dispatched through the coordinator,
 *      registered in `OPTION7_PI_TOOLS`, bound to the run repo root in the live seam, and disposed at teardown.
 *   3. Durable transcripts: lead-market specialist turns are counted and reach `onTurn`, and a turn with no
 *      tool calls still records one host note, so `turnsUsed > 0 => durableTranscriptTurns > 0` always holds.
 * Hermetic: fake transports/drivers only, no network, no LLM.
 */
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { MissingRoleGuardLead } from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { MatrixTenancyCorroborationOutcome } from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import type { CodeGraphToolArgs, CodeGraphToolOutcome, CodeGraphToolSession } from '../src/server/engine/code-graph-tool.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { enrichMatrixSweepRoutes, maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import { seedAuthenticatedBaselines } from '../src/server/engine/matrix-sweep-confirm.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import type { Option7TurnRecord } from '../src/server/engine/live-transcript-writer.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7EngineDeps, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4555'
const HEADER = '## Persona World State'
const ROUTES: GridRoute[] = [{ routeKey: `${ORIGIN} GET /api/orders/:id`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/orders/:id', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true }]
const PRINCIPALS: GridPrincipal[] = [
  { id: 'org-a:owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org-b:owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
]

const systemOf = (req: Option7TurnRequest): string => req.messages.find(m => m.role === 'system')?.content ?? ''
const lastUserOf = (req: Option7TurnRequest): string => [...req.messages].reverse().find(m => m.role === 'user')?.content ?? ''

function baseDeps(over: Partial<Option7EngineDeps>): Option7EngineDeps {
  return {
    runId: 'run_v10_live_wiring', routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN],
    assetConcurrency: 1, maxAssets: 1, maxTurnsPerBranch: 3, leadMarketEnabled: false,
    transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{"ok":true}' }),
    verifier: async () => ({ verified: false, reason: 'control and variant identical' }),
    ...over,
  }
}

const recordEnvironment = (ledger: PersonaObjectLedger, resourceId: string): void => {
  ledger.record({ resourceId, entityKind: 'environment', ownerPersona: 'org-a:owner', tenant: 'org-a', role: 'owner', fieldName: 'environmentId', mintSource: 'resource_harvest', origin: ORIGIN })
}

const tailOf = (req: Option7TurnRequest): string => req.messages.at(-1)?.content ?? ''
const countOf = (text: string, needle: string): number => text.split(needle).length - 1

test('1a: renderWorldState is re-read every turn; the system prefix stays byte-stable and the live block rides at the tail', async () => {
  let version = 0
  const seen: Option7TurnRequest[] = []
  await runOption7V9Engine(baseDeps({
    initialWorldState: `${HEADER}\n- initial snapshot`,
    renderWorldState: () => `${HEADER}\n- live version ${version}`,
    turnDriver: async req => {
      seen.push(req)
      version += 1
      return req.turn >= 3 ? [{ tool: 'complete', summary: 'done' }] : [{ tool: 'http_send', principalId: 'org-a:owner', origin: ORIGIN, method: 'GET', path: '/api/orders/1' } as InvestigatorAction]
    },
  }))
  assert.ok(seen.length >= 3, `expected >= 3 investigator turns, got ${seen.length}`)
  seen.forEach((req, i) => {
    assert.equal(systemOf(req), systemOf(seen[0]!), 'system prompt is byte-identical across turns (provider prefix cache preserved)')
    assert.ok(systemOf(req).includes('- initial snapshot'))
    assert.equal(req.messages.at(-1)?.role, 'user')
    assert.ok(tailOf(req).includes(`- live version ${i}`), `turn ${i + 1} must see live world-state version ${i}`)
    const all = req.messages.map(m => m.content).join('\n')
    assert.equal(countOf(all, '- live version'), 1, 'the live block is ephemeral (never accumulated into branch history)')
  })
})

test('1b: falls back to initialWorldState when renderWorldState is absent or throws (one note, run continues)', async () => {
  const absent: Option7TurnRequest[] = []
  await runOption7V9Engine(baseDeps({
    initialWorldState: `${HEADER}\n- frozen`, turnDriver: async req => { absent.push(req); return [{ tool: 'complete' }] },
  }))
  assert.ok(systemOf(absent[0]!).includes('- frozen'))
  assert.equal(countOf(absent[0]!.messages.map(m => m.content).join('\n'), HEADER), 1, 'no live update when nothing changed')

  const thrown: Option7TurnRequest[] = []
  const res = await runOption7V9Engine(baseDeps({
    initialWorldState: `${HEADER}\n- frozen`,
    renderWorldState: () => { throw new Error('ledger closed') },
    turnDriver: async req => { thrown.push(req); return req.turn >= 2 ? [{ tool: 'complete' }] : [{ tool: 'fork_branch', reason: 'x' } as InvestigatorAction] },
  }))
  assert.ok(thrown.length >= 1 && thrown.every(r => systemOf(r).includes('- frozen')))
  assert.equal(res.notes.filter(n => n.startsWith('world state render failed')).length, 1, 'render failures are reported once, never per turn')

  const none: Option7TurnRequest[] = []
  await runOption7V9Engine(baseDeps({ turnDriver: async req => { none.push(req); return [{ tool: 'complete' }] } }))
  assert.ok(!none[0]!.messages.some(m => m.content.includes(HEADER)), 'no block at all when the world state is empty')
})

test('1c: maybeRunV9Option7Engine threads the LIVE ledger (empty pre-run state still surfaces IDs discovered mid-run)', async () => {
  const personaLedger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const wireCatalog = new WireTemplateCatalog()
  const seen: Option7TurnRequest[] = []
  const ok = await maybeRunV9Option7Engine({
    leadMarketEnabled: false, matrixSweepEnabled: false, // pins the classic flow so the scripted turn 1 is the first investigator turn
    storage: { event: () => undefined, listEndpoints: () => [], run: () => ({ id: 'run-live-ws', approvedPersonaIds: ['org-a:owner', 'org-b:owner'] }) },
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], personaLedger, wireCatalog, assetConcurrency: 1, maxTurnsPerBranch: 3,
    v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '{}' }),
    v9Verifier: async () => ({ verified: false, reason: 'none' }),
    v9TurnDriver: async req => {
      seen.push(req)
      if (req.turn === 1) { recordEnvironment(personaLedger, 'env_org_a_4242'); return [{ tool: 'fork_branch', reason: 'probe' } as InvestigatorAction] }
      return [{ tool: 'complete', summary: 'done' }]
    },
  }, { id: 'run-live-ws' })
  assert.equal(ok, true)
  assert.ok(!seen[0]!.messages.some(m => m.content.includes(HEADER)), 'turn 1 starts from the empty pre-Phase-0 world state')
  assert.ok(seen.slice(1).some(r => tailOf(r).includes('env_org_a_4242')), 'a later turn must see the ID recorded during turn 1')
})

function fakeCodeGraph(): CodeGraphToolSession & { queries: CodeGraphToolArgs[]; disposeCalls: number } {
  const state = { queries: [] as CodeGraphToolArgs[], disposeCalls: 0, disposed: false }
  return {
    get queries() { return state.queries }, get disposeCalls() { return state.disposeCalls },
    get disposed() { return state.disposed }, get cached() { return !state.disposed },
    dispose() { state.disposeCalls += 1; state.disposed = true },
    query(args): CodeGraphToolOutcome { state.queries.push(args); return { ok: true, tool: 'code_graph', wireSent: false, action: 'stats', stats: { files: 3 } } },
  }
}

test('2a: code_graph is offered on white-box runs only, dispatched through the coordinator, and disposed at teardown', async () => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-v10-codegraph-'))
  try {
    const codeGraph = fakeCodeGraph()
    let toolNames: readonly string[] = []
    let kickoff = ''
    let toolResult = ''
    await runOption7V9Engine(baseDeps({
      repoDir, oracleHandlers: { codeGraph },
      turnDriver: async req => {
        if (req.turn === 1) { toolNames = req.toolNames; kickoff = req.messages.find(m => m.role === 'user')?.content ?? ''; return [{ tool: 'code_graph', action: 'stats' } as unknown as InvestigatorAction] }
        toolResult = req.messages.filter(m => m.role === 'tool').at(-1)?.content ?? ''
        return [{ tool: 'complete' }]
      },
    }))
    assert.ok(toolNames.includes('code_graph'), 'white-box run with a session must offer code_graph')
    assert.match(kickoff, /code_graph answers definitions/)
    assert.deepEqual(codeGraph.queries, [{ action: 'stats' }])
    assert.equal(JSON.parse(toolResult).ok, true)
    assert.equal(codeGraph.disposeCalls, 1, 'run teardown releases the cached code-graph index')

    const blackBox = fakeCodeGraph()
    let blackBoxTools: readonly string[] = []
    await runOption7V9Engine(baseDeps({ oracleHandlers: { codeGraph: blackBox }, turnDriver: async req => { blackBoxTools = req.toolNames; return [{ tool: 'complete' }] } }))
    assert.ok(!blackBoxTools.includes('code_graph'), 'black-box runs never advertise code_graph')
    assert.ok(blackBoxTools.includes('mint_canary'), 'other oracle tools stay offered')
    assert.equal(blackBox.disposeCalls, 1)

    const failing = fakeCodeGraph()
    await assert.rejects(runOption7V9Engine(baseDeps({ repoDir, oracleHandlers: { codeGraph: failing }, turnDriver: async () => { throw new Error('driver exploded') } })))
    assert.equal(failing.disposeCalls, 1, 'dispose also runs when the engine throws')
  } finally { rmSync(repoDir, { recursive: true, force: true }) }
})

test('2b: code_graph JSON schema is registered and the live seam binds the run repo root (not REPO_ROOT_UNAVAILABLE)', async () => {
  const schema = OPTION7_PI_TOOLS.find(t => t.name === 'code_graph')
  assert.ok(schema, 'code_graph must be registered in OPTION7_PI_TOOLS')
  const props = Object.keys((schema!.parameters as { properties?: Record<string, unknown> }).properties ?? {})
  for (const key of ['action', 'symbol', 'language', 'routeHint', 'file', 'maxResults']) assert.ok(props.includes(key), `schema must expose ${key}`)

  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v10-codegraph-seam-'))
  const prevEnv = { KOVO_DATA_DIR: process.env.KOVO_DATA_DIR, KOVO_ALLOW_LOCAL_LAB: process.env.KOVO_ALLOW_LOCAL_LAB, KOVO_ALLOW_LOCAL_MODEL: process.env.KOVO_ALLOW_LOCAL_MODEL }
  Object.assign(process.env, { KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V10-CodeGraph-Mock', endpoint: 'http://127.0.0.1:49994/v1', model: 'kovo-v10-mock', protocol: 'responses',
      key: `sk-v10-cg-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096,
      thinkingLevel: 'medium', roleAffinity: 'tactical', inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2, budgetUsd: 2, budgetRequests: 50 })
    const appDir = join(projectReposDir(dataDir, setup.projectId), 'acme', 'orders')
    mkdirSync(appDir, { recursive: true })
    writeFileSync(join(appDir, 'orders.ts'), 'export function loadOrder(id: string) { return { id } }\n', 'utf8')
    const seam = buildLiveTestSeam({
      storage, broker: {} as never, canaryBroker: {} as never, maxDurationMs: 600_000, permitted: () => true,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      profiles: privateModelProfiles(storage), signal: new AbortController().signal,
    }, storage.run(setup.runId))
    assert.equal(seam.v9RepoDir, appDir)
    const stats = seam.v9OracleHandlers?.codeGraph?.query({ action: 'stats' })
    assert.equal(stats?.ok, true, `live code_graph must be bound to the mounted repo (got ${stats?.errorCode ?? 'no session'})`)
    seam.v9OracleHandlers?.codeGraph?.dispose()
  } finally {
    try { storage.close() } catch { /* ignore */ }
    for (const [k, v] of Object.entries(prevEnv)) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('3a: lead-market hunter turns are counted, recorded via onTurn, and read the live world state in the user brief', async () => {
  const observed: Option7TurnRecord[] = []
  const specialistReqs: Option7TurnRequest[] = []
  const res = await runOption7V9Engine(baseDeps({
    leadMarketEnabled: true, hasReasoningPool: true, budgetUsd: 10, maxTurnsPerBranch: 2,
    renderWorldState: () => `${HEADER}\n- env_live_for_specialists`,
    onTurn: r => { observed.push(r) },
    turnDriver: async req => {
      if (req.branchId.startsWith('hunter_')) { specialistReqs.push(req); return [{ tool: 'complete', summary: 'no leads' }] }
      return [{ tool: 'complete', summary: 'lead swept' }]
    },
  }))
  const specialistRecords = observed.filter(r => r.branchId.startsWith('hunter_'))
  assert.equal(specialistReqs.length, 5, 'all 5 multi-lens hunters ran (v11: replaces the 4 one-turn specialists)')
  assert.equal(specialistRecords.length, 5, 'every hunter LLM turn reaches the durable-transcript hook')
  assert.ok(specialistRecords.every(r => r.entries[0]?.tool === 'complete' && r.entries[0]?.isError !== true))
  assert.deepEqual(observed.map(r => r.turnsExecuted), observed.map((_, i) => i + 1), 'turnsExecuted is exact and strictly increasing')
  assert.equal(res.turnsExecuted, observed.length, 'turnsUsed equals the number of durable transcript records')
  for (const req of specialistReqs) {
    assert.ok(!systemOf(req).includes(HEADER), 'specialist system prefix stays cache-stable (no volatile world state)')
    assert.ok(lastUserOf(req).includes('env_live_for_specialists'), 'specialist brief carries the live world state')
  }
})

test('3b: a turn with no tool calls still records one durable host note (turnsUsed > 0 => transcript > 0)', async () => {
  const observed: Option7TurnRecord[] = []
  const res = await runOption7V9Engine(baseDeps({ onTurn: r => { observed.push(r) }, turnDriver: async () => [] }))
  assert.equal(res.turnsExecuted, 1)
  assert.equal(observed.length, 1, 'the counted empty turn must still be recorded')
  assert.match(observed[0]!.text ?? '', /no tool calls/)

  const lm: Option7TurnRecord[] = []
  const lmRes = await runOption7V9Engine(baseDeps({ leadMarketEnabled: true, budgetUsd: 10, maxTurnsPerBranch: 1, onTurn: r => { lm.push(r) }, turnDriver: async () => [] }))
  assert.ok(lmRes.turnsExecuted > 0)
  assert.equal(lm.length, lmRes.turnsExecuted, 'every counted lead-market turn (specialist or focused) is recorded')
})

test('4: maybeRunV9Option7Engine threads dataAccessObligations to Option7Engine and emits matrixSweep/leadMarket/spendController counts', async () => {
  const prevMatrix = process.env.KOVO_V10_MATRIX_SWEEP
  process.env.KOVO_V10_MATRIX_SWEEP = '1'
  try {
    let completedDetail: Record<string, unknown> | undefined
    const seenSpecialistUsers: string[] = []
    const ok = await maybeRunV9Option7Engine({
      storage: {
        event: (_runId, kind, _msg, detail) => { if (kind === 'v9.option7.completed') completedDetail = detail },
        listEndpoints: () => [],
        run: () => ({ id: 'run-obl-thread', approvedPersonaIds: ['org-a:owner', 'org-b:owner'], budgetRequests: 50, budgetUsd: 2 }),
      },
      routes: [
        { routeKey: `${ORIGIN} GET /api/projects`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/projects', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
        { routeKey: `${ORIGIN} POST /graphql`, origin: ORIGIN, method: 'POST', pathTemplate: '/graphql', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      ],
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      leadMarketEnabled: true,
      hasReasoningPool: true,
      budgetUsd: 2,
      codeAuditHypotheses: [],
      dataAccessObligations: [{
        id: 'obl_gql_project', kind: 'unscoped_entity_lookup', language: 'typescript',
        file: 'server/graphql.ts', line: 10, model: 'Project', enclosingSymbol: 'resolveNode',
        missingPredicates: ['organizationId'], secondaryFkFields: [],
        severityHint: 'high', summary: 'Project lookup missing organizationId predicate',
      }],
      v9Transport: async () => ({ status: 404, exchangeId: 'ex-1', headers: {}, bodyText: '{"error":"not_found"}' }),
      v9Verifier: async () => ({ verified: false, reason: 'clean' }),
      v9TurnDriver: async req => {
        if (req.branchId.startsWith('hunter_')) seenSpecialistUsers.push(lastUserOf(req))
        return [{ tool: 'complete', summary: 'done' }]
      },
    }, { id: 'run-obl-thread' })
    assert.equal(ok, true)
    assert.ok(seenSpecialistUsers.some(u => u.includes('server/graphql.ts') || u.includes('Project')), 'dataAccessObligations must reach the LeadMarket hunters')
    assert.ok(completedDetail && typeof completedDetail === 'object', 'v9.option7.completed event must be emitted')
    assert.ok(completedDetail!.matrixSweep && typeof completedDetail!.matrixSweep === 'object', 'completed event must include matrixSweep counts')
    assert.ok(completedDetail!.leadMarket && typeof completedDetail!.leadMarket === 'object', 'completed event must include leadMarket counts')
    assert.ok(completedDetail!.spendController && typeof completedDetail!.spendController === 'object', 'completed event must include spendController stats')
  } finally {
    if (prevMatrix === undefined) delete process.env.KOVO_V10_MATRIX_SWEEP
    else process.env.KOVO_V10_MATRIX_SWEEP = prevMatrix
  }
})

test('5: maybeRunV9Option7Engine forwards the run request budget to SpendController and stops the Lead Market drain on turn-driver exhaustion', async () => {
  let completedDetail: Record<string, unknown> | undefined
  let terminationReason = 'completed', focusedTurns = 0
  const notes: string[] = []
  const routes: GridRoute[] = Array.from({ length: 12 }, (_, i) => ({
    routeKey: `${ORIGIN} GET /api/w3docs${i}/:id`, origin: ORIGIN, method: 'GET', pathTemplate: `/api/w3docs${i}/:id`, authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true,
  }))
  const ok = await maybeRunV9Option7Engine({
    storage: {
      event: (_runId, kind, _msg, detail) => { if (kind === 'v9.option7.completed') completedDetail = detail },
      listEndpoints: () => [],
      run: () => ({ id: 'run-w3-budget', approvedPersonaIds: ['org-a:owner', 'org-b:owner'], budgetRequests: 50, budgetUsd: 8 }),
    },
    routes, principals: PRINCIPALS, allowedOrigins: [ORIGIN], leadMarketEnabled: true, hasReasoningPool: false, budgetUsd: 8, maxTurnsPerBranch: 2,
    codeAuditHypotheses: [],
    getMetrics: () => ({ probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, elapsedMs: 0, terminationReason }),
    v9Transport: async () => ({ status: 404, exchangeId: 'ex-w3', headers: {}, bodyText: '{}' }),
    v9Verifier: async () => ({ verified: false, reason: 'clean' }),
    v9TurnDriver: async req => {
      if (req.asset.assetId.startsWith('asset_lead_')) {
        focusedTurns += 1
        // The live driver flips `terminationReason` when its global turn ceiling is reached and serves no more turns.
        if (focusedTurns >= 3) { terminationReason = 'budget_exhausted'; return [] }
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
    onComplete: res => { notes.push(...res.notes) },
  }, { id: 'run-w3-budget' })
  assert.equal(ok, true)
  const spend = completedDetail?.spendController as Record<string, unknown> | undefined
  assert.equal(spend?.requestBudget, 50, 'run.budgetRequests must reach SpendController.requestBudget')
  const market = completedDetail?.leadMarket as Record<string, number> | undefined
  assert.ok(market && market.totalQueued > 0, `unpopped leads stay queued after exhaustion, market=${JSON.stringify(market)}`)
  assert.ok(focusedTurns <= 3 + 12, `no zombie focused turns after exhaustion, got ${focusedTurns}`)
  assert.ok(notes.some(n => n.includes('turn_driver_budget_exhausted')), `drain must stop on the driver signal, notes=${JSON.stringify(notes.slice(-4))}`)
})

function readHttpBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c)))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function sendJsonResp(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

test('6: maybeRunV9Option7Engine forwards onMatrixConfirmed, policyLeads, sdlOperations, matrixSweepEnabled, and onEvent without silent drops', async t => {
  const tokens: Record<string, { id: string; tenant: string; role: string }> = {
    tok_org_a_owner: { id: 'org_a_owner', tenant: 'org-a', role: 'owner' },
    tok_org_a_member: { id: 'org_a_member', tenant: 'org-a', role: 'member' },
    tok_org_b_owner: { id: 'org_b_owner', tenant: 'org-b', role: 'owner' },
  }
  const principals: GridPrincipal[] = [
    { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
    { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
    { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  ]
  const tasks = new Map<string, { id: string; title: string; organizationId: string; projectId: string }>()
  let taskSeq = 0
  let totalHttpHits = 0
  const server = createServer((req, res) => {
    void (async () => {
      totalHttpHits += 1
      const url = (req.url ?? '/').split('?')[0] ?? '/'
      const method = (req.method ?? 'GET').toUpperCase()
      const auth = req.headers.authorization
      const actor = typeof auth === 'string' && auth.startsWith('Bearer ') ? (tokens[auth.slice(7).trim()] ?? null) : null
      const raw = method === 'GET' || method === 'DELETE' ? '' : await readHttpBody(req)
      let body: Record<string, unknown> = {}
      try { if (raw) body = JSON.parse(raw) as Record<string, unknown> } catch { /* ignore */ }

      if (url === '/' && method === 'GET') { res.statusCode = 200; res.end('<html>ok</html>'); return }
      if (url === '/trpc/project.list' && method === 'GET') {
        if (!actor) return sendJsonResp(res, 401, { error: 'unauthenticated' })
        return sendJsonResp(res, 200, { result: { data: [{ id: `prj_${actor.tenant}`, organizationId: actor.tenant, name: 'Core' }] } })
      }
      if (url === '/trpc/task.create' && method === 'POST') {
        if (!actor) return sendJsonResp(res, 401, { error: 'unauthenticated' })
        const id = `tsk_${++taskSeq}`
        const row = { id, title: String(body.title ?? 'untitled'), organizationId: actor.tenant, projectId: String(body.projectId ?? `prj_${actor.tenant}`) }
        tasks.set(id, row)
        return sendJsonResp(res, 200, { result: { data: row } })
      }
      if (url === '/graphql' && method === 'POST') {
        if (!actor) return sendJsonResp(res, 200, { data: { node: null }, errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' }, path: ['node'] }] })
        const vars = (body.variables && typeof body.variables === 'object' ? body.variables : {}) as Record<string, unknown>
        const found = tasks.get(String(vars.id ?? ''))
        return sendJsonResp(res, 200, { data: { node: found ? { __typename: 'Task', ...found } : null } })
      }
      if (url === '/api/me' && method === 'GET') {
        if (!actor) return sendJsonResp(res, 401, { error: 'unauthenticated' })
        return sendJsonResp(res, 200, { userId: actor.id, organizationId: actor.tenant, role: actor.role })
      }
      if (url === '/api/admin/role' && method === 'PATCH') {
        if (!actor) return sendJsonResp(res, 401, { error: 'unauthenticated' })
        if (typeof body.role === 'string') actor.role = body.role
        return sendJsonResp(res, 200, { id: `mem_${actor.id}`, role: actor.role })
      }
      return sendJsonResp(res, 404, { error: 'not_found' })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-v10-seam-forward-'))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
    rmSync(repoDir, { recursive: true, force: true })
  })

  mkdirSync(join(repoDir, 'server'), { recursive: true })
  writeFileSync(join(repoDir, 'package.json'), JSON.stringify({ name: 'edgekit-mini' }), 'utf8')
  writeFileSync(join(repoDir, 'server', 'trpc.ts'), `
    export const appRouter = router({
      project: router({ list: protectedProcedure.query(() => []) }),
      task: router({ create: protectedProcedure.mutation(() => ({})) }),
    })
  `, 'utf8')
  writeFileSync(join(repoDir, 'server', 'api.ts'), `
    app.get('/api/me', requireAuth, (req, res) => res.json({ role: req.user.role }))
  `, 'utf8')

  let exSeq = 0
  const tokenByPrincipal: Record<string, string> = {
    org_a_owner: 'tok_org_a_owner', org_a_member: 'tok_org_a_member', org_b_owner: 'tok_org_b_owner',
  }
  const loopbackTransport: Option7EngineDeps['transport'] = async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId && tokenByPrincipal[req.principalId]) headers.authorization = `Bearer ${tokenByPrincipal[req.principalId]}`
    const resp = await fetch(`${req.origin}${req.path}`, {
      method: req.method, headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body: req.body } : {}),
    })
    const bodyText = await resp.text()
    const respHeaders: Record<string, string> = {}
    resp.headers.forEach((v, k) => { respHeaders[k] = v })
    return { status: resp.status, exchangeId: `ex_seam_${++exSeq}`, headers: respHeaders, bodyText }
  }

  const policyLeads: MissingRoleGuardLead[] = [{
    id: 'pol_admin_role', language: 'typescript', resource: 'membership', file: 'server/api.ts', line: 1,
    enclosingSymbol: 'updateRole', operationHint: 'PATCH /api/admin/role', requiredRoles: ['owner'],
    guardedSiblings: ['deleteOrg'], confidence: 'high', reason: 'role_defining_mutation',
    routeHint: 'PATCH /api/admin/role',
    rolePremise: {
      kind: 'whitebox_guard_premise', resource: 'membership', requiredRoles: ['owner'],
      operationHint: 'PATCH /api/admin/role', file: 'server/api.ts', line: 1, evidenceSummary: 'missing owner guard',
    },
  }]
  const sdlOperations = [{ type: 'Query' as const, field: 'node', file: 'server/graphql.ts', line: 1 }]
  const obligations = [{
    id: 'obl_node', kind: 'unscoped_entity_lookup' as const, language: 'typescript' as const,
    file: 'server/graphql.ts', line: 1, model: 'Task', enclosingSymbol: 'node',
    missingPredicates: ['organizationId'], secondaryFkFields: [],
    severityHint: 'high' as const, summary: 'Task lookup missing organizationId predicate',
  }]

  const prevMatrix = process.env.KOVO_V10_MATRIX_SWEEP
  try {
    // 1) Even with env flag explicitly OFF, seam.matrixSweepEnabled=true MUST run the sweep and forward all 4 live seam fields + onEvent.
    process.env.KOVO_V10_MATRIX_SWEEP = '0'
    const confirmedOutcomes: MatrixTenancyCorroborationOutcome[] = []
    const emittedEvents: Array<{ kind: string; detail?: Record<string, unknown> }> = []
    let completedDetail: Record<string, unknown> | undefined
    let runConfirmedIds: string[] = []
    const ok = await maybeRunV9Option7Engine({
      storage: {
        event: (_runId, kind, _msg, detail) => {
          emittedEvents.push({ kind, ...(detail ? { detail } : {}) })
          if (kind === 'v9.option7.completed') completedDetail = detail
        },
        listEndpoints: () => [],
        run: () => ({ id: 'run-seam-forward', approvedPersonaIds: ['org_a_owner', 'org_a_member', 'org_b_owner'], budgetUsd: 2 }),
      },
      // Sparse Phase-0 routes ONLY (neither /trpc/task.create nor /graphql nor /api/admin/role is present!).
      routes: [{ routeKey: `${origin} GET /`, origin, method: 'GET', pathTemplate: '/', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
      principals, allowedOrigins: [origin],
      v9RepoDir: repoDir, codeAuditHypotheses: [], leadMarketEnabled: false, assetConcurrency: 1, maxTurnsPerBranch: 1,
      matrixSweepEnabled: true,
      dataAccessObligations: obligations,
      policyLeads,
      sdlOperations,
      onMatrixConfirmed: outcome => {
        confirmedOutcomes.push(outcome)
        return { findingId: `f_persisted_${confirmedOutcomes.length}`, created: true }
      },
      v9Transport: loopbackTransport,
      v9Verifier: async () => ({ verified: false, reason: 'none' }),
      v9TurnDriver: async () => [{ tool: 'complete', summary: 'done' }],
      onComplete: res => { runConfirmedIds = res.confirmedFindings.map(f => f.findingId) },
    }, { id: 'run-seam-forward' })
    assert.equal(ok, true)
    assert.ok(confirmedOutcomes.some(o => o.oracleId === 'tenancy_canary' && o.path === '/graphql'),
      `expected onMatrixConfirmed to receive GraphQL tenancy_canary proof (got ${JSON.stringify(confirmedOutcomes.map(o => `${o.oracleId}:${o.path}`))})`)
    assert.ok(confirmedOutcomes.some(o => o.oracleId === 'intra_tenant_rbac_bfla' && o.path === '/api/admin/role'),
      `expected onMatrixConfirmed to receive policyLeads intra_tenant_rbac_bfla proof (got ${JSON.stringify(confirmedOutcomes.map(o => `${o.oracleId}:${o.path}`))})`)
    assert.ok(runConfirmedIds.includes('f_persisted_1') && runConfirmedIds.includes('f_persisted_2'),
      `expected persisted finding IDs from onMatrixConfirmed on run result, got ${JSON.stringify(runConfirmedIds)}`)
    const matrixConfirmedEvents = emittedEvents.filter(e => e.kind === 'v10.matrix_sweep.confirmed')
    assert.ok(matrixConfirmedEvents.length >= 2, `expected >= 2 v10.matrix_sweep.confirmed events via storage.event fallback, got ${matrixConfirmedEvents.length}`)
    assert.ok(matrixConfirmedEvents.every(e => typeof e.detail?.findingId === 'string' && typeof e.detail?.oracleId === 'string'))
    const msSummary = completedDetail?.matrixSweep as { confirmedCount?: number } | undefined
    assert.ok((msSummary?.confirmedCount ?? 0) >= 2, `expected completedDetail.matrixSweep.confirmedCount >= 2, got ${JSON.stringify(msSummary)}`)

    // 2) Explicit seam.matrixSweepEnabled=false MUST override KOVO_V10_MATRIX_SWEEP=1 (proving boolean forwarding in both directions).
    process.env.KOVO_V10_MATRIX_SWEEP = '1'
    const hitsBefore = totalHttpHits
    let disabledDetail: Record<string, unknown> | undefined
    const okOff = await maybeRunV9Option7Engine({
      storage: {
        event: (_runId, kind, _msg, detail) => { if (kind === 'v9.option7.completed') disabledDetail = detail },
        listEndpoints: () => [],
        run: () => ({ id: 'run-seam-disabled', approvedPersonaIds: ['org_a_owner', 'org_b_owner'], budgetUsd: 2 }),
      },
      routes: [{ routeKey: `${origin} GET /`, origin, method: 'GET', pathTemplate: '/', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
      principals, allowedOrigins: [origin],
      v9RepoDir: repoDir, codeAuditHypotheses: [], leadMarketEnabled: false, assetConcurrency: 1, maxTurnsPerBranch: 1,
      matrixSweepEnabled: false,
      dataAccessObligations: obligations, policyLeads, sdlOperations,
      v9Transport: loopbackTransport,
      v9Verifier: async () => ({ verified: false, reason: 'none' }),
      v9TurnDriver: async () => [{ tool: 'complete', summary: 'done' }],
    }, { id: 'run-seam-disabled' })
    assert.equal(okOff, true)
    assert.equal(disabledDetail?.matrixSweep, undefined, 'matrixSweepEnabled=false must suppress matrix sweep even when env is 1')
    assert.equal(totalHttpHits, hitsBefore, 'zero HTTP requests should be sent when matrixSweepEnabled=false')
  } finally {
    if (prevMatrix === undefined) delete process.env.KOVO_V10_MATRIX_SWEEP
    else process.env.KOVO_V10_MATRIX_SWEEP = prevMatrix
  }
})

test('7: enrichMatrixSweepRoutes enriches /trpc/*, /api/trpc/*, POST /graphql, Auth X-Ray, and obligation route hints without duplicates', () => {
  const edgeDir = mkdtempSync(join(tmpdir(), 'kovo-enrich-edgekit-'))
  const docDir = mkdtempSync(join(tmpdir(), 'kovo-enrich-documenso-'))
  try {
    mkdirSync(join(edgeDir, 'server'), { recursive: true })
    writeFileSync(join(edgeDir, 'package.json'), JSON.stringify({ name: 'edgekit' }), 'utf8')
    writeFileSync(join(edgeDir, 'server', 'trpc.ts'), `
      export const appRouter = router({
        project: router({ list: protectedProcedure.query(() => []) }),
        task: router({ create: protectedProcedure.mutation(() => ({})) }),
      })
    `, 'utf8')
    writeFileSync(join(edgeDir, 'server', 'notes.ts'), '// PATCH /api/notes/bulk\n', 'utf8')

    const sparseBase: GridRoute[] = [{ routeKey: `${ORIGIN} GET /`, origin: ORIGIN, method: 'GET', pathTemplate: '/', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }]
    const edgeRoutes = enrichMatrixSweepRoutes({
      baseRoutes: sparseBase, primaryOrigin: ORIGIN, repoDir: edgeDir,
      obligations: [{
        id: 'obl_notes', kind: 'permissive_schema_mass_assignment', language: 'typescript',
        file: 'server/notes.ts', line: 1, model: 'Note', enclosingSymbol: 'bulk',
        missingPredicates: [], secondaryFkFields: [], severityHint: 'high', summary: 'note bulk',
      }],
      sdlOperations: [{ type: 'Query', field: 'node', file: 'server/graphql.ts', line: 1 }],
    })
    const edgeKeys = new Set(edgeRoutes.map(r => `${r.method} ${r.pathTemplate}`))
    assert.ok(edgeKeys.has('GET /trpc/project.list'), 'edgekit static tRPC query must enrich under /trpc/*')
    assert.ok(edgeKeys.has('POST /trpc/task.create'), 'edgekit static tRPC mutation must enrich under /trpc/*')
    assert.ok(edgeKeys.has('PATCH /api/notes/bulk'), 'obligation file route hint must enrich')
    assert.ok(edgeKeys.has('POST /graphql'), 'sdlOperations must enrich POST /graphql')
    assert.equal(edgeRoutes.length, new Set(edgeRoutes.map(r => r.routeKey)).size, 'no duplicate routeKeys')

    // Documenso-style /api/trpc mount detected from policyLeads routeHint / Next.js route.
    mkdirSync(join(docDir, 'server'), { recursive: true })
    writeFileSync(join(docDir, 'package.json'), JSON.stringify({ name: 'documenso' }), 'utf8')
    writeFileSync(join(docDir, 'server', 'trpc.ts'), `
      export const appRouter = router({
        document: router({ getDocumentById: protectedProcedure.query(() => ({})) }),
        team: router({ deleteTeam: protectedProcedure.mutation(() => ({})) }),
      })
    `, 'utf8')
    const docPolicyLeads: MissingRoleGuardLead[] = [{
      id: 'pol_doc_del', language: 'typescript', resource: 'team', file: 'server/trpc.ts', line: 1,
      enclosingSymbol: 'deleteTeam', operationHint: 'POST /api/trpc/team.deleteTeam', requiredRoles: ['owner'],
      guardedSiblings: ['updateTeam'], confidence: 'high', reason: 'privileged_sibling_divergence',
      routeHint: 'POST /api/trpc/team.deleteTeam',
      rolePremise: {
        kind: 'whitebox_guard_premise', resource: 'team', requiredRoles: ['owner'],
        operationHint: 'POST /api/trpc/team.deleteTeam', file: 'server/trpc.ts', line: 1, evidenceSummary: 'missing owner guard',
      },
    }]
    const docRoutes = enrichMatrixSweepRoutes({
      baseRoutes: sparseBase, primaryOrigin: ORIGIN, repoDir: docDir, policyLeads: docPolicyLeads,
    })
    const docKeys = new Set(docRoutes.map(r => `${r.method} ${r.pathTemplate}`))
    assert.ok(docKeys.has('GET /api/trpc/document.getDocumentById'), 'documenso tRPC query must enrich under /api/trpc/*')
    assert.ok(docKeys.has('POST /api/trpc/team.deleteTeam'), 'documenso policyLead routeHint must enrich under /api/trpc/*')
  } finally {
    rmSync(edgeDir, { recursive: true, force: true })
    rmSync(docDir, { recursive: true, force: true })
  }
})

test('8: seedAuthenticatedBaselines allows read-only GET /api/auth/session & /api/v1/me (even when isAuthInfra) to unlock Pass-2 nested App Router seeding', async () => {
  const seenPaths: string[] = []
  const transport: Option7EngineDeps['transport'] = async req => {
    seenPaths.push(`${req.method} ${req.path}`)
    if (req.method === 'GET' && req.path === '/api/auth/session') {
      return { status: 200, exchangeId: 'ex_sess', headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify({ user: { id: 'usr_a_1001', organizationId: 'cmo1234567890abcd', environmentId: 'cme1234567890abcd', teamId: 'cmt1234567890abcd' } }) }
    }
    if (req.method === 'GET' && req.path === '/api/v1/environments/cme1234567890abcd/surveys') {
      return { status: 200, exchangeId: 'ex_surv', headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify({ data: [{ id: 'cms1234567890abcd', environmentId: 'cme1234567890abcd' }] }) }
    }
    return { status: 404, exchangeId: 'ex_404', headers: { 'content-type': 'application/json' }, bodyText: '{"error":"not_found"}' }
  }
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const catalog = new WireTemplateCatalog()
  const routes: GridRoute[] = [
    { routeKey: `${ORIGIN} GET /api/auth/session`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/auth/session', authSchemes: ['cookie'], isMutation: false, isAuthInfra: true, authoritative: true },
    { routeKey: `${ORIGIN} GET /auth/logout`, origin: ORIGIN, method: 'GET', pathTemplate: '/auth/logout', authSchemes: ['cookie'], isMutation: false, isAuthInfra: true, authoritative: true },
    { routeKey: `${ORIGIN} GET /api/v1/environments/[environmentId]/surveys/[surveyId]`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/v1/environments/[environmentId]/surveys/[surveyId]', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  const res = await seedAuthenticatedBaselines({ transport, routes, principals: PRINCIPALS, allowedOrigins: [ORIGIN], wireCatalog: catalog, personaLedger: ledger })
  assert.ok(res.succeeded >= 2, `expected session + nested surveys to succeed, got ${JSON.stringify(res)}`)
  assert.ok(seenPaths.includes('GET /api/auth/session'), 'read-only GET /api/auth/session must be seeded even when isAuthInfra=true')
  assert.ok(!seenPaths.includes('GET /auth/logout'), 'non-session auth/ paths like /auth/logout must remain skipped')
  assert.ok(seenPaths.includes('GET /api/v1/environments/cme1234567890abcd/surveys'), 'Pass-2 must materialize nested App Router collection from session environmentId')
  assert.ok(ledger.list().some(e => e.resourceId === 'cms1234567890abcd'), 'Pass-2 nested survey ID must land in personaLedger')

  // Also verify fallback session probe when NextAuth catch-all hides /api/auth/session from static routes.
  const seenFallback: string[] = []
  const ledger2 = new PersonaObjectLedger({ principals: PRINCIPALS })
  const catalog2 = new WireTemplateCatalog()
  await seedAuthenticatedBaselines({
    transport: async req => { seenFallback.push(`${req.method} ${req.path}`); return transport(req) },
    routes: [{ routeKey: `${ORIGIN} GET /api/v1/environments/[environmentId]/surveys/[surveyId]`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/v1/environments/[environmentId]/surveys/[surveyId]', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true }],
    principals: PRINCIPALS, allowedOrigins: [ORIGIN], wireCatalog: catalog2, personaLedger: ledger2,
  })
  assert.ok(seenFallback.includes('GET /api/auth/session'), 'Pass-2 fallback must probe /api/auth/session when nested templates cannot materialize yet')
  assert.ok(seenFallback.includes('GET /api/v1/environments/cme1234567890abcd/surveys'), 'Pass-2 fallback must materialize nested App Router collection')
  assert.ok(ledger2.list().some(e => e.resourceId === 'cms1234567890abcd'))
})

/**
 * V10-P2 live wiring guards for the Option 7 engine (`src/server/v9/`):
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
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { CodeGraphToolArgs, CodeGraphToolOutcome, CodeGraphToolSession } from '../src/server/v9/code-graph-tool.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { buildV9LiveSeam, maybeRunV9Option7Engine } from '../src/server/v9/index.ts'
import { OPTION7_PI_TOOLS } from '../src/server/v9/live-turn-driver.ts'
import type { Option7TurnRecord } from '../src/server/v9/live-transcript-writer.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7EngineDeps, type Option7TurnRequest } from '../src/server/v9/option7-coordinator.ts'
import { PersonaObjectLedger } from '../src/server/v9/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/v9/wire-template-catalog.ts'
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
    const seam = buildV9LiveSeam({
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

test('3a: lead-market specialist turns are counted, recorded via onTurn, and read the live world state in the user brief', async () => {
  const observed: Option7TurnRecord[] = []
  const specialistReqs: Option7TurnRequest[] = []
  const res = await runOption7V9Engine(baseDeps({
    leadMarketEnabled: true, hasReasoningPool: true, budgetUsd: 10, maxTurnsPerBranch: 2,
    renderWorldState: () => `${HEADER}\n- env_live_for_specialists`,
    onTurn: r => { observed.push(r) },
    turnDriver: async req => {
      if (req.branchId.startsWith('specialist_')) { specialistReqs.push(req); return [{ tool: 'complete', summary: 'no leads' }] }
      return [{ tool: 'complete', summary: 'lead swept' }]
    },
  }))
  const specialistRecords = observed.filter(r => r.branchId.startsWith('specialist_'))
  assert.equal(specialistReqs.length, 4, 'all 4 specialist auditors ran')
  assert.equal(specialistRecords.length, 4, 'every specialist LLM turn reaches the durable-transcript hook')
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
        if (req.branchId.startsWith('specialist_')) seenSpecialistUsers.push(lastUserOf(req))
        return [{ tool: 'complete', summary: 'done' }]
      },
    }, { id: 'run-obl-thread' })
    assert.equal(ok, true)
    assert.ok(seenSpecialistUsers.some(u => u.includes('server/graphql.ts') || u.includes('Project')), 'dataAccessObligations must reach LeadMarket specialists')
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

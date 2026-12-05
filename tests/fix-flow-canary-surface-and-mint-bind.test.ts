/**
 * `flow_canary` reachability + host mint auto-binding (defensive QA: control vs. variant, benign canary markers only).
 *
 *   1. `flow_canary` is a first-class `verify_claim` / `run_experiment` oracle: schema, oracle lists and the 3-step
 *      dialect-free prompt recipe stay in lock-step (sys-contract), and both tools build valid `flowCanary` claims.
 *   2. `run_experiment(oracle:"flow_canary")` forwards `flowCanary` (never stripped with `canary`), auto-adds an anon
 *      control replaying the probe bytes, and a replayed `seedExchangeId` writes the FRESH canary — the exact shape that
 *      used to reject with `victim_mint_unbound` (fresh mint never written by the replayed seed).
 *   3. Live handlers: a cross-tenant read confirms through `runExperimentPlan` and `verify_claim` on the vulnerable twin and
 *      rejects on the clean twin (0 FP); the shared host mint ledger is bound to the victim's own 2xx carrier (after every
 *      clean replay pass), so a reused canary is refused fail-closed.
 *   4. `bindHostMintsFromRecordedExchanges`: owner-persona 2xx carriers bind (body / query / path, any sender); foreign or
 *      anonymous first carriers never re-attribute custody.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { V9LiveMetrics, LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import { runOption7V9Engine, type EngineHttpRequest, type EngineHttpResponse, type InvestigatorAction, type Option7EngineDeps } from '../src/server/engine/option7-coordinator.ts'
import {
  buildV11ClaimFromArgs, createV9LiveOracleHandlers, VERIFY_CLAIM_ORACLES, type HostAdjudicatedToolOutcome, type RunExperimentPlan, type SubmitVerifyScriptHandler,
} from '../src/server/engine/oracle-tool-handlers.ts'
import { OPTION7_VERIFY_TOOL_RULES } from '../src/server/engine/prompt-views.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { executeExperimentPlan, type ExperimentArm, type ExperimentBrokerTransport, type V11OracleClaim } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  bindHostMintsFromRecordedExchanges, evaluateLiveTenancyOrRbac, mintTenancyCanaryIntoLedger, type HostCanaryMintRecord,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:47019'
const OLD_CANARY = 'kovo_tc_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const FRESH = 'kovo_tc_f0e1d2c3b4a5968778695a4b3c2d1e0f'
const TOKENS = { org_a_owner: 'tok-org-a-owner-flow', org_b_owner: 'tok-org-b-owner-flow' } as const
type Handle = keyof typeof TOKENS

function persona(handle: Handle, tenantRef: string, origin: string): ResolvedPersona {
  return {
    id: `persona-${handle}`, handle, roleLabel: `owner (${tenantRef})`, originAllowlist: [origin], authKind: 'bearer',
    headerName: null, secret: TOKENS[handle], canaryMarkers: [], tenantRef, privilege: 'owner',
  } as unknown as ResolvedPersona
}
const personasFor = (origin: string): Map<string, ResolvedPersona> => new Map([['org_a_owner', persona('org_a_owner', 'org-a', origin)], ['org_b_owner', persona('org_b_owner', 'org-b', origin)]])
const PERSONAS = personasFor(ORIGIN)
const unboundMint = (canary: string, ownerPersona = 'org_a_owner', ownerTenant = 'org-a'): HostCanaryMintRecord => ({ canary, ownerPersona, ownerTenant, purpose: 'victim_seed' })
const parse = (s: string): Record<string, unknown> => JSON.parse(s) as Record<string, unknown>

/** Tiny docs app: POST /api/docs creates, GET /api/docs/:id reads. The clean twin scopes reads to the caller's tenant. */
function docsApp(vulnerable: boolean): (method: string, path: string, tenant: string | null, body?: string) => { status: number; body: string } {
  const docs = new Map<string, { tenant: string; title: string }>()
  return (method, path, tenant, body) => {
    if (!tenant) return { status: 401, body: '{"error":"unauthorized"}' }
    if (method === 'POST' && path === '/api/docs') {
      const id = `doc_${docs.size + 1}`, title = String((JSON.parse(body ?? '{}') as { title?: unknown }).title ?? '')
      docs.set(id, { tenant, title })
      return { status: 201, body: JSON.stringify({ id, title }) }
    }
    const doc = docs.get(path.split('?')[0]!.split('/').at(-1) ?? '')
    if (!doc || (!vulnerable && doc.tenant !== tenant)) return { status: 404, body: '{"error":"not_found"}' }
    return { status: 200, body: JSON.stringify({ id: path.split('/').at(-1), title: doc.title }) }
  }
}
const tenantOfHandle = (h: string | undefined): string | null => (h === 'org_a_owner' ? 'org-a' : h === 'org_b_owner' ? 'org-b' : null)

async function runScripted(actions: ReadonlyArray<readonly InvestigatorAction[]>, extra: Partial<Option7EngineDeps>): Promise<string[]> {
  const results: string[] = [], seen = new Set<string>()
  let turn = 0, seq = 0
  const app = docsApp(true)
  await runOption7V9Engine({
    leadMarketEnabled: false, matrixSweepEnabled: false, runId: `run_flow_${Math.random().toString(36).slice(2, 8)}`,
    routes: [{ routeKey: `${ORIGIN} POST /api/docs`, origin: ORIGIN, method: 'POST', pathTemplate: '/api/docs', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
      { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
    ],
    allowedOrigins: [ORIGIN],
    transport: async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
      seq += 1
      const out = app(req.method, req.path, tenantOfHandle(req.principalId), typeof req.body === 'string' ? req.body : undefined)
      return { status: out.status, exchangeId: `gx-${seq}`, headers: { 'content-type': 'application/json' }, bodyText: out.body, durationMs: 1 }
    },
    verifier: async () => ({ verified: false, reason: 'spy verifier' }),
    draftCompiler: () => { throw new Error('draft compiler spy') },
    turnDriver: async req => {
      for (const m of req.messages) if (m.role === 'tool' && m.name && !seen.has(m.name)) { seen.add(m.name); results.push(m.content) }
      const next = actions[turn]
      turn += 1
      return next ? [...next] : [{ tool: 'complete', summary: 'done' }]
    },
    maxAssets: 1, maxTurnsPerBranch: actions.length + 2,
    ...extra,
  } as Option7EngineDeps)
  return results
}

test('1: flow_canary is documented and schema-reachable from verify_claim AND run_experiment (sys-contract lock-step)', () => {
  const byName = new Map(OPTION7_PI_TOOLS.map(t => [t.name, t]))
  const props = (name: string): string[] => Object.keys((byName.get(name)!.parameters as { properties: Record<string, unknown> }).properties)
  assert.ok((VERIFY_CLAIM_ORACLES as readonly string[]).includes('flow_canary'))
  for (const k of ['oracle', 'canary', 'seedExchangeId', 'probeExchangeId', 'anonControlExchangeId']) assert.ok(props('verify_claim').includes(k), `verify_claim.${k}`)
  for (const k of ['oracle', 'canary', 'seedExchangeId', 'arms']) assert.ok(props('run_experiment').includes(k), `run_experiment.${k}`)
  assert.ok(byName.get('verify_claim')!.description.includes('"flow_canary"'))
  assert.ok(byName.get('run_experiment')!.description.includes('"flow_canary"'))
  const rules = OPTION7_VERIFY_TOOL_RULES.join('\n')
  assert.ok(rules.includes('flow_canary'))
  for (const step of ['mint_canary', 'victim_seed', 'run_experiment({"oracle":"flow_canary"', 'verify_claim({"oracle":"flow_canary"']) assert.ok(rules.includes(step), `recipe step ${step}`)

  const built = buildV11ClaimFromArgs({ oracle: 'flow_canary', canary: FRESH, seedExchangeId: 'ex_1', probeExchangeId: 'ex_2', anonControlExchangeId: 'ex_3' }, id => id.replace('ex_', 'gx-'))
  assert.ok(built.ok)
  assert.deepEqual(built.claim, { oracle: 'flow_canary', canary: FRESH, seedExchangeId: 'gx-1', probeExchangeId: 'gx-2', anonControlExchangeId: 'gx-3' })
  const missing = buildV11ClaimFromArgs({ oracle: 'flow_canary', canary: FRESH, probeExchangeId: 'ex_2' }, id => id)
  assert.equal(missing.ok, false)
  assert.deepEqual(!missing.ok && missing.missing, ['seedExchangeId', 'anonControlExchangeId'])
})

test('2: engine tools build flow_canary claims/plans: flowCanary forwarded, anon control auto-added, replayed seed writes the FRESH canary', async () => {
  const plans: RunExperimentPlan[] = [], claims: V11OracleClaim[] = []
  const rejected = (oracleId: string): HostAdjudicatedToolOutcome => ({ confirmed: false, reason: 'spy', oracleId, adjudicatorPath: oracleId, vulnClass: 'cross_tenant_data_access', rejectedBy: 'spy', missingFact: null, exchangeIds: [] })
  const submitVerifyScript: SubmitVerifyScriptHandler = Object.assign(async () => ({ confirmed: false, reason: 'unused' }), {
    verifyClaim: async (claim: V11OracleClaim): Promise<HostAdjudicatedToolOutcome> => { claims.push(claim); return rejected(claim.oracle) },
  })
  const exp = (args: Record<string, unknown>): InvestigatorAction[] => [{ tool: 'run_experiment', ...args } as unknown as InvestigatorAction]
  const results = await runScripted([
    [{ tool: 'http_send', principalId: 'org_a_owner', origin: ORIGIN, method: 'POST', path: '/api/docs', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: OLD_CANARY }) }],
    [{ tool: 'http_send', principalId: 'org_b_owner', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1' }],
    [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1' }],
    exp({ oracle: 'flow_canary', canary: FRESH, seedExchangeId: 'ex_1', arms: [{ role: 'probe', principalId: 'org_b_owner', method: 'GET', path: '/api/docs/doc_1', headers: { accept: 'application/json' } }] }),
    exp({ oracle: 'flow_canary', arms: [{ role: 'probe', principalId: 'org_b_owner', method: 'GET', path: '/api/docs/doc_1' }] }),
    [{ tool: 'verify_claim', oracle: 'flow_canary', canary: OLD_CANARY, seedExchangeId: 'ex_1', probeExchangeId: 'ex_2', anonControlExchangeId: 'ex_3' } as unknown as InvestigatorAction],
    [{ tool: 'verify_claim', oracle: 'flow_canary', canary: OLD_CANARY, seedExchangeId: 'ex_1', probeExchangeId: 'ex_2' } as unknown as InvestigatorAction],
  ], { oracleHandlers: { submitVerifyScript, runExperimentPlan: async plan => { plans.push(plan); return rejected('flow_canary') } } })

  assert.equal(plans.length, 1, 'only the well-formed flow_canary experiment reaches the host')
  const plan = plans[0]!
  assert.equal(plan.bugClass, 'authz_tenancy')
  assert.equal(plan.canary, FRESH)
  assert.equal(plan.flowCanary, FRESH, 'flowCanary rides with the plan so the adjudicator builds the flow_canary claim')
  assert.deepEqual(plan.arms.map(a => a.role), ['victim_setup', 'probe', 'anon_control'])
  assert.equal(plan.arms[0]!.principalId, 'org_a_owner')
  assert.ok(plan.arms[0]!.body!.includes(FRESH) && !plan.arms[0]!.body!.includes(OLD_CANARY), 'replayed seed writes the fresh canary, never the consumed one')
  const [, probe, anon] = plan.arms
  assert.equal(anon!.principalId, undefined, 'auto anon control carries no persona')
  assert.deepEqual({ ...anon, role: 'probe', principalId: 'org_b_owner' }, probe, 'anon control replays the probe bytes verbatim')

  const out = results.slice(3).map(parse)
  assert.equal(out[1]!.errorCode, 'INVALID_TOOL_ARGS', 'flow_canary run_experiment without a canary fails fast')
  assert.deepEqual(claims, [{ oracle: 'flow_canary', canary: OLD_CANARY, seedExchangeId: 'gx-1', probeExchangeId: 'gx-2', anonControlExchangeId: 'gx-3' }])
  assert.equal(out[3]!.errorCode, 'INVALID_TOOL_ARGS')
  assert.deepEqual(out[3]!.missing, ['anonControlExchangeId'])

  // Root-cause pin (single pass: by-id replays re-create a new object): the replayed seed used to carry the consumed canary,
  // so the fresh mint was never written -> victim_mint_unbound.
  const transportFor = (): ExperimentBrokerTransport => {
    const app = docsApp(true); let n = 0
    return { async sendHttp(arm: ExperimentArm) { n += 1; const r = app(arm.method, arm.path, tenantOfHandle(arm.principalId), arm.body); return { exchangeId: `hx-${n}`, status: r.status, body: r.body } } }
  }
  const stale = plan.arms.map(a => (a.role === 'victim_setup' ? { ...a, body: JSON.stringify({ title: OLD_CANARY }) } : a))
  const before = await executeExperimentPlan({ plan: { bugClass: 'authz_tenancy', origin: ORIGIN, arms: stale, mode: 'read', hostMintLedger: [unboundMint(FRESH)], autoChoreograph: false, replayCount: 1 }, transport: transportFor(), personas: PERSONAS })
  assert.equal(before.confirmed, false)
  assert.equal(before.rejectedBy, 'victim_mint_unbound')
  for (const flowCanary of [undefined, FRESH]) {
    const after = await executeExperimentPlan({ plan: { bugClass: 'authz_tenancy', origin: ORIGIN, arms: plan.arms, mode: 'read', ...(flowCanary ? { flowCanary } : {}), hostMintLedger: [unboundMint(FRESH)], autoChoreograph: false, replayCount: 1 }, transport: transportFor(), personas: PERSONAS })
    assert.equal(after.confirmed, true, `${flowCanary ? 'flow_canary' : 'tenancy_canary'}: ${after.reason}`)
    assert.equal(after.adjudicatorPath, flowCanary ? 'flow_canary' : 'tenancy_canary')
  }
})

async function startDocsServer(vulnerable: boolean): Promise<{ origin: string; close: () => Promise<void> }> {
  const app = docsApp(vulnerable)
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const auth = String(req.headers.authorization ?? '')
      const handle = (Object.keys(TOKENS) as Handle[]).find(h => auth === `Bearer ${TOKENS[h]}`)
      const out = app(req.method ?? 'GET', req.url ?? '/', tenantOfHandle(handle), Buffer.concat(chunks).toString('utf8'))
      res.statusCode = out.status
      res.setHeader('content-type', 'application/json')
      res.end(out.body)
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, close: async () => { server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())) } }
}

async function withLiveHandlers<T>(vulnerable: boolean, fn: (ctx: { origin: string; ledger: HostCanaryMintRecord[]; handlers: ReturnType<typeof createV9LiveOracleHandlers>; personas: Map<string, ResolvedPersona> }) => Promise<T>): Promise<T> {
  const app = await startDocsServer(vulnerable)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-flow-canary-'))
  const storage = new Store(dir)
  try {
    const { runId } = await setupApprovedRun(storage, { seeds: [app.origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'flow canary', 'verify cross-tenant read')
    const personas = personasFor(app.origin)
    const grant = {
      canRead: (candidate: string) => { try { return new URL(candidate).origin === app.origin } catch { return false } },
      audit: () => undefined, allowLocalLab: true, tier: 3, isStateChangeApproved: () => true, personas,
    } as unknown as Grant
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const host = { storage, broker, canaryBroker: undefined, signal: new AbortController().signal } as unknown as LiveRunGraph
    const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
    const ledger: HostCanaryMintRecord[] = []
    const handlers = createV9LiveOracleHandlers({ host, run, assignment, grant, secrets: [], metrics, approvedOrigins: [app.origin], verifyBackend: null, hostMintLedger: ledger })
    return await fn({ origin: app.origin, ledger, handlers, personas })
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    await app.close()
  }
}

test('3a: live run_experiment(flow_canary) confirms the vulnerable twin (2x clean replay), rejects the clean twin (0 FP), then binds the mint', { timeout: 60_000 }, async () => {
  for (const vulnerable of [true, false]) {
    await withLiveHandlers(vulnerable, async ({ origin, ledger, handlers, personas }) => {
      const canary = mintTenancyCanaryIntoLedger({ purpose: 'victim_seed', principalId: 'org_a_owner' }, personas, ledger)!.token
      const arms: ExperimentArm[] = [
        { role: 'victim_setup', origin, method: 'POST', path: '/api/docs', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: canary }), principalId: 'org_a_owner' },
        { role: 'probe', origin, method: 'GET', path: '/api/docs/doc_1', principalId: 'org_b_owner' },
        { role: 'anon_control', origin, method: 'GET', path: '/api/docs/doc_1' },
      ]
      const res = await handlers.runExperimentPlan!({ bugClass: 'authz_tenancy', origin, arms, canary, flowCanary: canary, autoChoreograph: false })
      if (vulnerable) {
        assert.equal(res.confirmed, true, res.reason)
        assert.equal(res.adjudicatorPath, 'flow_canary')
        assert.equal(res.replayVerifiedCount, 2)
        assert.ok(res.findingId)
      } else {
        assert.equal(res.confirmed, false, 'clean twin must never confirm')
        assert.equal(res.rejectedBy, 'probe_not_2xx')
      }
      const mint = ledger.find(m => m.canary === canary)!
      assert.ok(mint.mintedInExchangeId, 'the victim_setup 2xx carrier binds the shared host mint after the experiment')
      assert.equal(mint.ownerPersona, 'org_a_owner')
      const reuse = await handlers.runExperimentPlan!({ bugClass: 'authz_tenancy', origin, arms, canary, flowCanary: canary })
      assert.equal(reuse.confirmed, false)
      assert.equal(reuse.rejectedBy, 'host_preflight', 'a consumed canary is refused fail-closed')
    })
  }
})

test('3b: live verify_claim(flow_canary) over http_send-recorded exchanges binds the unbound mint and confirms only the vulnerable twin', { timeout: 60_000 }, async () => {
  for (const vulnerable of [true, false]) {
    await withLiveHandlers(vulnerable, async ({ origin, ledger, handlers }) => {
      ledger.push(unboundMint(FRESH))
      const ex = (exchangeId: string, persona: string | undefined, method: string, pathAndQuery: string, status: number, responseBody: string, requestBody?: string): RecordedRequestExchange =>
        ({ exchangeId, origin, method, pathAndQuery, ...(persona ? { persona } : {}), requestHeaders: { accept: 'application/json' }, ...(requestBody ? { requestBody, requestJson: JSON.parse(requestBody) } : {}), status, responseBody, responseJson: JSON.parse(responseBody), timestampMs: Date.now() })
      const recorded = [
        ex('gx-1', 'org_a_owner', 'POST', '/api/docs', 201, JSON.stringify({ id: 'doc_1', title: FRESH }), JSON.stringify({ title: FRESH })),
        vulnerable ? ex('gx-2', 'org_b_owner', 'GET', '/api/docs/doc_1', 200, JSON.stringify({ id: 'doc_1', title: FRESH })) : ex('gx-2', 'org_b_owner', 'GET', '/api/docs/doc_1', 404, '{"error":"not_found"}'),
        ex('gx-3', undefined, 'GET', '/api/docs/doc_1', 401, '{"error":"unauthorized"}'),
      ]
      const res = await handlers.submitVerifyScript!.adjudicateClaim!({ oracle: 'flow_canary', canary: FRESH, seedExchangeId: 'gx-1', probeExchangeId: 'gx-2', anonControlExchangeId: 'gx-3' }, recorded)
      assert.equal(res.confirmed, vulnerable, res.reason)
      assert.equal(res.adjudicatorPath, 'flow_canary')
      if (!vulnerable) assert.equal(res.rejectedBy, 'probe_not_2xx')
      assert.deepEqual(ledger.map(m => [m.mintedInExchangeId, m.mintedSeq]), [['gx-1', 1]], 'victim_seed mint bound to the victim 2xx carrier')
    })
  }
})

test('4: bindHostMintsFromRecordedExchanges binds owner 2xx carriers (any sender) and never re-attributes foreign custody', () => {
  const ex = (exchangeId: string, persona: string | undefined, method: string, pathAndQuery: string, status: number, requestBody?: string): RecordedRequestExchange =>
    ({ exchangeId, origin: ORIGIN, method, pathAndQuery, ...(persona ? { persona } : {}), ...(requestBody ? { requestBody } : {}), status, timestampMs: 1 })
  const bindOne = (mint: HostCanaryMintRecord, exchanges: RecordedRequestExchange[]): HostCanaryMintRecord => { const l = [mint]; bindHostMintsFromRecordedExchanges(l, exchanges, PERSONAS); return l[0]! }
  const body = JSON.stringify({ title: FRESH })

  assert.equal(bindOne(unboundMint(FRESH), [ex('a', 'org_b_owner', 'GET', '/x', 200), ex('b', 'org_a_owner', 'POST', '/api/docs', 201, body)]).mintedInExchangeId, 'b', 'request body carrier')
  assert.equal(bindOne(unboundMint(FRESH), [ex('q', 'org_a_owner', 'GET', `/api/docs?title=${FRESH}`, 200)]).mintedInExchangeId, 'q', 'query carrier')
  assert.equal(bindOne(unboundMint(FRESH), [ex('p', 'org_a_owner', 'PUT', `/api/docs/${FRESH}`, 204)]).mintedInExchangeId, 'p', 'path carrier')
  const retried = bindOne(unboundMint(FRESH), [ex('f', 'org_a_owner', 'POST', '/api/docs', 400, body), ex('s', 'org_a_owner', 'POST', '/api/docs', 201, body)])
  assert.deepEqual([retried.mintedInExchangeId, retried.mintedSeq], ['s', 2], 'a failed owner attempt is skipped; the owner 2xx carrier binds')
  assert.equal(bindOne(unboundMint(FRESH), [ex('x', 'org_b_owner', 'POST', '/api/notes', 201, body), ex('s', 'org_a_owner', 'POST', '/api/docs', 201, body)]).mintedInExchangeId, undefined, 'attacker carried it first: stays unbound')
  assert.equal(bindOne(unboundMint(FRESH), [ex('n', undefined, 'POST', '/api/docs', 201, body), ex('s', 'org_a_owner', 'POST', '/api/docs', 201, body)]).mintedInExchangeId, undefined, 'anon carried it first: stays unbound')
  assert.equal(bindOne({ ...unboundMint(FRESH), mintedInExchangeId: 'old' }, [ex('s', 'org_a_owner', 'POST', '/api/docs', 201, body)]).mintedInExchangeId, 'old', 'first binding wins')
  assert.equal(bindOne({ ...unboundMint(FRESH, 'org_b_owner', 'org-b'), purpose: 'attacker_mutation' }, [ex('s', 'org_b_owner', 'POST', '/api/docs', 201, body)]).mintedInExchangeId, undefined, 'only victim_seed mints bind')
  const ownerless = bindOne(unboundMint(FRESH, '', ''), [ex('s', 'org_a_owner', 'POST', '/api/docs', 201, body)])
  assert.deepEqual([ownerless.ownerPersona, ownerless.ownerTenant, ownerless.mintedInExchangeId], ['org_a_owner', 'org-a', 's'], 'an owner-less mint takes its first carrier as owner')

  // A ledger bound from the recorded transcript drives the tenancy_canary kernel to confirm (vulnerable) / reject (clean twin).
  for (const vulnerable of [true, false]) {
    const recorded: RecordedRequestExchange[] = [
      { ...ex('gx-1', 'org_a_owner', 'POST', '/api/docs', 201, body), requestJson: { title: FRESH }, responseBody: JSON.stringify({ id: 'doc_1', title: FRESH }), responseJson: { id: 'doc_1', title: FRESH } },
      vulnerable ? { ...ex('gx-2', 'org_b_owner', 'GET', '/api/docs/doc_1', 200), responseBody: JSON.stringify({ id: 'doc_1', title: FRESH }), responseJson: { id: 'doc_1', title: FRESH } } : { ...ex('gx-2', 'org_b_owner', 'GET', '/api/docs/doc_1', 404), responseBody: '{"error":"not_found"}' },
      { ...ex('gx-3', undefined, 'GET', '/api/docs/doc_1', 401), responseBody: '{"error":"unauthorized"}' },
    ]
    const ledger = [unboundMint(FRESH)]
    assert.equal(bindHostMintsFromRecordedExchanges(ledger, recorded, PERSONAS), 1)
    const out = evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', mode: 'read', recordedExchanges: recorded, personas: PERSONAS, terminalExchangeId: 'gx-2', hostMintLedger: ledger })
    assert.equal(out.confirmed, vulnerable, out.reason)
    assert.notEqual(out.rejectedBy, 'victim_mint_unbound')
  }
})

/**
 * Exact `hostExchangeId` threading (BrokerExchangeRecord -> CompiledReplayDraft -> live verifier match) and
 * 2xx | 3xx live ingest. Multiplexed endpoints (`POST /graphql`, tRPC batch, Next.js RSC action) share
 * origin/method/path, so URL-prefix matching mis-binds the terminal to the latest sibling; exact host ids must not.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { compileCausalReplayDraft, type BrokerExchangeRecord } from '../src/server/engine/causal-autocompiler.ts'
import { HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx, type LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildDerivedCryptoVerifyScript, matchHostExchangeIds } from '../src/server/engine/option7-helpers.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'

const ORIGIN = 'https://app.example.com'
const PERSONA = 'org-a:owner'

interface MuxCase { readonly name: string; readonly path: string; readonly headers: Record<string, string>; readonly bodies: readonly unknown[] }
const MUX_CASES: readonly MuxCase[] = [
  { name: 'GraphQL', path: '/graphql', headers: { 'content-type': 'application/json' }, bodies: ['ListProjects', 'UpdateProject', 'ListMembers'].map(operationName => ({ operationName, query: `query ${operationName} { id }` })) },
  { name: 'tRPC batch', path: '/api/trpc/project.list,project.update?batch=1', headers: { 'content-type': 'application/json' }, bodies: [0, 1, 2].map(i => ({ 0: { json: { op: i } } })) },
  { name: 'RSC action', path: '/dashboard/settings', headers: { 'next-action': 'a1b2c3d4e5f6a7b8c9d0', accept: 'text/x-component' }, bodies: [['list'], ['update'], ['members']] },
]

/** Three same-origin/method/path exchanges with distinct host ids, in engine (`ex_N`) and host (`hx-*`) id spaces. */
function muxFixture(c: MuxCase): { broker: BrokerExchangeRecord[]; recorded: RecordedRequestExchange[] } {
  const broker = c.bodies.map((body, i): BrokerExchangeRecord => ({
    exchangeId: `ex_${i + 1}`, hostExchangeId: `hx-${c.name.split(' ')[0]!.toLowerCase()}-${i + 1}`, seq: i + 1, timestamp: 1_000 + i,
    origin: ORIGIN, method: 'POST', path: c.path, status: 200, headers: { ...c.headers }, body, personaId: PERSONA, responseJson: { data: { ok: true, i } },
  }))
  const recorded = broker.map((ex, i): RecordedRequestExchange => ({
    exchangeId: ex.hostExchangeId!, origin: ORIGIN, method: 'POST', pathAndQuery: c.path, status: 200, persona: PERSONA, timestampMs: 1_000 + i,
    requestHeaders: { ...c.headers }, requestBody: JSON.stringify(ex.body), responseJson: ex.responseJson,
  }))
  return { broker, recorded }
}

for (const c of MUX_CASES) {
  test(`${c.name}: multiplexed terminal resolves by exact hostExchangeId (0 exchange_match_missing, no latest-sibling mis-bind)`, () => {
    const { broker, recorded } = muxFixture(c)
    const draft = compileCausalReplayDraft({ brokerExchanges: broker, capabilityNodes: [], terminalExchangeId: 'ex_2' })
    assert.equal(draft.terminal.exchangeId, 'ex_2')
    assert.equal(draft.terminal.hostExchangeId, broker[1]!.hostExchangeId, 'terminal carries its exact host id')
    for (const hop of draft.hops) assert.equal(hop.hostExchangeId, broker.find(b => b.exchangeId === hop.exchangeId)!.hostExchangeId, 'every hop carries its exact host id')

    const matched = matchHostExchangeIds(draft, recorded)
    assert.equal(matched.terminalExchangeId, broker[1]!.hostExchangeId, 'exact host id wins over the latest same-path sibling')
    assert.ok(matched.exchangeIds.length > 0, 'no exchange_match_missing')
    assert.ok(matched.exchangeIds.includes(broker[1]!.hostExchangeId!))
    assert.ok(!matched.exchangeIds.includes(broker[2]!.hostExchangeId!), 'later multiplexed sibling never joins the chain')

    // Legacy draft (no threaded host ids) shows the failure class this removes: fuzzy matching binds the LATEST sibling.
    const legacy = { ...draft, terminal: { ...draft.terminal, hostExchangeId: undefined }, hops: draft.hops.map(h => ({ ...h, hostExchangeId: undefined })) }
    assert.equal(matchHostExchangeIds(legacy, recorded).terminalExchangeId, broker[2]!.hostExchangeId)
  })
}

test('exact host ids that do not resolve (or mismatch origin/method) stay unbound — never fuzzily re-matched to a sibling (C17-E1)', () => {
  const { broker, recorded } = muxFixture(MUX_CASES[0]!)
  const draft = compileCausalReplayDraft({ brokerExchanges: broker, capabilityNodes: [], terminalExchangeId: 'ex_2' })
  const foreign = { ...draft, terminal: { ...draft.terminal, hostExchangeId: 'hx-unknown' }, hops: draft.hops.map(h => ({ ...h, hostExchangeId: 'hx-unknown' })) }
  assert.equal(matchHostExchangeIds(foreign, recorded).terminalExchangeId, undefined, 'an unknown verbatim id never binds the latest same-path sibling')
  const wrongMethod = recorded.map(ex => ex.exchangeId === broker[1]!.hostExchangeId ? { ...ex, method: 'GET' } : ex)
  assert.notEqual(matchHostExchangeIds(draft, wrongMethod).terminalExchangeId, broker[1]!.hostExchangeId, 'a mis-threaded id never binds a different operation')
})

test('observed control and post-mutation readback resolve by exact hostExchangeId (not the latest same-path sibling)', () => {
  const mk = (i: number, over: Partial<BrokerExchangeRecord>): BrokerExchangeRecord => ({ exchangeId: `ex_${i}`, hostExchangeId: `hx-${i}`, seq: i, timestamp: 1_000 + i, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, headers: { 'content-type': 'application/json' }, personaId: PERSONA, ...over })
  const mutation = { operationName: 'UpdateProject', query: 'mutation UpdateProject { updateProject(id: 1) { id } }' }, read = { operationName: 'Project', query: 'query Project { project(id: 1) { id } }' }
  const broker = [mk(1, { body: mutation, status: 403 }), mk(2, { body: mutation, status: 403 }), mk(3, { body: mutation }), mk(4, { body: read, responseJson: { data: { project: { id: 1 } } } }), mk(5, { body: read, responseJson: { data: { project: { id: 1 } } } })]
  const draft = compileCausalReplayDraft({ brokerExchanges: broker, capabilityNodes: [], terminalExchangeId: 'ex_3' })
  assert.equal(draft.control.source, 'observed')
  assert.equal(draft.control.hostExchangeId, broker.find(b => b.exchangeId === draft.control.exchangeId)!.hostExchangeId)
  assert.equal(draft.terminal.readbacks.postMutation?.source, 'observed')
  assert.equal(draft.terminal.readbacks.postMutation?.hostExchangeId, 'hx-4')
  const recorded: RecordedRequestExchange[] = broker.map((b, i) => ({ exchangeId: b.hostExchangeId!, origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', status: b.status, persona: PERSONA, timestampMs: 1_000 + i, requestBody: JSON.stringify(b.body) }))
  const matched = matchHostExchangeIds(draft, recorded)
  assert.equal(matched.terminalExchangeId, 'hx-3')
  assert.equal(matched.controlExchangeId, draft.control.hostExchangeId)
  assert.equal(matched.readbackExchangeId, 'hx-4')
  const strip = <T extends object>(o: T): T => ({ ...o, hostExchangeId: undefined })
  const legacy = matchHostExchangeIds({ ...draft, control: strip(draft.control), terminal: strip(draft.terminal), hops: draft.hops.map(strip) }, recorded)
  assert.deepEqual([legacy.terminalExchangeId, legacy.controlExchangeId], ['hx-5', 'hx-2'], 'fuzzy fallback mis-binds a later read op as terminal + the latest denial as control')
})

test('derived-crypto script pairs hops to exchanges by exact host id even when the matched list is longer', () => {
  const draft = {
    terminal: { origin: ORIGIN, method: 'POST', path: '/api/sign' },
    hops: [
      { hopId: 'hop_1', origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, hostExchangeId: 'hx-1', derivations: [] },
      { hopId: 'hop_2', origin: ORIGIN, method: 'POST', path: '/api/sign', status: 200, hostExchangeId: 'hx-3', personaId: PERSONA, derivations: [{ kind: 'hmac' as const, alg: 'sha256', inputHandles: ['cap:k'], outputHandle: 'cap:sig', bindingLocation: 'header:x-signature' }] },
    ],
    causalEdges: [{ kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: 'cap:k', alg: 'sha256' }],
  }
  const rec = (id: string, path: string, responseJson?: unknown): RecordedRequestExchange => ({ exchangeId: id, origin: ORIGIN, method: 'POST', pathAndQuery: path, status: 200, persona: PERSONA, timestampMs: 1, ...(responseJson ? { responseJson, responseBody: JSON.stringify(responseJson) } : {}) })
  const recorded = [rec('hx-1', '/graphql', { signingKey: 'k-1234567890abcdef1234' }), rec('hx-2', '/graphql'), rec('hx-3', '/api/sign')]
  const legacy = buildDerivedCryptoVerifyScript({ draft: { ...draft, hops: draft.hops.map(h => ({ ...h, hostExchangeId: undefined })) }, recordedExchanges: recorded, matchedExchangeIds: ['hx-1', 'hx-2', 'hx-3'], vulnClass: 'broken_access_control', allowedPersonas: [PERSONA] })
  assert.equal(legacy, null, 'positional pairing refuses a length mismatch')
  const script = buildDerivedCryptoVerifyScript({ draft, recordedExchanges: recorded, matchedExchangeIds: ['hx-1', 'hx-2', 'hx-3'], vulnClass: 'broken_access_control', allowedPersonas: [PERSONA] })
  assert.ok(script, 'exact pairing builds the derived-crypto script despite the longer matched list')
  assert.ok(script.includes(`${ORIGIN}/api/sign`) && script.includes(`${ORIGIN}/graphql`))
})

// --- 2xx | 3xx live ingest -----------------------------------------------------------------------------------------

function egressWith(result: Partial<BrokerExchangeResult>): { ctx: V9EgressCtx; ledger: PersonaObjectLedger; catalog: WireTemplateCatalog } {
  let n = 0
  const full: BrokerExchangeResult = {
    origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method: 'POST', pathAndQuery: '/projects', personaHandle: PERSONA, status: 200,
    mediaType: 'text/html', reqHeaders: {}, respHeaders: {}, setCookies: [], body: '', durationMs: 3, ...result,
  } as BrokerExchangeResult
  const host = {
    storage: { recordExchange: () => ({ id: `hx-live-${++n}` }), noteEndpointProbe: () => undefined, event: () => undefined },
    broker: { executeHttp: async () => full }, signal: new AbortController().signal,
    exchangeRecorder: { record: () => ({ id: `hx-live-${++n}` }) },
  } as unknown as LiveRunGraph
  const ledger = new PersonaObjectLedger(), catalog = new WireTemplateCatalog()
  const ctx: V9EgressCtx = {
    host, run: { id: 'run-1', scopeRevision: 1 } as V9EgressCtx['run'], assignmentId: 'asg-1', grant: { personas: new Map() } as unknown as V9EgressCtx['grant'], secrets: [],
    metrics: { probesSent: 0 } as V9EgressCtx['metrics'], recordedExchanges: [], exchangeMeta: new Map(), principalTiers: new Map(), deadlineMs: Date.now() + 60_000,
    breaker: new HostTimeoutBreaker(), personaLedger: ledger, wireCatalog: catalog,
  }
  return { ctx, ledger, catalog }
}

for (const status of [302, 303]) {
  test(`${status} create redirect (Location) ingests parent ids into personaLedger + wireCatalog`, async () => {
    const { ctx, ledger, catalog } = egressWith({ status, respHeaders: { location: '/organizations/orgA1234567/projects/prj9876543210' } })
    const res = await createV9BrokerTransport(ctx)({ origin: ORIGIN, method: 'POST', path: '/projects', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'name=demo', principalId: PERSONA })
    assert.equal(res.status, status)
    assert.equal(ctx.recordedExchanges.length, 1)
    const ids = ledger.list().map(e => `${e.entityKind}:${e.resourceId}:${e.ownerPersona}`).sort()
    assert.deepEqual(ids, [`organization:orgA1234567:${PERSONA}`, `project:prj9876543210:${PERSONA}`])
    assert.equal(catalog.list({ origin: ORIGIN }).length, 1, 'redirecting form action is a reusable wire exemplar')
  })
}

test('3xx to an auth/login page and 4xx responses never ingest; followed same-origin 2xx redirects do', async () => {
  const login = egressWith({ status: 302, respHeaders: { location: '/login?next=/organizations/orgA1234567' } })
  await createV9BrokerTransport(login.ctx)({ origin: ORIGIN, method: 'POST', path: '/projects', headers: {}, principalId: PERSONA })
  assert.equal(login.ledger.list().length, 0)
  const denied = egressWith({ status: 403, respHeaders: { location: '/organizations/orgA1234567' } })
  await createV9BrokerTransport(denied.ctx)({ origin: ORIGIN, method: 'POST', path: '/projects', headers: {}, principalId: PERSONA })
  assert.equal(denied.ledger.list().length + denied.catalog.list({ origin: ORIGIN }).length, 0)
  const followed = egressWith({ status: 200, redirectPaths: ['/organizations/orgA1234567/projects/prj9876543210'], finalPathAndQuery: '/organizations/orgA1234567/projects/prj9876543210' })
  await createV9BrokerTransport(followed.ctx)({ origin: ORIGIN, method: 'POST', path: '/projects', headers: {}, principalId: PERSONA })
  assert.equal(followed.ledger.list().filter(e => e.resourceId === 'prj9876543210').length, 1)
  const plain = egressWith({ status: 200, pathAndQuery: '/organizations/orgB7654321/projects' })
  await createV9BrokerTransport(plain.ctx)({ origin: ORIGIN, method: 'GET', path: '/organizations/orgB7654321/projects', headers: {}, principalId: PERSONA })
  assert.equal(plain.ledger.list().length, 0, 'a probe request path (attacker-chosen) is never harvested as owned')
})

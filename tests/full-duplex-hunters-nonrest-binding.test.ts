/**
 * Council Option C — Move 4: full-duplex hunter-probers + non-REST `operationKey` binding.
 *   - `LeadMarket.toFocusedAsset` / `parseHunterLeadActions`: `trpc:` / `graphql:` / `next_action:` leads keep their real
 *     HTTP transport (never `method: "trpc:..."` or `pathTemplate: "/"`);
 *   - `routeForObligation` / `LeadMarket.seedFromDiscovery`: ORM obligations bind to GraphQL SDL operations, tRPC
 *     procedures, and Server Actions by operation / model symbol (the model name need not appear in the URL path);
 *   - hunters get live wire / verify tools when a live executor is offered, and the hunter `wireDossier` survives the
 *     Lead Market into the focused asset the investigator runs.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { DataAccessObligation } from '../src/server/discovery/audit/data-access-obligations.ts'
import { LeadMarket, type ExecutableLead, type ExecutableLeadInput } from '../src/server/engine/lead-market.ts'
import { deferTurnResults, toTurnEntry } from '../src/server/engine/live-transcript-writer.ts'
import { matchObligationRoute, parseWireDossier, resolveLeadWireRoute } from '../src/server/engine/lead-operation-binding.ts'
import { HUNTER_LIVE_TOOL_NAMES, parseHunterLeadActions, resolveHunterToolNames, runMultiLensHunters } from '../src/server/engine/multi-lens-hunters.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildUncoveredFrontierLeads, executeLeadMarketSweep, routeForObligation, runSpecialistAuditors } from '../src/server/engine/specialist-auditors.ts'

const ORIGIN = 'http://127.0.0.1:4631'
const route = (method: string, pathTemplate: string, extra: Partial<GridRoute> = {}): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['cookie'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true, ...extra,
})
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const PRINCIPALS: GridPrincipal[] = [
  { id: 'acme_admin', tenantId: 'acme', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'globex_member', tenantId: 'globex', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
]
const ROUTES: GridRoute[] = [
  route('GET', '/api/trpc/team.byId'), route('POST', '/graphql', { operationKey: 'POST /graphql#gql:query:findNote' }),
  route('GET', '/surveys/:id/responses'), route('GET', '/settings'), route('POST', '/settings', { operationKey: 'POST /settings#next-action:9f1c' }),
  route('GET', '/api/users'),
]
const ob = (over: Partial<DataAccessObligation> & Pick<DataAccessObligation, 'id' | 'model' | 'enclosingSymbol' | 'file'>): DataAccessObligation => ({
  language: 'typescript', kind: 'unscoped_entity_lookup', line: 12, missingPredicates: ['organisationId'], secondaryFkFields: [], severityHint: 'high',
  summary: `unscoped ${over.model} lookup`, ...over,
} as DataAccessObligation)

const NON_REST_KEYS = ['trpc:organisation.member.invite.find', 'graphql:FindNote', 'next_action:deleteResponse'] as const
const EXPECTED_WIRE: Record<(typeof NON_REST_KEYS)[number], { method: string; pathTemplate: string; isMutation: boolean }> = {
  'trpc:organisation.member.invite.find': { method: 'GET', pathTemplate: '/api/trpc/organisation.member.invite.find', isMutation: false },
  'graphql:FindNote': { method: 'POST', pathTemplate: '/graphql', isMutation: false },
  'next_action:deleteResponse': { method: 'POST', pathTemplate: '/surveys/:id/responses', isMutation: true },
}

const assertRealWire = (method: string | undefined, pathTemplate: string | undefined, label: string): void => {
  assert.ok(method && /^(?:GET|POST|PUT|PATCH|DELETE)$/.test(method), `${label}: method is a real HTTP verb (got ${method})`)
  assert.ok(pathTemplate && pathTemplate.startsWith('/') && pathTemplate !== '/', `${label}: pathTemplate is a real wire path (got ${pathTemplate})`)
}

// ---- Non-REST operationKey -> real transport --------------------------------------------------------------------

test('LeadMarket.toFocusedAsset: trpc / graphql / next_action keys resolve to their real HTTP transport (never method "trpc:..." or path "/")', () => {
  for (const operationKey of NON_REST_KEYS) {
    const market = new LeadMarket()
    // A source-seeded lead carries only the logical key (or a garbled method copied from it) — the pre-fix corruption case.
    market.enqueue({ id: 'l1', operationKey, method: operationKey, vulnClass: 'bola', targetOracle: 'authz', evidenceStrength: 0.9 })
    const lead = market.popNext()!
    const asset = market.toFocusedAsset(lead, ROUTES, PRINCIPALS)
    const want = EXPECTED_WIRE[operationKey]
    assert.equal(asset.routes.length, 1, `${operationKey}: one focused route`)
    const r = asset.routes[0]!
    assertRealWire(r.method, r.pathTemplate, operationKey)
    assert.doesNotMatch(r.method, /:/)
    assert.deepEqual({ method: r.method, pathTemplate: r.pathTemplate, isMutation: r.isMutation }, want, operationKey)
    assert.equal(r.operationKey, operationKey, 'the logical operation key is preserved on the route')
    const h = asset.codeAuditHypotheses![0]!
    assert.equal(h.method, want.method); assert.equal(h.pathTemplate, want.pathTemplate); assert.equal(h.routeOrAction, operationKey)
    if (operationKey.startsWith('next_action:')) {
      const hint = (h as { verificationHint?: { actionId?: string; requiredHeaders?: readonly string[] } }).verificationHint
      assert.equal(hint?.actionId, 'deleteResponse', 'Server Action id rides the verify hint (Next-Action header)')
      assert.deepEqual(hint?.requiredHeaders, ['Next-Action: deleteResponse'])
    }
  }
})

test('seedFromDiscovery hypothesis keys: logical routeOrAction and per-operation #gql / #next-action fragments survive', () => {
  const market = new LeadMarket()
  market.seedFromDiscovery({
    routes: ROUTES, principals: PRINCIPALS,
    codeAuditHypotheses: [
      { id: 'h1', routeOrAction: 'trpc:organisation.member.invite.find', category: 'bola', summary: 'invite lookup lacks org scope' },
      { id: 'h2', method: 'POST', pathTemplate: '/graphql', routeOrAction: 'POST /graphql#gql:query:findNote', category: 'bola', summary: 'note lookup' },
    ],
  })
  const byId = new Map(market.listQueued().map(l => [l.id, l]))
  assert.equal(byId.get('hyp_h2')!.operationKey, 'POST /graphql#gql:query:findNote', 'GraphQL op fragment kept (not collapsed to POST /graphql)')
  const trpc = market.toFocusedAsset(byId.get('hyp_h1')!, ROUTES, PRINCIPALS).routes[0]!
  assert.deepEqual([trpc.method, trpc.pathTemplate], ['GET', '/api/trpc/organisation.member.invite.find'])
  const gqlAsset = market.toFocusedAsset(byId.get('hyp_h2')!, ROUTES, PRINCIPALS)
  assert.deepEqual(gqlAsset.routes.map(r => `${r.method} ${r.pathTemplate}`), ['POST /graphql'])
  // REST behavior is unchanged: an exact METHOD + path lead still matches its live route.
  const rest = new LeadMarket()
  rest.enqueue({ id: 'r1', operationKey: 'GET /api/users', method: 'GET', pathTemplate: '/api/users', vulnClass: 'bola', targetOracle: 'authz' })
  assert.deepEqual(rest.toFocusedAsset(rest.popNext()!, ROUTES, PRINCIPALS).routes.map(r => r.routeKey), [`${ORIGIN} GET /api/users`])
})

test('parseHunterLeadActions: non-REST hunter leads carry their wire route; Server Actions bind to a hosting page, not "/"', () => {
  const { leads, observations } = parseHunterLeadActions('authz', { vulnClass: 'bfla', oracle: 'authz' }, [act({
    tool: 'submit_specialist_leads', leads: NON_REST_KEYS.map(operationKey => ({ operationKey, summary: `lead on ${operationKey}` })),
  })], ['acme_admin'], ORIGIN, { n: 0 }, ROUTES)
  assert.equal(observations.length, 0)
  assert.deepEqual(leads.map(l => l.operationKey), [...NON_REST_KEYS])
  for (const l of leads) {
    assertRealWire(l.method, l.pathTemplate, l.operationKey!)
    const want = EXPECTED_WIRE[l.operationKey as (typeof NON_REST_KEYS)[number]]
    assert.deepEqual({ method: l.method, pathTemplate: l.pathTemplate }, { method: want.method, pathTemplate: want.pathTemplate })
  }
  // Without a name-matched page, an unnamed (hex) action binds to a page known to host Server Actions.
  assert.equal(resolveLeadWireRoute({ operationKey: 'next_action:7f00aa' }, ROUTES).pathTemplate, '/settings')
  // A lead that already carries a valid wire route keeps it.
  assert.equal(resolveLeadWireRoute({ operationKey: 'trpc:x.y', method: 'POST', pathTemplate: '/trpc/x.y' }, ROUTES).pathTemplate, '/trpc/x.y')
})

// ---- ORM obligation <-> non-REST operation binding --------------------------------------------------------------

test('routeForObligation matches GraphQL / tRPC / Server-Action obligations without the model name in the URL path', () => {
  const routes = [
    route('GET', '/api/users'), route('POST', '/graphql', { operationKey: 'POST /graphql#gql:query:findNote' }),
    route('POST', '/graphql', { operationKey: 'POST /graphql#gql:mutation:deleteNote' }),
    route('GET', '/api/trpc/organisation.member.invite.find'), route('POST', 'trpc:billing.invoice.void'),
    route('POST', '/surveys/:id/responses', { operationKey: 'POST /surveys/:id/responses#next-action:4be1' }),
  ]
  const gql = ob({ id: 'o1', model: 'Note', enclosingSymbol: 'findNote', file: 'src/graphql/resolvers/note.ts' })
  assert.equal(routes.find(r => r.pathTemplate.toLowerCase().includes('note')), undefined, 'legacy path-substring matching could not bind this obligation')
  assert.equal(routeForObligation(gql, routes)?.operationKey, 'POST /graphql#gql:query:findNote', 'exact SDL operation symbol wins')
  const gqlWrite = ob({ id: 'o1w', kind: 'permissive_schema_mass_assignment', model: 'Note', enclosingSymbol: 'deleteNote', file: 'src/graphql/resolvers/note.ts' })
  assert.equal(routeForObligation(gqlWrite, routes)?.operationKey, 'POST /graphql#gql:mutation:deleteNote')
  const trpc = ob({ id: 'o2', model: 'OrganisationMemberInvite', enclosingSymbol: 'findOrganisationMemberInvites', file: 'packages/trpc/server/organisation-router/find-organisation-member-invites.ts' })
  assert.equal(routeForObligation(trpc, routes)?.pathTemplate, '/api/trpc/organisation.member.invite.find', 'tRPC procedure tokens bind the model')
  const logicalTrpc = ob({ id: 'o3', kind: 'unverified_secondary_fk_binding', model: 'Invoice', enclosingSymbol: 'voidInvoice', file: 'src/server/billing/void-invoice.ts' })
  assert.equal(routeForObligation(logicalTrpc, routes)?.pathTemplate, 'trpc:billing.invoice.void')
  const action = ob({ id: 'o4', model: 'SurveyResponse', enclosingSymbol: 'deleteResponseAction', file: 'app/surveys/[id]/actions.ts' })
  assert.equal(routeForObligation(action, routes)?.operationKey, 'POST /surveys/:id/responses#next-action:4be1')
  assert.equal(matchObligationRoute(ob({ id: 'o5', model: 'Webhook', enclosingSymbol: 'listWebhooks', file: 'src/webhooks.ts' }), routes), undefined, 'unrelated model stays unbound (observation)')

  // Deterministic specialist seeds + Lead Market seeding bind to the per-operation key and real wire route.
  const market = new LeadMarket()
  market.seedFromDiscovery({ routes, principals: PRINCIPALS, obligations: [gql, logicalTrpc] })
  const seeded = new Map(market.listQueued().map(l => [l.id, l]))
  assert.deepEqual([seeded.get('ob_o1')?.operationKey, seeded.get('ob_o1')?.method, seeded.get('ob_o1')?.pathTemplate], ['POST /graphql#gql:query:findNote', 'POST', '/graphql'])
  assert.deepEqual([seeded.get('ob_o3')?.operationKey, seeded.get('ob_o3')?.method, seeded.get('ob_o3')?.pathTemplate], ['trpc:billing.invoice.void', 'POST', '/api/trpc/billing.invoice.void'])
  const frontier = buildUncoveredFrontierLeads({ routes, principals: PRINCIPALS, obligations: [gql] }, new Set())
  assert.ok(frontier.every(l => l.pathTemplate?.startsWith('/') && !l.method?.includes(':')), 'frontier leads never carry a logical path / method')
  assert.ok(frontier.some(l => l.operationKey === 'trpc:billing.invoice.void' && l.pathTemplate === '/api/trpc/billing.invoice.void'))
  assert.equal(frontier.find(l => l.operationKey === 'POST /graphql#gql:query:findNote')?.obligationKind, 'unscoped_entity_lookup')
})

test('runSpecialistAuditors deterministic seeds bind GraphQL / tRPC obligations (no-LLM floor)', async () => {
  const routes = [route('POST', '/graphql', { operationKey: 'POST /graphql#gql:query:findNote' }), route('GET', '/api/trpc/organisation.member.invite.find')]
  const res = await runSpecialistAuditors({
    routes, principals: PRINCIPALS, allowedOrigins: [ORIGIN],
    obligations: [
      ob({ id: 'a', model: 'Note', enclosingSymbol: 'findNote', file: 'src/graphql/resolvers/note.ts' }),
      ob({ id: 'b', model: 'OrganisationMemberInvite', enclosingSymbol: 'findOrganisationMemberInvites', file: 'packages/trpc/find-organisation-member-invites.ts' }),
    ],
  })
  const keys = res.leads.filter(l => l.specialistId === 'tenant_isolation_bola').map(l => `${l.operationKey} -> ${l.method} ${l.pathTemplate}`).sort()
  assert.deepEqual(keys, ['GET /api/trpc/organisation.member.invite.find -> GET /api/trpc/organisation.member.invite.find', 'POST /graphql#gql:query:findNote -> POST /graphql'])
  assert.equal(res.observations.filter(o => o.specialistId === 'tenant_isolation_bola').length, 0, 'no obligation degraded to an observation')
})

// ---- Full-duplex hunters + wire dossier ---------------------------------------------------------------------------

const LIVE_OFFERED = ['http_send', 'inspect_exchange', 'mint_canary', 'run_experiment', 'verify_claim', 'hmac_sign']

test('hunter tool allowlist: live wire / verify tools only when a live executor is offered', () => {
  const noop = async (): Promise<string> => '{}'
  const sourceOnly = resolveHunterToolNames({ executeSourceTool: noop, sourceToolNames: ['read_source', 'grep_source', 'http_send'], liveToolNames: LIVE_OFFERED })
  assert.deepEqual(sourceOnly, ['read_source', 'grep_source', 'submit_specialist_leads', 'complete'], 'no live executor => source-only (http_send never leaks via sourceToolNames)')
  const duplex = resolveHunterToolNames({ executeSourceTool: noop, sourceToolNames: ['read_source', 'repo_bash'], executeLiveTool: noop, liveToolNames: LIVE_OFFERED })
  for (const t of ['http_send', 'inspect_exchange', 'mint_canary', 'run_experiment', 'verify_claim', 'read_source', 'repo_bash', 'submit_specialist_leads', 'complete']) assert.ok(duplex.includes(t), `${t} offered`)
  assert.ok(!duplex.includes('hmac_sign'), 'only allowlisted live tools pass through')
  assert.ok(HUNTER_LIVE_TOOL_NAMES.includes('verify_claim'))
})

test('wireDossier parsing is bounded and never carries credential header values', () => {
  const d = parseWireDossier({
    wireExemplar: 'GET /api/trpc/organisation.member.invite.find?input=%7B%7D\nAuthorization: Bearer abc.def\nCookie: sid=s3cr3t\nAccept: application/json',
    setupSteps: ['create org as acme_admin', 42, 'invite globex_member', ...Array.from({ length: 20 }, (_, i) => `step ${i}`)], suspectedOracle: 'AUTHZ', bogus: 1,
  }, 'src/invites.ts:10')!
  assert.equal(d.handlerFileLine, 'src/invites.ts:10')
  assert.equal(d.suspectedOracle, 'authz')
  assert.ok(!d.wireExemplar!.includes('abc.def') && !d.wireExemplar!.includes('s3cr3t'), 'credential values redacted')
  assert.match(d.wireExemplar!, /Accept: application\/json/)
  assert.equal(d.setupSteps!.length, 12)
  assert.match(parseWireDossier({ wireExemplar: { headers: { authorization: 'Bearer zzz' }, body: { id: 1 } } })!.wireExemplar!, /"authorization":"\[redacted\]"/)
  assert.equal(parseWireDossier({ suspectedOracle: 'nope' }), undefined)
  assert.equal(parseWireDossier('x'), undefined)
})

/** One authz hunter that probes live in-session, verifies, then hands the lead off with its wire dossier. */
function fullDuplexDriver(seen: { tools: string[][]; briefs: string[] }) {
  return async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    if (req.branchId !== 'hunter_authz_tenancy_sessions') return [act({ tool: 'complete' })]
    seen.tools.push([...req.toolNames]); if (req.turn === 1) seen.briefs.push(req.messages[1]!.content)
    if (req.turn === 1) return [act({ tool: 'read_source', path: 'src/invites.ts' }), act({ tool: 'http_send', principalId: 'globex_member', origin: ORIGIN, method: 'GET', path: '/api/trpc/organisation.member.invite.find' })]
    if (req.turn === 2) return [act({ tool: 'verify_claim', terminalExchangeId: 'ex_2' })]
    if (req.turn === 3) {
      return [act({
        tool: 'submit_specialist_leads', leads: [{
          operationKey: 'trpc:organisation.member.invite.find', vulnClass: 'cross_tenant_data_access', confidence: 0.92, summary: 'invite list not scoped to caller org',
          wireDossier: { handlerFileLine: 'src/invites.ts:41', wireExemplar: 'GET /api/trpc/organisation.member.invite.find?input={"json":{"organisationId":"<victim>"}}\nCookie: sid=leak', setupSteps: ['acme_admin creates invite', 'globex_member lists acme invites'], suspectedOracle: 'authz' },
        }],
      })]
    }
    return [act({ tool: 'complete' })]
  }
}

test('full-duplex hunter: probes + verifies live in-session, then the wireDossier survives LeadMarket into the focused asset', async () => {
  const seen = { tools: [] as string[][], briefs: [] as string[] }, liveCalls: string[] = []
  const hunt = await runMultiLensHunters({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], lenses: ['authz_tenancy_sessions'], turnDriver: fullDuplexDriver(seen),
    executeSourceTool: async () => JSON.stringify({ ok: true, content: 'export const find = protectedProcedure.query(...)' }), sourceToolNames: ['read_source'],
    executeLiveTool: async (_sid, action) => { liveCalls.push(action.tool); return JSON.stringify((action.tool as string) === 'verify_claim' ? { verified: true } : { ok: true, exchangeId: 'ex_2', status: 200 }) },
    liveToolNames: LIVE_OFFERED,
  })
  assert.deepEqual(liveCalls, ['http_send', 'verify_claim'], 'live hands executed by the host live executor')
  assert.ok(seen.tools[0]!.includes('http_send') && seen.tools[0]!.includes('verify_claim') && seen.tools[0]!.includes('read_source') && seen.tools[0]!.includes('submit_specialist_leads'))
  assert.match(seen.briefs[0]!, /Live wire \/ verification tools available/)
  assert.match(seen.briefs[0]!, /wireDossier/)
  const s = hunt.summaries[0]!
  assert.equal(s.liveCalls, 2); assert.equal(s.liveConfirmations, 1); assert.equal(s.sourceCalls, 1); assert.equal(s.stopReason, 'settled')
  assert.equal(hunt.leads.length, 1)
  const lead = hunt.leads[0]!
  assert.deepEqual([lead.method, lead.pathTemplate], ['GET', '/api/trpc/organisation.member.invite.find'])
  assert.equal(lead.wireDossier?.handlerFileLine, 'src/invites.ts:41')
  assert.ok(!lead.wireDossier!.wireExemplar!.includes('leak'), 'cookie value never handed off')

  // Dedup hand-off: a queued duplicate without a dossier gains it; the focused asset renders it for the investigator.
  const market = new LeadMarket()
  market.enqueue({ ...lead, id: 'plain', wireDossier: undefined, evidenceStrength: 0.95 } as ExecutableLeadInput)
  const dup = market.enqueue(lead)
  assert.equal(dup.deduplicated, true)
  const popped = market.popNext()!
  assert.equal(popped.wireDossier?.suspectedOracle, 'authz', 'wireDossier survives LeadMarket dedup')
  const h = market.toFocusedAsset(popped, ROUTES, PRINCIPALS).codeAuditHypotheses![0]! as { detail?: string; file?: string; line?: number; verificationHint?: { controlVsVariant?: string } }
  assert.match(h.detail ?? '', /wire exemplar: GET \/api\/trpc\/organisation\.member\.invite\.find/)
  assert.equal(h.verificationHint?.controlVsVariant, 'acme_admin creates invite -> globex_member lists acme invites')
  assert.deepEqual([h.file, h.line], ['src/invites.ts', 41])
})

test('executeLeadMarketSweep threads live tools to hunters and hands the dossier-bearing lead to runFocusedAsset', async () => {
  const seen = { tools: [] as string[][], briefs: [] as string[] }, focused: ExecutableLead[] = []
  const sweep = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], turnDriver: fullDuplexDriver(seen),
    executeLiveTool: async (_sid, action) => JSON.stringify((action.tool as string) === 'verify_claim' ? { verified: false } : { ok: true, status: 200 }), liveToolNames: LIVE_OFFERED,
    runFocusedAsset: async (asset, lead) => {
      focused.push(lead)
      for (const r of asset.routes) { assert.doesNotMatch(r.method, /:/); assert.ok(r.pathTemplate.startsWith('/')) }
      return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [], turnsUsed: 1 }
    },
  })
  assert.ok(seen.tools.length > 0 && seen.tools[0]!.includes('http_send'), 'hunters ran full-duplex inside the sweep')
  const handed = focused.find(l => l.operationKey === 'trpc:organisation.member.invite.find')
  assert.ok(handed, 'hunter lead streamed into the market and was executed')
  assert.equal(handed!.wireDossier?.handlerFileLine, 'src/invites.ts:41')
  assert.equal(sweep.hunterSummaries.find(h => h.lensId === 'authz_tenancy_sessions')?.liveCalls, 2)
})

test('durable transcript: executor-settled hunter turns record each call\'s REAL result (quarantined send = error)', async () => {
  const seen = { tools: [] as string[][], briefs: [] as string[] }, inner = fullDuplexDriver(seen)
  const recorded: Array<{ turn: number; entries: ReturnType<typeof toTurnEntry>[] }> = []
  // Mirrors the coordinator's durable recorder: a turn whose caller settles results is parked until the executor reports back.
  const recorder = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    const actions = await inner(req)
    assert.equal(req.settlesResults, true, 'hunter sessions declare that they execute + settle their own actions')
    const placeholder = JSON.stringify({ ok: true, placeholder: true })
    return deferTurnResults(actions, results => recorded.push({
      turn: req.turn, entries: actions.map((a, i) => toTurnEntry(`c${i}`, a.tool, {}, results[i] ?? placeholder)),
    }))
  }
  const quarantined = JSON.stringify({ ok: false, tool: 'http_send', errorCode: 'BROKER_CIRCUIT_OPEN', message: 'Host quarantined' })
  await runMultiLensHunters({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], lenses: ['authz_tenancy_sessions'], turnDriver: recorder,
    executeSourceTool: async () => JSON.stringify({ ok: true, content: 'export {}' }), sourceToolNames: ['read_source'],
    executeLiveTool: async (_sid, action) => (action.tool as string) === 'http_send' ? quarantined : JSON.stringify({ verified: false }),
    liveToolNames: LIVE_OFFERED,
  })
  const all = recorded.flatMap(r => r.entries)
  assert.ok(recorded.length >= 3, 'every served hunter turn is durably recorded')
  assert.ok(!all.some(e => e.result.includes('placeholder')), 'no executed or refused call keeps a placeholder result')
  const send = all.find(e => e.tool === 'http_send')!
  assert.equal(send.isError, true, 'the quarantined-host probe is recorded as a tool error')
  assert.match(send.result, /BROKER_CIRCUIT_OPEN/)
  assert.match(all.find(e => e.tool === 'read_source')!.result, /export \{\}/, 'source tool results are the executed ones')
})

test('durable transcript: a hunter turn stopped before execution still settles (NOT_EXECUTED / TOOL_NOT_OFFERED errors)', async () => {
  const recorded: ReturnType<typeof toTurnEntry>[][] = []
  let stop = false
  await runMultiLensHunters({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], lenses: ['authz_tenancy_sessions'],
    shouldStop: () => (stop ? 'cancelled' : null),
    turnDriver: async req => {
      const actions = [act({ tool: 'http_send', origin: ORIGIN, method: 'GET', path: '/api/users' }), act({ tool: 'not_a_tool' })]
      stop = true // the run is cancelled while the turn is in flight
      const record = (results: readonly (string | undefined)[]): void => {
        recorded.push(actions.map((a, i) => toTurnEntry(`c${i}`, a.tool, {}, results[i] ?? '{"ok":true}')))
      }
      return deferTurnResults(actions, record)
    },
    executeLiveTool: async () => { throw new Error('must not execute after stop') }, liveToolNames: LIVE_OFFERED,
  })
  assert.equal(recorded.length, 1, 'the stopped turn is still durably recorded')
  const codes = recorded[0]!.map(e => [e.tool, e.isError, (JSON.parse(e.result) as { errorCode: string }).errorCode])
  assert.deepEqual(codes, [['http_send', true, 'NOT_EXECUTED'], ['not_a_tool', true, 'TOOL_NOT_OFFERED']])
})

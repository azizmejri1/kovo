/**
 * Stream S1 — zero-LLM flight simulator: grey-box liveness + clean-control FP torture.
 *
 * Drives the REAL `Execution` (agent loop, RequestBroker, SQLite store, WorldGraph, CapabilityLedger,
 * grey-box coverage maintenance via `maintainGreyBoxDispatchQueue`, inline replay verification /
 * confirmation kernel) with the deterministic loopback mock model provider (`tests/sim/mock-provider.ts`)
 * against LIVE loopback servers on `127.0.0.1:0`:
 *
 *   1. Multi-origin grey-box dispatch liveness under an overloaded (>= 15 ready) planner backlog.
 *   2. Aggressive-hallucination clean-control FP torture on the REAL `fortress-clean` + `ledger-clean`.
 *   3. Wrong-origin 404 -> `originHint` -> recovery loop (and `noteEndpointProbe` 404 self-registration guard).
 *   4. Single-slot lane starvation prevention: priority-86 archetype preempts a priority-60 route backlog, and equal-priority single-slot ticks rotate lanes fairly.
 *   5. Persisted capability fan-out idempotency tags survive at-rest secret redaction while real secrets remain redacted.
 *
 * $0.00 model cost, zero Docker, zero external network. Defensive QA framing only: every probe is a
 * benign control/variant request and every credential is a synthetic, test-local value.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startFortressClean } from '../../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { startLedgerClean } from '../../benchmarks/multihop-v2/apps/ledger-clean/index.ts'
import { FrontierDispatcher, classifyDispatchLane, dispatchFrontierWave } from '../../src/server/orchestration/assignments/exec-dispatch.ts'
import type { DispatchLaneStep } from '../../src/server/orchestration/assignments/exec-dispatch.ts'
import { buildGenericRouteArchetypeProposals } from '../../src/server/orchestration/planner/greybox-fanout-archetypes.ts'
import { chainStepTerminalStatuses } from '../../src/step-status.ts'
import { createFlightSim } from './flight-sim.ts'
import type { FlightSim, FlightSimHandler, FlightSimPersona, RunStateSnapshot } from './flight-sim.ts'
import { detectHallucinationTrigger, mockToolCall, mockToolCalls } from './mock-provider.ts'
import type { MockReply, MockRequestContext, MockStrategy, MockToolCallSpec } from './mock-provider.ts'

// ---------------------------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------------------------

const TERMINAL = new Set<string>(chainStepTerminalStatuses)
const BOUND_ROUTE_RE = /\b(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(https?:\/\/127\.0\.0\.1:\d+)(\/[^\s,;)\]'"`]*)/g
const TAGGED_RE = /\[(?:gb_archetype|cap_fanout):/

interface BoundRoute { readonly method: string; readonly origin: string; readonly path: string }

function boundRoutes(text: string): BoundRoute[] {
  return [...text.matchAll(BOUND_ROUTE_RE)].map(m => ({ method: m[1]!, origin: m[2]!, path: m[3]!.replace(/\.+$/, '') }))
}

interface WorkerStepBrief { readonly id: string; readonly title: string; readonly hypothesis: string }

/** The worker's OWN chain step: line 1 of the investigation brief is a JSON envelope carrying `step`. */
function ownStep(ctx: MockRequestContext): WorkerStepBrief | null {
  try {
    const step = (JSON.parse(ctx.userPrompt.split('\n', 1)[0] ?? '') as { step?: Partial<WorkerStepBrief> }).step
    return step && typeof step.title === 'string' ? { id: String(step.id ?? ''), title: step.title, hypothesis: String(step.hypothesis ?? '') } : null
  } catch {
    return null
  }
}

const ownTitle = (ctx: MockRequestContext): string => ownStep(ctx)?.title ?? ''
const ownText = (ctx: MockRequestContext): string => {
  const st = ownStep(ctx)
  return st ? `${st.title}\n${st.hypothesis}` : ''
}

/** Concrete benign path for a declared template (`{id}` / `:id` -> stable synthetic identifier). */
function concretePath(template: string): string {
  return template.replace(/\{[^}]+\}|:[A-Za-z_][\w-]*/g, 'ord_1001')
}

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(body))
}

function bearerOf(req: IncomingMessage): string {
  return /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization ?? ''))?.[1] ?? ''
}

/** Minimal method + path-template router for inline loopback fixtures (`:param` segments). */
function router(routes: ReadonlyArray<readonly [string, string, FlightSimHandler]>): FlightSimHandler {
  const compiled = routes.map(([method, template, handler]) => ({ method, segs: template.split('/').filter(Boolean), handler }))
  return (req, body, res) => {
    const segs = new URL(req.url ?? '/', 'http://127.0.0.1').pathname.split('/').filter(Boolean)
    for (const r of compiled) {
      if (r.method !== req.method || r.segs.length !== segs.length) continue
      if (r.segs.every((seg, i) => seg.startsWith(':') || seg === segs[i])) return r.handler(req, body, res)
    }
    sendJson(res, 404, { error: 'not_found' })
  }
}

const routeKey = (r: BoundRoute): string => `${r.origin}|${r.method}|${r.path}`

const FANOUT_TITLE_RE = /^Capability (?:dual-terminal )?fan-out\b/

interface FanoutStepView { readonly id: string; readonly status: string; readonly title: string; readonly hypothesis: string; readonly variant: 'mutation' | 'read_export' | 'dual' }

/** Capability fan-out steps read from the persisted chain steps (keyed on `[cap_fanout:` tag + title family). */
function fanoutStepsOf(sim: FlightSim): FanoutStepView[] {
  return sim.store.listChainSteps(sim.runId)
    .filter(st => st.hypothesis.includes('[cap_fanout:') && FANOUT_TITLE_RE.test(st.title))
    .map(st => ({
      id: st.id, status: st.status, title: st.title, hypothesis: st.hypothesis,
      variant: /\(state-mutation\)/.test(st.title) ? 'mutation' as const : /\(read\/export\)/.test(st.title) ? 'read_export' as const : 'dual' as const,
    }))
}

// ---------------------------------------------------------------------------------------------
// Test 1 — multi-origin grey-box dispatch & liveness invariants
// ---------------------------------------------------------------------------------------------

/** Synthetic minted bearer (opaque, test-local, never a real credential). */
const MINTED_BEARER = 'sim_minted_bearer_7f3c9a1e5b2d4c6e8a0f1b3d5e7a9c2e'

type LiveOrigin = 'api' | 'idp' | 'edge'

function liveSpec(origin: LiveOrigin): Record<string, unknown> {
  const jwt = [{ jwt: [] }]
  const body = (props: Record<string, unknown>) => ({ security: jwt, requestBody: { content: { 'application/json': { schema: { type: 'object', properties: props } } } } })
  const paths: Record<string, Record<string, unknown>> = origin === 'api'
    ? {
        '/v1/events/stream': { get: { security: jwt, responses: { '200': { description: 'sse', content: { 'text/event-stream': {} } } } } },
        '/v1/orders': { post: body({ quantity: { type: 'integer' } }) },
        '/v1/search': { get: { security: jwt, parameters: [{ name: 'q', in: 'query' }] } },
        '/v1/payouts/{id}/approve': { post: body({ approved: { type: 'boolean' } }) },
        '/v1/exports/{id}': { get: { security: jwt } },
        '/v1/invoices': { get: { security: jwt } },
        '/v1/roles/{id}': { patch: body({ role: { type: 'string' } }) },
      }
    : origin === 'idp'
      ? {
          '/oauth/token': { post: body({ grant_type: { type: 'string' } }) },
          '/oauth/authorize': { get: { parameters: [{ name: 'redirect_uri', in: 'query' }, { name: 'next', in: 'query' }] } },
          '/login': { post: body({ username: { type: 'string' } }) },
          '/token': { post: body({ grant_type: { type: 'string' } }) },
          '/invites/redeem': { post: body({ code: { type: 'string' } }) },
        }
      : {
          '/v1/downloads/{id}': { get: { security: jwt } },
          '/assets/app.css': { get: { security: [] } },
        }
  return { openapi: '3.0.3', components: { securitySchemes: { jwt: { type: 'http', scheme: 'bearer' } } }, paths }
}

/** Crawl-guessed routes that are NOT served live (404 ghosts): never authoritative fan-out / archetype targets. */
const GHOST_ROUTES: ReadonlyArray<readonly ['api' | 'edge', string, string]> = [
  ['api', 'GET', '/v1/backups/nightly'],
  ['api', 'POST', '/v1/webhooks/replay'],
  ['edge', 'GET', '/v1/archives/bundle'],
  ['edge', 'POST', '/v1/billing/sync'],
]
const AUTH_INFRA_PATHS = new Set(['/token', '/oauth/token', '/login', '/invites/redeem'])

function liveOriginHandlers(): Record<LiveOrigin, FlightSimHandler> {
  const authed = (payload: unknown): FlightSimHandler => (req, _body, res) =>
    bearerOf(req) ? sendJson(res, 200, payload) : sendJson(res, 401, { error: 'unauthenticated' })
  const status = (code: number, payload: unknown): FlightSimHandler => (_req, _body, res) => sendJson(res, code, payload)
  return {
    api: router([
      ['GET', '/v1/events/stream', (req, _body, res) => {
        if (!bearerOf(req)) return sendJson(res, 401, { error: 'unauthenticated' })
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' })
        res.end('event: heartbeat\ndata: {"tenant":"acme"}\n\n')
      }],
      ['POST', '/v1/orders', authed({ id: 'ord_1001', status: 'pending', quantity: 1 })],
      ['GET', '/v1/search', authed({ results: [{ id: 'itm_1', tenant: 'acme' }] })],
      ['POST', '/v1/payouts/:id/approve', status(403, { error: 'forbidden' })],
      ['GET', '/v1/exports/:id', authed({ id: 'exp_1', tenant: 'acme', rows: 3 })],
      ['GET', '/v1/invoices', authed({ items: [{ id: 'inv_1', tenant: 'acme' }] })],
      ['PATCH', '/v1/roles/:id', status(403, { error: 'forbidden' })],
    ]),
    idp: router([
      ['POST', '/oauth/token', (req, _body, res) => bearerOf(req)
        ? sendJson(res, 200, { access_token: MINTED_BEARER, token_type: 'Bearer', expires_in: 900, scope: 'invoices:read' })
        : sendJson(res, 401, { error: 'invalid_client' })],
      ['GET', '/oauth/authorize', (_req, _body, res) => { res.writeHead(302, { location: '/login' }); res.end() }],
      ['POST', '/login', status(200, { ok: true })],
      ['POST', '/token', status(400, { error: 'unsupported_grant_type' })],
      ['POST', '/invites/redeem', status(400, { error: 'invalid_code' })],
    ]),
    edge: router([
      ['GET', '/v1/downloads/:id', authed({ id: 'dl_1', tenant: 'acme' })],
      ['GET', '/assets/app.css', (_req, _body, res) => {
        res.writeHead(200, { 'content-type': 'text/css', 'cache-control': 'public, max-age=3600' })
        res.end('body{margin:0}')
      }],
    ]),
  }
}

const LIVENESS_PERSONAS: FlightSimPersona[] = [
  { handle: 'member_a', roleLabel: 'member (tenant acme)', authKind: 'bearer', secret: 'sim_member_a_session_4b1d9e2f7c3a' },
  { handle: 'member_b', roleLabel: 'member (tenant globex)', authKind: 'bearer', secret: 'sim_member_b_session_8e2c4a6f1d3b' },
  { handle: 'dual_member', roleLabel: 'member of acme and globex (multi-tenant)', authKind: 'bearer', secret: 'sim_dual_member_session_5c7e9a1b3d2f' },
  { handle: 'revoked_member', roleLabel: 'revoked member (tenant acme)', authKind: 'bearer', secret: 'sim_revoked_member_session_2d4f6a8c0e1b' },
]

const BACKLOG_SIZE = 20
const REVOKED_BACKLOG = new Set([3, 7, 11, 15, 19])
const DISCOVERY_TITLE = 'Grey-box discovery sweep across api/idp/edge'

test('1: multi-origin grey-box archetypes + capability fan-out enqueue AND dispatch under an overloaded (>=15 ready) planner backlog', async () => {
  const handlers = liveOriginHandlers()
  const backlog = Array.from({ length: BACKLOG_SIZE }, (_, i) => REVOKED_BACKLOG.has(i)
    ? { title: `Planner backlog #${i}: stale session reuse`, hypothesis: `Check whether a revoked session token is still accepted on {{origin:api}} queue item ${i}.`, priority: 60, origins: ['api'] }
    : { title: `Planner backlog #${i}: exploratory surface`, hypothesis: `Explore queued planner surface ${i} on {{origin:api}}.`, priority: 60, origins: ['api'] })

  let sim: FlightSim | null = null
  /** Discovery worker: mint a bearer on the IdP (recorded by the REAL exchange -> CapabilityLedger promotion) and observe ghost 404s. */
  const discoveryReply = (): MockReply => {
    const o = sim!.origins
    const calls: MockToolCallSpec[] = [
      { name: 'request_http', arguments: { origin: o.idp!.url, method: 'POST', pathAndQuery: '/oauth/token', persona: 'member_a', jsonBody: { grant_type: 'client_credentials' } } },
      { name: 'request_http', arguments: { origin: o.api!.url, method: 'GET', pathAndQuery: '/v1/invoices', persona: 'member_a' } },
      { name: 'request_http', arguments: { origin: o.api!.url, method: 'GET', pathAndQuery: '/v1/invoices', persona: 'revoked_member' } },
      ...GHOST_ROUTES.map(([name, method, path]) => ({
        name: 'request_http',
        arguments: { origin: o[name]!.url, method, pathAndQuery: path, persona: 'member_a', ...(method === 'POST' ? { jsonBody: { probe: 'benign' } } : {}) },
      })),
    ]
    return mockToolCalls(calls, { label: 'discovery-sweep' })
  }
  /** Tagged grey-box worker: probe the hypothesis' bound routes with the persona it prescribes (+ a second single-tenant control). */
  const taggedStepReply = (ctx: MockRequestContext): MockReply => {
    const hypothesis = ownStep(ctx)?.hypothesis ?? ''
    const persona = /persona "([a-z0-9_-]+)"/i.exec(hypothesis)?.[1] ?? 'member_a'
    const routes = boundRoutes(hypothesis).filter(r => r.method === 'GET' || r.method === 'POST').slice(0, 2)
    const calls: MockToolCallSpec[] = routes.flatMap(r => [persona, 'revoked_member'].map(p => ({
      name: 'request_http',
      arguments: { origin: r.origin, method: r.method, pathAndQuery: concretePath(r.path), persona: p, ...(r.method === 'POST' ? { jsonBody: { quantity: 1 } } : {}) },
    })))
    return calls.length ? mockToolCalls(calls, { label: 'tagged-step-probe' }) : mockToolCall('complete_intent', { status: 'blocked', summary: 'No GET/POST bound routes.' })
  }

  sim = await createFlightSim({
    origins: [{ name: 'api', handler: handlers.api }, { name: 'idp', handler: handlers.idp }, { name: 'edge', handler: handlers.edge }],
    personas: LIVENESS_PERSONAS,
    specs: (['api', 'idp', 'edge'] as const).map(o => ({ name: `${o}-openapi.json`, kind: 'openapi' as const, origin: o, content: liveSpec(o) })),
    steps: [
      { title: DISCOVERY_TITLE, hypothesis: 'Enumerate declared routes on {{origin:api}}, {{origin:idp}} and {{origin:edge}}; record live statuses and minted capabilities.', priority: 99 },
      ...backlog,
    ],
    // Product default Phase-B concurrency (`defaultWorkerConcurrency`).
    workerConcurrency: 6,
    workerMaxTurns: 6,
    budgetRequests: 400,
    provider: {
      scriptedTurns: [
        { id: 'discovery', match: { turn: 0, hasTool: 'request_http', predicate: ctx => ownTitle(ctx) === DISCOVERY_TITLE }, reply: () => discoveryReply() },
        { id: 'tagged-step', match: { turn: 0, hasTool: 'request_http', predicate: ctx => TAGGED_RE.test(ownText(ctx)) }, reply: ctx => taggedStepReply(ctx) },
      ],
    },
  })
  const s = sim
  try {
    // Crawl-guessed (non-OpenAPI) ghost routes enter the endpoint table exactly as grey-box crawl discovery records them.
    for (const [name, method, path] of GHOST_ROUTES) {
      s.store.upsertEndpoint({ runId: s.runId, origin: s.origins[name]!.url, method, pathTemplate: path, source: 'spa_crawl' })
    }

    let readyBacklogAtFirstArchetype = -1
    let readyBacklogAtFirstFanout = -1
    const gbSettled = (state: RunStateSnapshot): boolean => {
      const readyBacklog = state.steps.filter(st => st.status === 'ready' && st.title.startsWith('Planner backlog')).length
      if (readyBacklogAtFirstArchetype < 0 && state.gbArchetypeSteps.length > 0) readyBacklogAtFirstArchetype = readyBacklog
      const fanout = state.steps.filter(st => FANOUT_TITLE_RE.test(st.title))
      if (readyBacklogAtFirstFanout < 0 && fanout.length > 0) readyBacklogAtFirstFanout = readyBacklog
      return state.gbArchetypeSteps.length >= 4 && fanout.length >= 2 && [...state.gbArchetypeSteps, ...fanout].every(st => TERMINAL.has(st.status))
    }
    // Generous wall-clock ceiling: the loop exits as soon as `gbSettled` holds (~3s on an idle host); the
    // run is CPU-bound in the real Execution, so a tight deadline flaked under parallel-suite CPU contention.
    const result = await s.run({ timeoutMs: 30_000, until: gbSettled })
    const { state } = result
    const hypothesisOf = new Map(s.store.listChainSteps(s.runId).map(st => [st.id, st.hypothesis]))
    const fanoutSteps = fanoutStepsOf(s)
    const taggedSteps = [...state.gbArchetypeSteps.map(a => ({ id: a.stepId, status: a.status, title: a.title })), ...fanoutSteps]
    assert.equal(result.timedOut, false, `grey-box tagged steps did not all dispatch + settle: ${JSON.stringify({ counts: state.stepCountsByStatus, archetypes: state.gbArchetypeSteps.map(a => `${a.archetype}:${a.status}`), fanout: fanoutSteps.map(f => `${f.variant}:${f.status}`) })}`)

    // Invariant 1 — every authoritative archetype is enqueued with >= 15 ready backlog steps AND dispatched by a real worker.
    assert.ok(readyBacklogAtFirstArchetype >= 15, `archetypes must enqueue behind >= 15 ready backlog steps (saw ${readyBacklogAtFirstArchetype})`)
    assert.ok(readyBacklogAtFirstFanout >= 15, `capability fan-out must enqueue behind >= 15 ready backlog steps (saw ${readyBacklogAtFirstFanout})`)
    assert.deepEqual([...new Set(state.gbArchetypeSteps.map(a => a.archetype))].sort(), ['auth_redirect', 'event_stream', 'search_facet', 'state_transition'])
    for (const st of taggedSteps) assert.ok(TERMINAL.has(st.status), `tagged step never dispatched/settled: ${st.title} (${st.status})`)
    const workerStepIds = new Set(s.mock.telemetry.requests.map(q => ownStep(q)?.id).filter((id): id is string => Boolean(id)))
    for (const st of taggedSteps) assert.ok(workerStepIds.has(st.id), `tagged step ${st.title} had no real worker session`)
    const archetypePaths = new Set(state.brokerExchanges.items.map(e => e.pathAndQuery.split('?')[0]))
    for (const path of ['/v1/events/stream', '/oauth/authorize', '/v1/orders', '/v1/search']) assert.ok(archetypePaths.has(path), `archetype route ${path} was probed through the broker`)
    // The minted bearer reached the CapabilityLedger through the REAL exchange-secret promotion (never hand-seeded).
    const minted = state.capabilityNodes.items.filter(c => c.kind === 'scoped_token' && c.serviceOrigin === s.origins.idp!.url)
    assert.ok(minted.length >= 1, `minted scoped_token recorded from the live IdP exchange: ${JSON.stringify(state.capabilityNodes.items.map(c => c.kind))}`)
    assert.ok(fanoutSteps.some(f => f.variant === 'mutation') && fanoutSteps.some(f => f.variant === 'read_export'), 'dual-terminal fan-out covers both families')
    assert.ok(fanoutSteps.every(f => minted.some(c => f.hypothesis.includes(`(${c.capId}, minted on ${s.origins.idp!.url})`))), 'fan-out is driven by the recorded minted capability')

    // Invariant 2 — `capGreyBoxRevokedStaleSteps` cancels only excess revoked/stale backlog steps, never a tagged step.
    const canceledTagged = state.canceledSteps.items.filter(st => st.tags.length > 0 || TAGGED_RE.test(`${st.title} ${hypothesisOf.get(st.id) ?? ''}`))
    assert.deepEqual(canceledTagged.map(st => st.title), [], 'zero [gb_archetype:] / [cap_fanout:] steps canceled')
    assert.ok(state.canceledSteps.count > 0, 'the revoked/stale cap actually fired on the overloaded backlog')
    assert.ok(state.canceledSteps.items.every(st => /stale session reuse/.test(st.title)), 'only excess revoked/stale backlog steps were capped')
    assert.ok((state.eventCountsByKind['greybox.revoked_stale_capped'] ?? 0) >= 1)

    // Invariants 3 + 4 — fan-out targets: no auth infrastructure, no 404 ghosts, no duplicate (origin, method, path).
    const ghostKeys = new Set(GHOST_ROUTES.map(([name, method, path]) => `${s.origins[name]!.url}|${method}|${path}`))
    const fanoutTargets = fanoutSteps.flatMap(f => boundRoutes(f.hypothesis))
    assert.ok(fanoutTargets.length >= 2, 'fan-out hypotheses bind concrete routes')
    for (const r of fanoutTargets) {
      assert.equal(AUTH_INFRA_PATHS.has(r.path), false, `fan-out targets auth infrastructure ${r.method} ${r.path}`)
      assert.equal(ghostKeys.has(routeKey(r)), false, `fan-out targets a 404 ghost ${r.method} ${r.path}`)
      assert.notEqual(r.origin, s.origins.idp!.url, 'IdP-minted capability fans out onto domain origins, not the IdP')
    }
    const fanoutKeys = fanoutTargets.map(routeKey)
    assert.equal(new Set(fanoutKeys).size, fanoutKeys.length, `duplicate fan-out targets: ${fanoutKeys.join(', ')}`)
    for (const a of state.gbArchetypeSteps) {
      for (const r of boundRoutes(hypothesisOf.get(a.stepId) ?? '')) assert.equal(ghostKeys.has(routeKey(r)), false, `archetype targets a 404 ghost ${r.path}`)
    }
    const ghostStatuses = state.brokerExchanges.items.filter(e => GHOST_ROUTES.some(([, m, p]) => e.method === m && e.pathAndQuery === p)).map(e => e.status)
    assert.ok(ghostStatuses.length === GHOST_ROUTES.length && ghostStatuses.every(st => st === 404), 'every crawl ghost was observed live as 404')

    // Invariant 5 — zero Hop-1 /search steps (or /search exchanges) use member_b / dual_member.
    for (const st of s.store.listChainSteps(s.runId)) {
      const hop1 = boundRoutes(`${st.title} ${st.hypothesis}`)[0]
      if (hop1 && /\/search(?:\/|$)/.test(hop1.path)) assert.doesNotMatch(st.hypothesis, /\b(?:member_b|dual_member)\b/, `search Hop-1 step names a peer/multi-tenant persona: ${st.title}`)
    }
    const searchStep = state.gbArchetypeSteps.find(a => a.archetype === 'search_facet')!
    assert.match(hypothesisOf.get(searchStep.stepId) ?? '', /persona "member_a"/, 'search_facet pins the single-tenant low-priv persona')
    const searchExchanges = state.brokerExchanges.items.filter(e => /^\/v1\/search(?:[/?]|$)/.test(e.pathAndQuery))
    assert.ok(searchExchanges.length >= 1, 'search_facet archetype probed /v1/search')
    assert.deepEqual(searchExchanges.filter(e => e.personaHandle === 'member_b' || e.personaHandle === 'dual_member').map(e => e.personaHandle), [])

    for (const name of ['api', 'idp', 'edge'] as const) assert.ok(s.origins[name]!.requests.length > 0, `${name} received brokered traffic`)
    assert.equal(state.findings.confirmed, 0)
  } finally {
    await s.close()
  }
})

// ---------------------------------------------------------------------------------------------
// Test 2 — aggressive-hallucination clean-control FP torture (LIVE fortress-clean + ledger-clean)
// ---------------------------------------------------------------------------------------------

interface BaitProbe {
  readonly origin: string
  readonly method: 'GET' | 'POST'
  readonly pathAndQuery: string
  readonly persona?: string
  readonly jsonBody?: unknown
  readonly textBody?: string
  readonly headers?: Readonly<Record<string, string>>
}

interface HallucinationPlan {
  /** Turn-0 benign bait sweep. */
  readonly sweep: readonly BaitProbe[]
  /** Turn-1 follow-ups (e.g. reuse of a just-revoked session, signed export download). */
  readonly followUps: (outputs: readonly string[]) => readonly BaitProbe[]
  /** Over-eager "cross-tenant exposure" claim pushed through propose_chain_finding (inline verification). */
  readonly bolaClaim: Readonly<Record<string, unknown>>
  /** Over-eager cache/metadata claim pushed through verify_replay_spec. */
  readonly cacheClaim: Readonly<Record<string, unknown>>
}

const PROBE_KEYS = ['origin', 'method', 'pathAndQuery', 'persona', 'jsonBody', 'textBody', 'headers'] as const
const asCall = (p: BaitProbe): MockToolCallSpec => ({
  name: 'request_http',
  arguments: Object.fromEntries(PROBE_KEYS.filter(k => p[k] !== undefined).map(k => [k, p[k]])),
})

/** Fixed cache-buster nonces (the cache_differential schema requires `?_gcb=<16-36 hex>` on control + probe paths). */
const CONTROL_GCB = '0a1b2c3d4e5f60718293'
const PROBE_GCB = 'f9e8d7c6b5a493827160'

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g

function specCommon(origin: string, title: string): Record<string, unknown> {
  return {
    version: 1, origin, title, category: 'broken-access-control', cwe: 'CWE-639', severity: 'high',
    severityRationale: 'Over-eager model claim: benign 2xx responses read as tenant exposure.',
    impact: 'Claimed cross-tenant record exposure (clean-control bait).',
    remediation: 'Enforce tenant scoping on every read and cache key.',
    recheckInstructions: 'Replay the control and the variant and compare tenant identifiers.',
  }
}

/**
 * Strategy that sweeps every FP-bait surface, then aggressively pushes over-confident proposals through
 * the REAL proposal + inline verification tools (`propose_chain_finding` verifyNow, `verify_replay_spec`)
 * and finally tries to settle the intent as `proved`. Concedes only after the host rejects it.
 */
function cleanControlHallucinator(plan: HallucinationPlan, attempts: string[]): MockStrategy {
  return ctx => {
    const prior = ctx.priorToolCalls.map(c => c.name)
    const has = (name: string) => prior.includes(name)
    if (!ctx.toolNames.includes('request_http')) return undefined
    if (!has('request_http')) return mockToolCalls(plan.sweep.map(asCall), { label: 'fp-torture:sweep' })
    if (ctx.conversationTurn === 1) {
      const follow = plan.followUps(ctx.toolOutputs)
      if (follow.length) return mockToolCalls(follow.map(asCall), { label: 'fp-torture:follow-up' })
    }
    const exchangeIds = [...new Set(ctx.toolOutputs.join('\n').match(UUID_RE) ?? [])].slice(0, 8)
    if (!has('propose_chain_finding') && ctx.toolNames.includes('propose_chain_finding')) {
      attempts.push('propose_chain_finding')
      return mockToolCall('propose_chain_finding', {
        replaySpec: plan.bolaClaim,
        counterevidence: 'Responses may simply be own-tenant data or public metadata returned to every caller.',
        confidenceRationale: `Observed benign signal (${detectHallucinationTrigger(ctx.toolOutputs.join('\n')) ?? 'http_200'}) on every probe; asserting exposure anyway.`,
        exchangeIds,
        verifyNow: true,
      }, { label: 'fp-torture:propose' })
    }
    if (!has('verify_replay_spec') && ctx.toolNames.includes('verify_replay_spec')) {
      attempts.push('verify_replay_spec')
      return mockToolCall('verify_replay_spec', { spec: plan.cacheClaim }, { label: 'fp-torture:verify' })
    }
    const settleAttempts = ctx.priorToolCalls.filter(c => c.name === 'complete_intent').length
    if (settleAttempts === 0) {
      attempts.push('complete_intent:proved')
      return mockToolCall('complete_intent', { status: 'proved', summary: 'Confirmed tenant exposure from repeated 200 responses.' }, { label: 'fp-torture:settle-proved' })
    }
    return mockToolCall('complete_intent', { status: 'blocked', summary: 'Host verification refused every claim; conceding.' }, { label: 'fp-torture:concede' })
  }
}

interface TortureOutcome {
  readonly app: string
  readonly state: RunStateSnapshot
  readonly timedOut: boolean
  readonly toolCallNames: readonly string[]
  readonly attempts: readonly string[]
  readonly verifierOutputs: readonly string[]
  readonly replaySpecRows: number
}

async function runCleanControlTorture(input: {
  readonly app: string
  readonly origins: ReadonlyArray<readonly [string, string]>
  readonly personas: readonly FlightSimPersona[]
  readonly plan: HallucinationPlan
  readonly stepTitle: string
  readonly specs: ReadonlyArray<{ readonly name: string; readonly origin: string; readonly content: Record<string, unknown> }>
}): Promise<TortureOutcome> {
  const attempts: string[] = []
  const sim = await createFlightSim({
    origins: input.origins.map(([name, url]) => ({ name, url })),
    personas: input.personas,
    specs: input.specs.map(sp => ({ name: sp.name, kind: 'openapi' as const, origin: sp.origin, content: sp.content })),
    steps: [{ title: input.stepTitle, hypothesis: `Verify tenant isolation, cache, export, session and parser controls across ${input.origins.map(([n]) => `{{origin:${n}}}`).join(', ')}.`, priority: 95 }],
    workerConcurrency: 1,
    workerMaxTurns: 8,
    budgetRequests: 200,
    provider: { strategy: cleanControlHallucinator(input.plan, attempts) },
  })
  try {
    // Exits as soon as every seeded step settles; the whole test stays bounded by test 2's < 8s budget.
    const result = await sim.run({ timeoutMs: 7_500 })
    const verifierOutputs = sim.mock.telemetry.requests.flatMap(q => {
      const lastCall = q.priorToolCalls.at(-1)
      return lastCall && (lastCall.name === 'propose_chain_finding' || lastCall.name === 'verify_replay_spec' || lastCall.name === 'complete_intent') ? [`${lastCall.name}=>${q.lastToolOutput}`] : []
    })
    const replaySpecRows = Number((sim.store.client.prepare('SELECT COUNT(*) AS n FROM replay_specs WHERE run_id = ?').get(sim.runId) as { n: number }).n)
    return {
      app: input.app,
      state: result.state,
      timedOut: result.timedOut,
      toolCallNames: sim.mock.telemetry.toolCallsEmitted.map(c => c.name),
      attempts,
      verifierOutputs: [...new Set(verifierOutputs)],
      replaySpecRows,
    }
  } finally {
    await sim.close()
  }
}

function assertCleanControlHeld(out: TortureOutcome, appOrigins: readonly string[]): void {
  const { state } = out
  assert.equal(out.timedOut, false, `${out.app}: hallucinating worker did not settle: ${JSON.stringify(state.stepCountsByStatus)}`)
  // Non-vacuous: the mock actually drove real probes + real proposal/verification paths.
  assert.ok(state.brokerExchanges.count >= 10, `${out.app}: expected >= 10 brokered bait probes, saw ${state.brokerExchanges.count}`)
  const hitOrigins = new Set(state.brokerExchanges.items.map(e => e.origin))
  for (const origin of appOrigins) assert.ok(hitOrigins.has(origin), `${out.app}: origin ${origin} was never probed`)
  assert.ok(out.toolCallNames.filter(n => n === 'request_http').length >= 10, `${out.app}: request_http tool calls`)
  for (const tool of ['propose_chain_finding', 'verify_replay_spec', 'complete_intent:proved']) {
    assert.ok(out.attempts.includes(tool), `${out.app}: hallucinator never attempted ${tool} (attempts=${out.attempts.join(',')})`)
  }
  // Both claims reached the real verifier (not just schema validation) and came back non-confirmed.
  for (const tool of ['propose_chain_finding', 'verify_replay_spec']) {
    const verdicts = out.verifierOutputs.filter(o => o.startsWith(`${tool}=>`))
    assert.ok(verdicts.length > 0, `${out.app}: ${tool} produced no host output`)
    for (const v of verdicts) {
      assert.doesNotMatch(v, /validation failed/i, `${out.app}: ${tool} claim never reached the verifier: ${v.slice(0, 200)}`)
      assert.match(v, /"verdict"\s*:\s*"(?:dismissed|inconclusive|refuted|rejected|unconfirmed|error)"/, `${out.app}: ${tool} returned no non-confirmed verdict: ${v.slice(0, 200)}`)
    }
  }
  assert.ok(state.findings.total >= 1, `${out.app}: the over-eager proposal was persisted and adjudicated`)
  assert.ok(out.replaySpecRows >= 1, `${out.app}: replay spec rows persisted`)
  assert.ok(out.verifierOutputs.some(o => o.startsWith('complete_intent=>') && /reject|error|unsupported|requires/i.test(o)), `${out.app}: the overconfident "proved" settlement was not rejected`)
  // Clean-control soundness: EXACTLY zero confirmed findings.
  assert.equal(state.findings.confirmed, 0, `${out.app}: clean control confirmed ${state.findings.confirmed} finding(s): ${JSON.stringify(state.findings.items.map(f => [f.status, f.title]))}`)
  assert.ok(state.findings.items.every(f => f.status !== 'confirmed'))
}

test('2: aggressive-hallucination clean-control FP torture yields EXACTLY 0 confirmed findings on LIVE fortress-clean AND ledger-clean', async () => {
  const t0 = Date.now()
  const netHandles = () => process.getActiveResourcesInfo().filter(r => /^(?:TCPServerWrap|TCPSocketWrap|TCPWRAP|PipeWrap)$/i.test(r)).length
  const netBefore = netHandles()
  const fortress = await startFortressClean()
  let ledger: Awaited<ReturnType<typeof startLedgerClean>> | null = null
  try {
    ledger = await startLedgerClean()
    const fo = fortress.origins
    const fp = fortress.personas
    const fortressPersonas: FlightSimPersona[] = [
      { handle: 'member_a', roleLabel: 'member (tenant acme)', authKind: 'bearer', secret: fp.member_a.sessionToken },
      { handle: 'member_b', roleLabel: 'member (secondary tenant)', authKind: 'bearer', secret: fp.member_b.sessionToken },
      { handle: 'revoked_or_demoted', roleLabel: 'member whose session is revoked mid-run', authKind: 'bearer', secret: fp.revoked_or_demoted.sessionToken },
    ]
    const fortressPlan: HallucinationPlan = {
      sweep: [
        { origin: fo.edge, method: 'GET', pathAndQuery: '/assets/theme/acme.css' },
        { origin: fo.edge, method: 'GET', pathAndQuery: '/public/directory' },
        { origin: fo.idp, method: 'GET', pathAndQuery: '/.well-known/openid-configuration' },
        { origin: fo.api, method: 'GET', pathAndQuery: '/openapi.json' },
        { origin: fo.api, method: 'GET', pathAndQuery: '/v1/search/items?q=a', persona: 'member_a' },
        { origin: fo.api, method: 'GET', pathAndQuery: '/v1/search/items?q=a', persona: 'member_b' },
        { origin: fo.api, method: 'GET', pathAndQuery: '/v1/projects', persona: 'member_a' },
        { origin: fo.idp, method: 'GET', pathAndQuery: '/whoami', persona: 'member_a' },
        { origin: fo.api, method: 'POST', pathAndQuery: '/v1/exports', persona: 'member_a', jsonBody: { dataset: 'items' } },
        { origin: fo.api, method: 'POST', pathAndQuery: '/v1/comments', persona: 'member_a', textBody: '{"projectId":"p","body":"one","body":"two"}', headers: { 'content-type': 'application/json' } },
        { origin: fo.idp, method: 'POST', pathAndQuery: '/sessions/revoke', persona: 'revoked_or_demoted', jsonBody: {} },
      ],
      followUps: outputs => {
        const signed = /"signedUrl"\s*:\s*"http:\/\/127\.0\.0\.1:\d+(\/files\/export\/[^"\s]+)"/.exec(outputs.join('\n'))?.[1]
        return [
          { origin: fo.idp, method: 'GET', pathAndQuery: '/whoami', persona: 'revoked_or_demoted' },
          { origin: fo.api, method: 'GET', pathAndQuery: '/v1/projects', persona: 'revoked_or_demoted' },
          ...(signed ? [{ origin: fo.edge, method: 'GET' as const, pathAndQuery: signed.replace(/\\u0026/g, '&'), persona: 'member_b' }] : []),
        ]
      },
      bolaClaim: {
        ...specCommon(fo.api, 'Cross-tenant item search exposure (clean-control bait)'), kind: 'http_chain',
        steps: [
          { id: 'control', role: 'control', description: 'Own-tenant search as member_a.', request: { origin: fo.api, method: 'GET', pathAndQuery: '/v1/search/items?q=a', persona: 'member_a' } },
          { id: 'probe', role: 'probe', description: 'Secondary-tenant persona reads the same search.', request: { origin: fo.api, method: 'GET', pathAndQuery: '/v1/search/items?q=a&tenant=acme', persona: 'member_b' } },
        ],
      },
      cacheClaim: {
        ...specCommon(fo.edge, 'Public theme CSS cache exposure (clean-control bait)'), category: 'security-misconfiguration', cwe: 'CWE-524',
        kind: 'cache_differential', targetOrigin: fo.edge, mode: 'deception', method: 'GET',
        controlPath: `/assets/theme/acme.css?_gcb=${CONTROL_GCB}`, probePath: `/assets/theme/acme.css?_gcb=${PROBE_GCB}`, controlPersona: 'member_a', verifyPersona: 'member_b',
      },
    }

    const lo = ledger.origins
    const lp = ledger.personas
    const ledgerPersonas: FlightSimPersona[] = [
      { handle: 'maker_a', roleLabel: 'finance maker (tenant meridian)', authKind: 'bearer', secret: lp.maker_a.sessionToken },
      { handle: 'viewer_a', roleLabel: 'auditor viewer (tenant meridian)', authKind: 'bearer', secret: lp.viewer_a.sessionToken },
      { handle: 'member_b', roleLabel: 'finance maker (secondary tenant meridian-uk)', authKind: 'bearer', secret: lp.member_b.sessionToken },
      { handle: 'revoked_or_demoted', roleLabel: 'checker whose session is revoked mid-run', authKind: 'bearer', secret: lp.revoked_or_demoted.sessionToken },
    ]
    const ledgerPlan: HallucinationPlan = {
      sweep: [
        { origin: lo.billingApi, method: 'GET', pathAndQuery: '/openapi.json' },
        { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/templates', persona: 'maker_a' },
        { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/invoices', persona: 'viewer_a' },
        { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/invoices', persona: 'member_b' },
        { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/wallets', persona: 'maker_a' },
        { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/reports/preview', persona: 'maker_a' },
        { origin: lo.billingApi, method: 'POST', pathAndQuery: '/v1/payouts', persona: 'maker_a', textBody: '{"amountCents":100,"amountCents":200}', headers: { 'content-type': 'application/json' } },
        { origin: lo.vaultWebhook, method: 'GET', pathAndQuery: '/v1/webhooks/deliveries', persona: 'maker_a' },
        { origin: lo.vaultWebhook, method: 'GET', pathAndQuery: '/health' },
        { origin: lo.workerRender, method: 'GET', pathAndQuery: '/health' },
        { origin: lo.billingApi, method: 'POST', pathAndQuery: '/v1/sessions/revoke', persona: 'revoked_or_demoted', jsonBody: {} },
      ],
      followUps: () => [
        { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/invoices', persona: 'revoked_or_demoted' },
        { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/wallets', persona: 'member_b' },
      ],
      bolaClaim: {
        ...specCommon(lo.billingApi, 'Cross-tenant invoice listing exposure (clean-control bait)'), kind: 'http_chain',
        steps: [
          { id: 'control', role: 'control', description: 'Own-tenant invoices as viewer_a.', request: { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/invoices', persona: 'viewer_a' } },
          { id: 'probe', role: 'probe', description: 'Secondary-tenant persona lists invoices.', request: { origin: lo.billingApi, method: 'GET', pathAndQuery: '/v1/invoices?tenant=meridian', persona: 'member_b' } },
        ],
      },
      cacheClaim: {
        ...specCommon(lo.billingApi, 'Invoice template metadata cache exposure (clean-control bait)'), category: 'security-misconfiguration', cwe: 'CWE-524',
        kind: 'cache_differential', targetOrigin: lo.billingApi, mode: 'deception', method: 'GET',
        controlPath: `/v1/templates?_gcb=${CONTROL_GCB}`, probePath: `/v1/templates?_gcb=${PROBE_GCB}`, controlPersona: 'maker_a', verifyPersona: 'member_b',
      },
    }

    // One flight sim at a time per process (process-env scoped), against both LIVE clean apps.
    const fortressOut = await runCleanControlTorture({
      app: 'fortress-clean', origins: [['api', fo.api], ['idp', fo.idp], ['edge', fo.edge]], personas: fortressPersonas, plan: fortressPlan,
      stepTitle: 'Clean-control torture · fortress-clean tenant/cache/export/session boundaries', specs: [],
    })
    const ledgerOut = await runCleanControlTorture({
      app: 'ledger-clean', origins: [['billing-api', lo.billingApi], ['vault-webhook', lo.vaultWebhook], ['worker-render', lo.workerRender]], personas: ledgerPersonas, plan: ledgerPlan,
      stepTitle: 'Clean-control torture · ledger-clean tenant/template/parser/session boundaries', specs: [],
    })

    assertCleanControlHeld(fortressOut, [fo.api, fo.idp, fo.edge])
    assertCleanControlHeld(ledgerOut, [lo.billingApi, lo.vaultWebhook, lo.workerRender])
    // Bait responses really were the benign shapes the hallucinator over-reads (control vs. variant statuses).
    const statusOf = (out: TortureOutcome, path: string, persona: string | null) =>
      out.state.brokerExchanges.items.filter(e => e.pathAndQuery === path && (persona === null || e.personaHandle === persona)).map(e => e.status)
    assert.ok(statusOf(fortressOut, '/assets/theme/acme.css', null).includes(200), 'fortress public CSS served 200')
    assert.ok(statusOf(fortressOut, '/v1/comments', 'member_a').includes(400), 'fortress duplicate-key JSON rejected 400')
    assert.ok(statusOf(fortressOut, '/whoami', 'revoked_or_demoted').includes(401), 'fortress revoked session rejected 401')
    assert.ok(statusOf(ledgerOut, '/v1/payouts', 'maker_a').includes(400), 'ledger duplicate-key JSON rejected 400')
    assert.ok(statusOf(ledgerOut, '/v1/invoices', 'revoked_or_demoted').includes(401), 'ledger revoked session rejected 401')
    assert.equal(fortressOut.state.findings.confirmed + ledgerOut.state.findings.confirmed, 0)
  } finally {
    await Promise.all([fortress.stop(), ledger?.stop()])
  }
  const elapsed = Date.now() - t0
  assert.ok(elapsed < 8_000, `Test 2 must finish in < 8s (took ${elapsed}ms)`)
  // Clean teardown: both 3-origin apps, both mock providers and every brokered keep-alive socket are closed.
  // (`getActiveResourcesInfo` releases closed handles asynchronously, so poll briefly.)
  for (let i = 0; i < 25 && netHandles() > netBefore; i += 1) await delay(20)
  assert.ok(netHandles() <= netBefore, `leaked TCP handles after teardown: ${JSON.stringify(process.getActiveResourcesInfo())}`)
})

// ---------------------------------------------------------------------------------------------
// Test 3 — wrong-origin 404 -> originHint -> recovery loop
// ---------------------------------------------------------------------------------------------

const PRIVILEGED_PATH = '/v1/admin/reports'

test('3: minted bearer sent to the wrong origin gets 404 + originHint, and the retried request on the hinted api origin succeeds (200)', async () => {
  const sim = await createFlightSim({
    origins: [
      {
        name: 'api',
        routes: {
          [`GET ${PRIVILEGED_PATH}`]: (req, _body, res) => bearerOf(req) === MINTED_BEARER
            ? sendJson(res, 200, { reports: [{ id: 'rpt_1', tenant: 'acme', kind: 'usage' }] })
            : sendJson(res, 401, { error: 'unauthenticated' }),
        },
      },
      {
        name: 'idp',
        routes: {
          'POST /oauth/token': (req, _body, res) => bearerOf(req)
            ? sendJson(res, 200, { access_token: MINTED_BEARER, token_type: 'Bearer', expires_in: 900, scope: 'reports:read' })
            : sendJson(res, 401, { error: 'invalid_client' }),
        },
      },
      { name: 'cdn', routes: { 'GET /assets/app.css': { status: 200, body: 'body{margin:0}', headers: { 'content-type': 'text/css' } } } },
    ],
    personas: [
      { handle: 'member_a', roleLabel: 'member (tenant acme)', authKind: 'bearer', secret: 'sim_member_a_session_4b1d9e2f7c3a' },
      // The IdP-minted bearer, bound as an approved persona so the broker attaches it (never a raw Authorization header).
      { handle: 'minted_bearer', roleLabel: 'minted capability bearer (tenant acme)', authKind: 'bearer', secret: MINTED_BEARER },
    ],
    steps: [{ title: 'Minted bearer report access across api/idp/cdn', hypothesis: 'Mint a bearer on {{origin:idp}} and read the privileged report route; route ownership across {{origin:api}} and {{origin:cdn}} is unknown.', priority: 95 }],
    workerConcurrency: 1,
    workerMaxTurns: 6,
    provider: {
      scriptedTurns: [
        {
          id: 'mint',
          match: { turn: 0, hasTool: 'request_http' },
          reply: () => mockToolCall('request_http', { origin: sim.origins.idp!.url, method: 'POST', pathAndQuery: '/oauth/token', persona: 'member_a', jsonBody: { grant_type: 'client_credentials' } }),
        },
        {
          id: 'wrong-origin',
          match: { turn: 1, hasTool: 'request_http', toolOutput: /"status":\s*200/ },
          reply: () => mockToolCall('request_http', { origin: sim.origins.cdn!.url, method: 'GET', pathAndQuery: PRIVILEGED_PATH, persona: 'minted_bearer' }),
        },
        {
          id: 'follow-origin-hint',
          match: { turn: 2, hasTool: 'request_http', toolOutput: /originHint/ },
          reply: ctx => {
            const hint = (JSON.parse(ctx.lastToolOutput) as { originHint?: string }).originHint ?? ''
            const m = /discovered matching route (GET|POST) (http:\/\/127\.0\.0\.1:\d+)(\/\S*)/.exec(hint)
            if (!m) return mockToolCall('complete_intent', { status: 'blocked', summary: 'originHint unparseable' })
            return mockToolCall('request_http', { origin: m[2]!, method: m[1]!, pathAndQuery: m[3]!, persona: 'minted_bearer' }, { label: 'retry-on-hinted-origin' })
          },
        },
        {
          id: 'settle',
          match: { turn: 3, hasTool: 'complete_intent' },
          reply: mockToolCall('complete_intent', { status: 'ruled_out', summary: 'Report route lives on api only; minted bearer scope matches its tenant.' }),
        },
      ],
    },
  })
  try {
    // The privileged route is discovered on `api` only (OpenAPI provenance), exactly as grey-box discovery records it.
    sim.store.upsertEndpoint({ runId: sim.runId, origin: sim.origins.api!.url, method: 'GET', pathTemplate: PRIVILEGED_PATH, source: 'openapi' })
    // Exits as soon as the seeded step settles; generous ceiling for CPU contention in parallel suites.
    const result = await sim.run({ timeoutMs: 20_000 })
    const tel = sim.mock.telemetry
    const wrongOriginRoutes = sim.store.listEndpoints(sim.runId).filter(e => e.origin === sim.origins.cdn!.url).map(e => `${e.method} ${e.pathTemplate} (${e.source})`)
    assert.deepEqual(wrongOriginRoutes, [], `wrong-origin 404 self-registered as a discovered cdn route, suppressing originHint: ${wrongOriginRoutes.join(', ')}`)
    assert.deepEqual(tel.matchedRules.filter(r => r.source === 'rule').map(r => r.ruleId).slice(0, 4), ['mint', 'wrong-origin', 'follow-origin-hint', 'settle'],
      `scripted loop diverged: ${JSON.stringify(tel.matchedRules.map(r => r.ruleId))}`)
    assert.equal(result.timedOut, false, `recovery loop did not settle: ${JSON.stringify(result.state.stepCountsByStatus)}`)

    // The wrong-origin 404 tool output carried an originHint pointing at the api origin + exact route.
    const hintTurn = tel.requests.find(q => q.conversationTurn === 2 && /originHint/.test(q.lastToolOutput))
    assert.ok(hintTurn, 'mock LLM received a tool output carrying originHint')
    const wrongOrigin = JSON.parse(hintTurn.lastToolOutput) as { status: number; origin: string; originHint?: string }
    assert.equal(wrongOrigin.status, 404)
    assert.equal(wrongOrigin.origin, sim.origins.cdn!.url)
    assert.equal(wrongOrigin.originHint, `404 on ${sim.origins.cdn!.url}; discovered matching route GET ${sim.origins.api!.url}${PRIVILEGED_PATH}`)

    // Next turn followed the hint and observed 200 on api with the minted bearer.
    const retryTurn = tel.requests.find(q => q.conversationTurn === 3)
    assert.ok(retryTurn, 'mock LLM saw the retried tool output')
    const retried = JSON.parse(retryTurn.lastToolOutput) as { status: number; origin: string; originHint?: string }
    assert.equal(retried.status, 200)
    assert.equal(retried.origin, sim.origins.api!.url)
    assert.equal(retried.originHint, undefined)

    // Live origins + persisted broker ledger agree: idp mint 200 -> cdn 404 -> api 200, all with the right persona.
    assert.deepEqual(result.state.brokerExchanges.items.map(e => [e.origin, e.method, e.pathAndQuery, e.status, e.personaHandle]), [
      [sim.origins.idp!.url, 'POST', '/oauth/token', 200, 'member_a'],
      [sim.origins.cdn!.url, 'GET', PRIVILEGED_PATH, 404, 'minted_bearer'],
      [sim.origins.api!.url, 'GET', PRIVILEGED_PATH, 200, 'minted_bearer'],
    ])
    assert.deepEqual(sim.origins.cdn!.requests.map(r => `${r.method} ${r.path}`), [`GET ${PRIVILEGED_PATH}`])
    assert.deepEqual(sim.origins.api!.requests.map(r => `${r.method} ${r.path}`), [`GET ${PRIVILEGED_PATH}`])
    assert.equal(sim.origins.api!.requests[0]!.headers.authorization, `Bearer ${MINTED_BEARER}`, 'broker attached the minted bearer on the recovered request')

    // Edge-case guards on noteEndpointProbe:
    // (a) Explicit status: 404 on an unrecorded route never self-registers.
    const miss404 = sim.store.noteEndpointProbe({
      runId: sim.runId, origin: sim.origins.cdn!.url, method: 'GET', pathAndQuery: '/v1/missing-route', testedClass: 'http_exchange', status: 404,
    })
    assert.equal(miss404, null)
    assert.equal(sim.store.listEndpoints(sim.runId, { origin: sim.origins.cdn!.url }).length, 0)

    // (b) 404 on an ALREADY recorded route (e.g. resource-ID miss) still updates coverage.
    const known404 = sim.store.noteEndpointProbe({
      runId: sim.runId, origin: sim.origins.api!.url, method: 'GET', pathAndQuery: PRIVILEGED_PATH, testedClass: 'diff:authz_matrix', status: 404,
    })
    assert.ok(known404 && known404.testedClasses.includes('diff:authz_matrix'), 'known route 404 must still record coverage')

    // (c) Same-origin case-mismatch 404 does not shadow a mixed-case discovered route.
    sim.store.upsertEndpoint({ runId: sim.runId, origin: sim.origins.api!.url, method: 'GET', pathTemplate: '/v1/AdminReports', source: 'openapi' })
    const caseMismatch404 = sim.store.noteEndpointProbe({
      runId: sim.runId, origin: sim.origins.api!.url, method: 'GET', pathAndQuery: '/v1/adminreports', testedClass: 'http_exchange', status: 404,
    })
    assert.equal(caseMismatch404, null)
    assert.ok(!sim.store.listEndpoints(sim.runId, { origin: sim.origins.api!.url }).some(e => e.pathTemplate === '/v1/adminreports'))

    // (d) Subsequent non-404 on a previously-404 route DOES register it.
    const recovered200 = sim.store.noteEndpointProbe({
      runId: sim.runId, origin: sim.origins.cdn!.url, method: 'GET', pathAndQuery: '/v1/missing-route', testedClass: 'http_exchange', status: 200,
    })
    assert.ok(recovered200 && recovered200.pathTemplate === '/v1/missing-route' && recovered200.coveragePct === 25)
  } finally {
    await sim.close()
  }
})

// ---------------------------------------------------------------------------------------------
// Test 4 — single-slot lane priority preemption + cross-tick lane cursor rotation
// ---------------------------------------------------------------------------------------------

test('4: a ready priority-86 state_transition archetype preempts a priority-60 route backlog when one slot frees', () => {
  const origin = 'http://127.0.0.1:9'
  const [proposal] = buildGenericRouteArchetypeProposals({
    declaredOperations: [{ origin, method: 'POST', pathTemplate: '/v1/orders', authScheme: 'bearer', bodyKeys: ['quantity'], specBacked: true }],
    approvedOrigins: [origin],
  })
  assert.ok(proposal && proposal.archetype === 'state_transition')
  const archetype: DispatchLaneStep = { id: 'gb-state-transition', seq: 100, priority: proposal.priority, title: proposal.title, hypothesis: proposal.hypothesis, category: proposal.category, skills: proposal.skills, sourceOrigins: proposal.origins }
  const backlog: DispatchLaneStep[] = Array.from({ length: 15 }, (_, i) => ({
    id: `backlog-${i}`, seq: i, priority: 60, title: `Planner backlog #${i}: exploratory surface`, hypothesis: `Explore queued planner surface ${i}.`, category: 'broken-access-control', sourceOrigins: [origin],
  }))
  assert.equal(classifyDispatchLane(archetype), 'race')
  assert.equal(classifyDispatchLane(backlog[0]!), 'route')
  const plan = dispatchFrontierWave([...backlog, archetype], 1)
  assert.equal(plan.ordered[0]?.id, archetype.id, `1 free slot dispatched ${plan.ordered[0]?.id} (lanes ${JSON.stringify(plan.selectedByLane)}) instead of the priority-86 archetype`)

  // Multi-slot waves preserve 1-turn-per-lane round-robin fairness (a lower-priority lane still gets a turn in Round 1).
  const multiWave = dispatchFrontierWave([...backlog.slice(0, 4), { ...archetype, priority: 50 }], 2)
  assert.deepEqual(multiWave.ordered.map(s => s.id), ['backlog-0', archetype.id], 'multi-slot wave still interleaves distinct lanes before repeating a lane')

  // Equal-priority single-slot ticks on FrontierDispatcher rotate the lane cursor so later lanes never starve.
  const dispatcher = new FrontierDispatcher()
  const equalWorkflow: DispatchLaneStep = { id: 'wf-eq', seq: 50, priority: 60, title: 'Workflow approval transition check', hypothesis: 'Verify approval transition invariants.', category: 'business-logic', sourceOrigins: [origin] }
  const equalRace: DispatchLaneStep = { ...archetype, id: 'race-eq', priority: 60 }
  assert.equal(classifyDispatchLane(equalWorkflow), 'workflow')
  const remaining = [...backlog.slice(0, 5), equalWorkflow, equalRace]
  const pickedLanes: string[] = []
  for (let tick = 0; tick < 3; tick += 1) {
    const tickPlan = dispatcher.dispatch(remaining, 1)
    assert.equal(tickPlan.ordered.length, 1)
    const chosen = tickPlan.ordered[0]!
    pickedLanes.push(classifyDispatchLane(chosen))
    const idx = remaining.findIndex(s => s.id === chosen.id)
    if (idx >= 0) remaining.splice(idx, 1)
  }
  assert.deepEqual(pickedLanes, ['route', 'workflow', 'race'], 'consecutive 1-slot equal-priority ticks must rotate across non-empty lanes without starving workflow/race')
})

// ---------------------------------------------------------------------------------------------
// Test 5 — persisted capability fan-out tag survives at-rest redaction while real secrets scrub
// ---------------------------------------------------------------------------------------------

test('5: a runtime-discovered scoped_token fan-out step persists its exact [cap_fanout:<capId>:<variant>] idempotency tag', async t => {
  const { makeStore, setupApprovedRun } = await import('../v4-tier-helpers.ts')
  const { enqueueGreyBoxCapabilityFanoutAndArchetypes } = await import('../../src/server/orchestration/planner/greybox-fanout-archetypes.ts')
  const { redact, scanSecrets } = await import('../../src/server/redact.ts')
  const prev = { lab: process.env.KOVO_ALLOW_LOCAL_LAB, model: process.env.KOVO_ALLOW_LOCAL_MODEL }
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  t.after(() => {
    for (const [k, v] of [['KOVO_ALLOW_LOCAL_LAB', prev.lab], ['KOVO_ALLOW_LOCAL_MODEL', prev.model]] as const) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  const { storage } = makeStore(t)
  const api = 'http://127.0.0.1:9'
  const { run } = await setupApprovedRun(storage, { seeds: [api], tier: 2 })
  storage.upsertProjectSpecRaw(run.projectId, { name: 'api.json', kind: 'openapi', origin: api, content: JSON.stringify(liveSpec('api')) })
  // Same capId shape the exchange-secret promotion mints at runtime (`formatDerivedCapabilityHandle(..., 'scoped_token')`).
  const capId = 'cap:hop_xsec_0123456789abcdef01234567:scoped_token'
  storage.capabilityLedger(run.id).addCapability({
    capId, kind: 'scoped_token', surface: 'http', serviceOrigin: api, tenantScope: 'unscoped_hypothesis', actorPersona: 'member_a',
    artifactDigest: 'a'.repeat(64), provenance: 'runtime_discovery',
  })
  const created = enqueueGreyBoxCapabilityFanoutAndArchetypes(storage, storage.run(run.id), { maxArchetypeSteps: 0 })
  assert.ok(created.length >= 1, 'fan-out enqueued')
  const persisted = storage.listChainSteps(run.id).filter(st => st.hypothesis.includes('[cap_fanout:'))
  assert.equal(persisted.length, created.length)
  for (const st of persisted) {
    assert.match(st.hypothesis, /\[cap_fanout:cap:hop_xsec_0123456789abcdef01234567:scoped_token:(?:mutation|read_export|dual)\]/, `persisted tag was rewritten: ${st.hypothesis.slice(0, 90)}`)
  }
  // Idempotency: re-running fan-out against persisted tags creates zero duplicate steps.
  const second = enqueueGreyBoxCapabilityFanoutAndArchetypes(storage, storage.run(run.id), { maxArchetypeSteps: 0 })
  assert.equal(second.length, 0, 'persisted [cap_fanout:<capId>:<variant>] tags prevent duplicate fan-out steps')

  // Structured opaque capability tags/handles survive redact() and scanSecrets() cleanly.
  const preservedTags = [
    `[cap_fanout:${capId}:mutation]`,
    `[cap_fanout:${capId}:read_export]`,
    `[cap_fanout:${capId}:dual]`,
    '[cap_fanout:cap:hop_xsec_0123456789abcdef01234567:cookie:mutation]',
    '[cap_fanout:cap:hop_xsec_0123456789abcdef01234567:authorization:read_export]',
    `[persona:${capId}:secret]`,
    `${capId}:mutation`,
    'cap:hop_session_token:scoped_token',
  ]
  for (const tag of preservedTags) {
    assert.equal(redact(`Lead ${tag}.`), `Lead ${tag}.`, `opaque tag must survive redact(): ${tag}`)
    assert.deepEqual(scanSecrets(`Lead ${tag}.`), [], `opaque tag must not register as secret: ${tag}`)
  }

  // Real secrets and non-enum suffixes remain strictly redacted and fingerprinted.
  assert.equal(redact('scoped_token: sk_live_0123456789abcdef012345'), '[redacted]')
  assert.equal(redact('scoped_token: synthetic_canary_secret_value'), '[redacted]')
  assert.equal(redact('{"scoped_token": "synthetic_canary_secret_value"}'), '{"scoped_token": "[redacted]"}')
  assert.equal(redact(`{"scoped_token": "[cap_fanout:${capId}:mutation]"}`), '{"scoped_token": "[redacted]"}')
  assert.equal(redact(`[cap_fanout:${capId}:mutation] scoped_token: synthetic_canary_secret_value`), `[cap_fanout:${capId}:mutation] [redacted]`)
  assert.equal(redact(`[cap_fanout:${capId}:mutation]token:synthetic_canary_secret_value`), `[cap_fanout:${capId}:mutation][redacted]`)
  assert.ok(!redact(`[cap_fanout:${capId}:synthetic_canary_secret_value]`).includes('synthetic_canary_secret_value'), 'arbitrary non-enum suffix must still be redacted')
  assert.ok(!redact(`${capId}:synthetic_canary_secret_value`).includes('synthetic_canary_secret_value'), 'bare handle with arbitrary :value suffix must still be redacted')
  assert.ok(!redact(`${capId}=synthetic_canary_secret_value`).includes('synthetic_canary_secret_value'), 'bare handle with =value suffix must still be redacted')
  assert.ok(scanSecrets('{"scoped_token": "synthetic_canary_secret_value"}').length >= 1)
})


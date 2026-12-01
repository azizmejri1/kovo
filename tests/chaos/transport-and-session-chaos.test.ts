/**
 * Pillar 4 (S4) — Messy-LLM chaos & transport fault-injection suite.
 *
 * Defensive QA: every case drives the REAL production layers (RequestBroker, brokered transport
 * handlers, origin-route hint resolver, exchange recorder + capability promotion, World Graph,
 * VerifyRpcServer + worker `VerifyContext` SDK, SSE tool-arg tracker, proof-draft sanitizers, and the
 * SQLite `Store` / CapabilityLedger) against loopback `127.0.0.1:0` fixtures with synthetic canary
 * tokens only. Zero LLM calls, zero external network, deterministic seeded PRNG fuzzing.
 *
 *   1. Cross-origin 404 `originHint` + path-casing chaos (3 loopback origins, store-backed routes).
 *   2. Secret value redaction vs. field/header-name fidelity across 32+ seeded response shapes.
 *   3. Messy tool-arg / alias chaos (`hmac_sign`, `hash`, `http_send` nested `cap:*`, malformed JSON).
 *   4. Proof-draft sanitization & continuation hygiene (adversarial + seeded fuzz drafts).
 *   5. 12-worker concurrent SQLite write contention incl. `maintainGreyBoxDispatchQueue`.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { setImmediate as yieldTurn } from 'node:timers/promises'

import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../../src/server/boundary/transport/broker.ts'
import { buildBrokeredTransportHandlers, type ExecBrokeredTransportHost } from '../../src/server/boundary/transport/exec-brokered-transport.ts'
import { MAX_ORIGIN_HINT_ROUTES, createOriginRouteHintResolver } from '../../src/server/boundary/transport/origin-route-hint.ts'
import {
  buildNearMissProofDraft,
  isSearchDiscoveryContinuation,
  redactProofScriptSkeleton,
  renderHopContinuationRepairContext,
  sanitizeProofDraft,
} from '../../src/server/capability-ledger.ts'
import { collectWorldGraphFromStore, serializeWorldGraph } from '../../src/server/discovery/graph/world-graph.ts'
import { promoteExchangeSecretCapabilities } from '../../src/server/orchestration/exec-exchange.ts'
import { maintainGreyBoxDispatchQueue } from '../../src/server/orchestration/planner/greybox-coverage.ts'
import { redact, redactHeaders, redactJsonValue, redactZdrJsonValue, SENSITIVE_HTTP_HEADER_RE } from '../../src/server/redact.ts'
import { SseToolCallArgTracker, TOOL_CALL_JSON_REPAIR_HINT } from '../../src/server/runtime/llm/provider.ts'
import { detectMalformedToolCallArgs, formatMalformedToolArgsError } from '../../src/server/runtime/agent/session-middleware.ts'
import type { Run, Store as StoreType } from '../../src/server/store.ts'
import { Store } from '../../src/server/store.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VerifyRpcServer,
} from '../../src/server/verify/rpc/verify-rpc.ts'
import { VerifyContext } from '../../worker/kovo_verify/kovo_verify.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ---------------------------------------------------------------------------
// Shared deterministic helpers
// ---------------------------------------------------------------------------

/** mulberry32 — tiny seeded PRNG so every fuzz shape is reproducible from its seed. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
const pick = <T>(rng: () => number, items: readonly T[]): T => items[Math.floor(rng() * items.length)]!
const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
/** Synthetic high-entropy canary (never a real credential); `syn` prefix keeps it obviously fake. */
function syntheticCanary(rng: () => number, len = 36): string {
  let out = 'synCanary'
  for (let i = 0; i < len; i += 1) out += ALNUM[Math.floor(rng() * ALNUM.length)]
  return out
}
/** Every 14-char window of a canary — catches partial leaks, not just whole-value echoes. */
function canaryWindows(value: string, width = 14): string[] {
  const out: string[] = []
  for (let i = 0; i + width <= value.length; i += 7) out.push(value.slice(i, i + width))
  return out
}
function assertNoCanaryLeak(haystack: string, canaries: readonly string[], where: string): void {
  for (const c of canaries) {
    for (const w of canaryWindows(c)) {
      assert.equal(haystack.includes(w), false, `${where}: synthetic canary fragment leaked unredacted`)
    }
  }
}

async function listenLoopback(handler: (req: IncomingMessage, body: string, res: ServerResponse) => void): Promise<{ server: Server; origin: string; port: number }> {
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c)))
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf8'), res))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as { port: number }).port
  return { server, origin: `http://127.0.0.1:${port}`, port }
}
async function closeLoopback(server: Server): Promise<void> {
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
}
function sendJson(res: ServerResponse, status: number, value: unknown, headers: Record<string, string> = {}): void {
  const body = JSON.stringify(value)
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)), ...headers })
  res.end(body)
}

/** Temp SQLite store with explicit close-then-remove hygiene (never leaks a handle or temp dir). */
function openTempStore(label: string): { storage: StoreType; dir: string; dispose: () => void } {
  const dir = mkdtempSync(join(tmpdir(), `kovo-chaos-${label}-`))
  const storage = new Store(dir)
  let disposed = false
  return {
    storage,
    dir,
    dispose: () => {
      if (disposed) return
      disposed = true
      try { storage.close() } finally { rmSync(dir, { recursive: true, force: true }) }
    },
  }
}

function makeMultiOriginGrant(origins: readonly string[], ports: readonly number[]): Grant {
  const allowed = new Set(origins)
  return {
    origin: origins[0],
    // Tier 3 + exact-fingerprint approval: PATCH probes are approval-gated state validation.
    tier: 3,
    allowLocalLab: true,
    allowedPorts: [...ports],
    maxRpsPerOrigin: 500,
    canRead: o => allowed.has(o),
    isStateChangeApproved: () => true,
    audit: () => {},
  }
}

type ToolRes = { status: number; originHint?: string; bodyPreview: string; respHeaders?: Record<string, string>; exchangeId: string }

/**
 * Real `buildBrokeredTransportHandlers` wired to a real `RequestBroker` and a real temp `Store`.
 * Only host plumbing unrelated to the assertions (approval coordinator, staging tags, second-order
 * scan, coverage marks) is inert. `discoveredRoutes` mirrors execution.ts exactly, behind a spy.
 */
function buildRealTransport(storage: StoreType, run: Run, origins: readonly string[], ports: readonly number[], opts: {
  onExchange?: (run: Run, res: BrokerExchangeResult, exchangeId: string) => void
} = {}) {
  const broker = new RequestBroker({ transportConfig: { http2: false } })
  const grant = makeMultiOriginGrant(origins, ports)
  const asset = run.candidates[0]!
  const step = storage.addChainStep(run, {
    title: 'Chaos transport probe', hypothesis: 'Differential transport QA', category: 'broken-access-control',
    priority: 50, targetAssetIds: [asset.id], sourceOrigins: [...origins], skills: [],
  })
  const worker = storage.makeWorker(run, 'investigation', asset, step.title, step.hypothesis, { stepId: step.id, sourceOrigins: [...origins] })
  const spy = { routeLookups: 0 }
  const host = {
    storage,
    broker,
    browser: {},
    canaryBroker: {},
    stagingCreatedEntities: new Map<string, Set<string>>(),
    check: () => run,
    approvedOriginsSet: () => new Set(origins),
    parseOriginForRun: (_r: Run, raw: string) => new URL(raw).origin,
    markEndpointCoverage: () => {},
    discoveredRoutes: (r: Run) => {
      spy.routeLookups += 1
      return storage.listEndpoints(r.id, { orderBy: 'updated', limit: MAX_ORIGIN_HINT_ROUTES })
    },
    scanSecondOrderExchange: () => {},
    postCanaryLead: () => null,
    stagingTagAgentRequest: () => ({ headers: {} }),
    stageAgentRaceBurst: (_a: unknown, _b: unknown, _c: unknown, _d: unknown, reqs: unknown) => reqs,
    waitForTier3Approval: async () => ({ approved: true }),
    executeApprovedRaceBurst: async (_j: unknown, _r: unknown, _g: unknown, _s: unknown, o: { execute: () => Promise<unknown> }) => o.execute(),
    executeApprovedBatch: async (_j: unknown, _r: unknown, _g: unknown, _s: unknown, o: { execute: () => Promise<unknown> }) => o.execute(),
  } as unknown as ExecBrokeredTransportHost
  const handlers = buildBrokeredTransportHandlers(host, {
    job: { run, assignment: worker } as never,
    step,
    grant,
    session: { stage: async () => null } as never,
    boardTools: { noteEvidence: () => {} } as never,
    currentSecrets: () => [],
    trackPersonaResources: (r: Run, res: BrokerExchangeResult, id: string) => opts.onExchange?.(r, res, id),
  } as never)
  const signal = AbortSignal.timeout(20_000)
  const send = async (origin: string, method: string, pathAndQuery: string, extra: Record<string, unknown> = {}): Promise<ToolRes> =>
    await handlers.request_http!({ origin, method, pathAndQuery, ...extra } as never, signal) as unknown as ToolRes
  return { handlers, send, spy, broker, grant, worker }
}

// ===========================================================================
// 1. Cross-Origin 404 `originHint` & Path-Casing Chaos
// ===========================================================================

test('1: cross-origin 404 originHint + path-casing chaos over 3 real loopback origins', async () => {
  const hits: string[] = []
  const api = await listenLoopback((req, _b, res) => {
    const u = new URL(req.url ?? '/', 'http://x'); hits.push(`api ${req.method} ${u.pathname}`)
    if (req.method === 'PATCH' && /^\/v1\/scim\/users\/[^/]+$/.test(u.pathname)) return sendJson(res, 200, { ok: true })
    if (u.pathname === '/v1/me') return sendJson(res, 401, { error: 'unauthenticated' })
    if (u.pathname === '/v1/admin/audit') return sendJson(res, 403, { error: 'forbidden' })
    if (u.pathname === '/v1/health') return sendJson(res, 200, { ok: true })
    return sendJson(res, 404, { error: 'not found' })
  })
  const idp = await listenLoopback((req, _b, res) => {
    const u = new URL(req.url ?? '/', 'http://x'); hits.push(`idp ${req.method} ${u.pathname}`)
    if (u.pathname === '/oauth/authorize') return sendJson(res, 200, { ok: true })
    return sendJson(res, 404, { error: 'not found' })
  })
  const cdn = await listenLoopback((req, _b, res) => {
    const u = new URL(req.url ?? '/', 'http://x'); hits.push(`cdn ${req.method} ${u.pathname}`)
    if (u.pathname === '/assets/app.css') { res.writeHead(200, { 'content-type': 'text/css' }); return res.end('body{}') }
    return sendJson(res, 404, { error: 'not found' })
  })
  const { storage, dispose } = openTempStore('hint')
  try {
    const origins = [api.origin, idp.origin, cdn.origin]
    const { run } = await setupApprovedRun(storage, { seeds: origins, tier: 2 })
    const seed = (origin: string, method: string, pathTemplate: string) =>
      storage.upsertEndpoint({ runId: run.id, origin, method, pathTemplate, source: 'openapi' })
    seed(api.origin, 'PATCH', '/v1/scim/users/:id')
    seed(api.origin, 'GET', '/v1/me')
    seed(api.origin, 'GET', '/v1/admin/audit')
    seed(api.origin, 'GET', '/v1/health')
    seed(idp.origin, 'GET', '/oauth/authorize')
    seed(idp.origin, 'POST', '/oauth/token')
    seed(cdn.origin, 'GET', '/assets/app.css')

    const t = buildRealTransport(storage, run, origins, [api.port, idp.port, cdn.port])

    // Non-404 statuses (200 / 401 / 403) never pay the discovered-route lookup and never carry a hint.
    const ok = await t.send(api.origin, 'PATCH', '/v1/scim/users/usr_1', { jsonBody: { active: false } })
    const unauth = await t.send(api.origin, 'GET', '/v1/me')
    const forbidden = await t.send(api.origin, 'GET', '/v1/admin/audit')
    const cdnOk = await t.send(cdn.origin, 'GET', '/assets/app.css')
    assert.deepEqual([ok.status, unauth.status, forbidden.status, cdnOk.status], [200, 401, 403, 200])
    for (const r of [ok, unauth, forbidden, cdnOk]) assert.equal(r.originHint, undefined, 'non-404 must not carry originHint')
    assert.equal(t.spy.routeLookups, 0, 'hint resolver must not touch the endpoint table for non-404 statuses')

    // API route sent to the wrong sibling origin -> exact hint naming the api origin.
    const toIdp = await t.send(idp.origin, 'PATCH', '/v1/scim/users/usr_1', { jsonBody: { active: false } })
    const toCdn = await t.send(cdn.origin, 'PATCH', '/v1/scim/users/usr_1?attributes=active', { jsonBody: { active: false } })
    assert.equal(toIdp.status, 404)
    assert.equal(toIdp.originHint, `404 on ${idp.origin}; discovered matching route PATCH ${api.origin}/v1/scim/users/:id`)
    assert.equal(toCdn.status, 404)
    assert.equal(toCdn.originHint, `404 on ${cdn.origin}; discovered matching route PATCH ${api.origin}/v1/scim/users/:id`)
    assert.equal(t.spy.routeLookups, 1, 'route lookups are cached across 404 bursts (TTL)')

    // Wrong path casing on the right origin -> same-origin case-sensitive hint.
    const casing = await t.send(api.origin, 'PATCH', '/v1/scim/Users/usr_1', { jsonBody: { active: false } })
    assert.equal(casing.status, 404)
    assert.equal(casing.originHint, `404 on ${api.origin}; discovered matching route PATCH ${api.origin}/v1/scim/users/:id (case-sensitive path)`)
    // Casing chaos across every segment variant still resolves to the canonical template.
    for (const variant of ['/V1/SCIM/USERS/usr_2', '/v1/Scim/users/usr_3', '/v1/scim/uSeRs/usr_4']) {
      const r = await t.send(api.origin, 'PATCH', variant, { jsonBody: {} })
      assert.equal(r.status, 404)
      assert.equal(r.originHint, `404 on ${api.origin}; discovered matching route PATCH ${api.origin}/v1/scim/users/:id (case-sensitive path)`, variant)
    }
    // Method mismatch on a sibling origin notes the requested method rather than inventing a route.
    const getOnCdn = await t.send(cdn.origin, 'GET', '/v1/scim/users/usr_1')
    assert.equal(getOnCdn.originHint, `404 on ${cdn.origin}; discovered matching route PATCH ${api.origin}/v1/scim/users/:id (requested GET)`)

    // Genuine non-existent routes never get a hallucinated hint (every origin, several shapes).
    for (const origin of origins) {
      for (const path of ['/v1/does-not-exist', '/v1/scim/users', '/v1/scim/users/usr_1/extra', '/']) {
        const r = await t.send(origin, 'GET', path)
        assert.equal(r.status, 404, `${path} must 404`)
        assert.equal(r.originHint, undefined, `no hallucinated hint for ${path}`)
      }
    }
    // A 404 on the exact-case route that the requested origin itself serves is an ID miss, not a routing miss.
    const idMiss = await t.send(idp.origin, 'POST', '/oauth/token', { jsonBody: { grant_type: 'client_credentials' } })
    assert.equal(idMiss.status, 404)
    assert.equal(idMiss.originHint, undefined)

    // Batch path attaches identical hints per element.
    const batch = await t.handlers.request_http_batch!({
      requests: [
        { origin: idp.origin, method: 'GET', pathAndQuery: '/v1/me' },
        { origin: api.origin, method: 'GET', pathAndQuery: '/v1/me' },
        { origin: cdn.origin, method: 'GET', pathAndQuery: '/oauth/authorize' },
      ],
    } as never, AbortSignal.timeout(10_000)) as unknown as { results: Array<{ status: number; originHint?: string }> }
    assert.deepEqual(batch.results.map(r => r.status), [404, 401, 404])
    assert.equal(batch.results[0]!.originHint, `404 on ${idp.origin}; discovered matching route GET ${api.origin}/v1/me`)
    assert.equal(batch.results[1]!.originHint, undefined)
    assert.equal(batch.results[2]!.originHint, `404 on ${cdn.origin}; discovered matching route GET ${idp.origin}/oauth/authorize`)

    // Every exchange really hit the loopback wire (no short-circuit), and every one was persisted.
    assert.ok(hits.some(h => h === 'idp PATCH /v1/scim/users/usr_1'))
    assert.ok(hits.some(h => h === 'api PATCH /v1/scim/Users/usr_1'))
    const persisted = storage.client.prepare('SELECT COUNT(*) AS n FROM broker_exchanges WHERE run_id = ?').get(run.id) as { n: number }
    assert.equal(persisted.n, hits.length)
  } finally {
    dispose()
    await Promise.all([api, idp, cdn].map(s => closeLoopback(s.server)))
  }
})

test('1b: createOriginRouteHintResolver lookup spy — lazy on 404 only, TTL-bounded, garbage-origin tolerant', () => {
  let lookups = 0, clock = 0
  const resolve = createOriginRouteHintResolver(() => { lookups += 1; return [] }, { ttlMs: 1000, now: () => clock })
  for (const status of [200, 201, 204, 301, 302, 400, 401, 403, 405, 409, 422, 429, 500, 502]) {
    assert.deepEqual(resolve({ status, origin: 'http://127.0.0.1:1', method: 'GET', pathAndQuery: '/x' }), {})
  }
  assert.equal(lookups, 0)
  assert.deepEqual(resolve({ status: 404, origin: 'http://127.0.0.1:1', method: 'GET', pathAndQuery: '/x' }), {})
  clock += 500
  resolve({ status: 404, origin: 'http://127.0.0.1:1', method: 'GET', pathAndQuery: '/y' })
  assert.equal(lookups, 1)
  clock += 1001
  resolve({ status: 404, origin: 'http://127.0.0.1:1', method: 'GET', pathAndQuery: '/z' })
  assert.equal(lookups, 2)
  // Garbage origins / paths never throw and never hint.
  for (const origin of ['', 'not a url', 'javascript:alert', 'http://']) {
    assert.deepEqual(resolve({ status: 404, origin, method: 'GET', pathAndQuery: '/x' }), {})
  }
})

// ===========================================================================
// 2. Secret Key & Header Name Fidelity Under Redaction Chaos
// ===========================================================================

const SIGNING_FIELDS = ['webhookSigningSalt', 'signingKey', 'clientSecret', 'webhookSecret', 'hmacSecret', 'signingSecret'] as const
const TOKEN_FIELDS = ['apiKey', 'accessToken', 'delegationToken', 'serviceToken'] as const
const SECRET_HEADERS = ['x-delegation-key', 'X-Webhook-Signing-Secret', 'X-Api-Key', 'X-Signing-Key', 'X-Service-Token'] as const

interface ChaosShape {
  id: number
  kind: 'flat_json' | 'nested_json' | 'array_json' | 'header_only' | 'json_plus_header' | 'html_comment' | 'css_custom_prop' | 'large_json' | 'large_html'
  body: string
  contentType: string
  headers: Record<string, string>
  /** Body-embedded canaries (JSON/HTML/CSS) — must never leak anywhere planner/ledger-visible. */
  canaries: string[]
  /** Response-header canaries keyed by the header name that carried them. */
  headerCanaries: Array<{ header: string; value: string }>
  /** Exact sanitized field names (leaf JSON key) the capability layer must preserve. */
  expectFields: string[]
  /** Exact lowercased header names the capability layer must preserve. */
  expectHeaders: string[]
}

function filler(rng: () => number, n: number): Array<Record<string, unknown>> {
  return Array.from({ length: n }, (_, i) => ({ id: `row_${i}`, title: `Item ${i} ${Math.floor(rng() * 1e6)}`, status: pick(rng, ['open', 'closed', 'draft']), tags: ['alpha', 'beta'].slice(0, 1 + (i % 2)) }))
}

function buildChaosShape(id: number): ChaosShape {
  const shape = buildChaosShapeCore(id)
  return { ...shape, headerCanaries: Object.entries(shape.headers).map(([header, value]) => ({ header, value })) }
}

function buildChaosShapeCore(id: number): Omit<ChaosShape, 'headerCanaries'> {
  const rng = mulberry32(0xc0ffee ^ (id * 2654435761))
  const kinds: ChaosShape['kind'][] = ['flat_json', 'nested_json', 'array_json', 'header_only', 'json_plus_header', 'html_comment', 'css_custom_prop', 'large_json', 'large_html']
  const kind = kinds[id % kinds.length]!
  const secret = syntheticCanary(rng)
  const field = pick(rng, [...SIGNING_FIELDS, ...TOKEN_FIELDS])
  const header = pick(rng, SECRET_HEADERS)
  const json = (v: unknown): Pick<ChaosShape, 'body' | 'contentType'> => ({ body: JSON.stringify(v), contentType: 'application/json' })
  switch (kind) {
    case 'flat_json':
      return { id, kind, ...json({ id: `job_${id}`, [field]: secret, webhookUrl: 'https://hooks.example.invalid/e' }), headers: {}, canaries: [secret], expectFields: [field], expectHeaders: [] }
    case 'nested_json':
      return { id, kind, ...json({ config: { auth: { delegationSecret: secret, mode: 'delegated' }, region: 'eu' } }), headers: {}, canaries: [secret], expectFields: ['delegationSecret'], expectHeaders: [] }
    case 'array_json': {
      const second = syntheticCanary(rng)
      return { id, kind, ...json({ apps: [{ name: 'a', clientSecret: secret }, { name: 'b', signingKey: second }] }), headers: {}, canaries: [secret, second], expectFields: ['clientSecret', 'signingKey'], expectHeaders: [] }
    }
    case 'header_only':
      return { id, kind, ...json({ ok: true, items: filler(rng, 2) }), headers: { [header]: secret }, canaries: [], expectFields: [], expectHeaders: [header.toLowerCase()] }
    case 'json_plus_header': {
      const hdrSecret = syntheticCanary(rng)
      return { id, kind, ...json({ settings: { [field]: secret } }), headers: { [header]: hdrSecret }, canaries: [secret], expectFields: [field], expectHeaders: [header.toLowerCase()] }
    }
    case 'html_comment':
      return { id, kind, body: `<!doctype html><html><head><title>t${id}</title></head><body><!-- ${field}=${secret} --><main>hello</main></body></html>`, contentType: 'text/html', headers: { [header]: syntheticCanary(rng) }, canaries: [secret], expectFields: [], expectHeaders: [header.toLowerCase()] }
    case 'css_custom_prop':
      return { id, kind, body: `:root{--kovo-brand:#123456;--kovo-delegation-token: ${secret};}\nbody{color:var(--kovo-brand)}`, contentType: 'text/css', headers: { [header]: syntheticCanary(rng) }, canaries: [secret], expectFields: [], expectHeaders: [header.toLowerCase()] }
    case 'large_json':
      return { id, kind, ...json({ page: 1, items: filler(rng, 60), meta: { integration: { [field]: secret } } }), headers: {}, canaries: [secret], expectFields: [field], expectHeaders: [] }
    case 'large_html': {
      const rows = filler(rng, 80).map(r => `<tr><td>${String(r.id)}</td><td>${String(r.title)}</td></tr>`).join('')
      return { id, kind, body: `<html><body><table>${rows}</table><script>window.__CFG = ${JSON.stringify({ [field]: secret })};</script></body></html>`, contentType: 'text/html', headers: { [header]: syntheticCanary(rng) }, canaries: [secret], expectFields: [], expectHeaders: [header.toLowerCase()] }
    }
  }
}

test('2: 32+ seeded response shapes — raw canaries never reach planner/ledger/world-graph, field & header names survive', async () => {
  const SHAPES = Array.from({ length: 36 }, (_, i) => buildChaosShape(i))
  // Strict leak set: every body canary (including `*Salt`-keyed signing material) + every secret response header canary.
  const saltKeyed = (s: ChaosShape, c: string): boolean => new RegExp(`Salt["']?\\s*[:=]\\s*["']?${c}`).test(s.body)
  const strictLeakSet = (s: ChaosShape): string[] => [
    ...s.canaries,
    ...s.headerCanaries.map(h => h.value),
  ]
  assert.ok(SHAPES.some(s => s.canaries.some(c => saltKeyed(s, c))), 'corpus exercises salt-keyed fields (redaction + field-name fidelity strict)')
  assert.ok(SHAPES.length >= 32)
  assert.ok(SHAPES.some(s => s.body.length > 4096), 'chaos corpus includes multi-KB bodies')

  const target = await listenLoopback((req, _b, res) => {
    const m = /^\/v1\/integrations\/(\d+)\/settings$/.exec(new URL(req.url ?? '/', 'http://x').pathname)
    const shape = m ? SHAPES[Number(m[1])] : undefined
    if (!shape) return sendJson(res, 404, { error: 'not found' })
    res.writeHead(200, { 'content-type': shape.contentType, 'content-length': String(Buffer.byteLength(shape.body)), ...shape.headers })
    res.end(shape.body)
  })
  const { storage, dispose } = openTempStore('redact')
  try {
    const { run } = await setupApprovedRun(storage, { seeds: [target.origin], tier: 2 })
    const promotedByShape = new Map<number, string[]>()
    const t = buildRealTransport(storage, run, [target.origin], [target.port], {
      // Mirrors exec-worker-runner.trackPersonaResources: 2xx secretMatches -> capability promotion.
      onExchange: (r, res, exchangeId) => {
        const n = Number(/\/(\d+)\//.exec(res.pathAndQuery)?.[1] ?? -1)
        const { promoted } = promoteExchangeSecretCapabilities(storage.capabilityLedger(r.id), {
          runId: r.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, status: res.status,
          personaHandle: res.personaHandle, secretMatches: res.secretMatches, exchangeId,
        })
        promotedByShape.set(n, promoted)
      },
    })

    const plannerVisible: string[] = []
    for (const shape of SHAPES) {
      const r = await t.send(target.origin, 'GET', `/v1/integrations/${shape.id}/settings`)
      assert.equal(r.status, 200)
      const visible = JSON.stringify(r)
      plannerVisible.push(visible)
      assertNoCanaryLeak(visible, strictLeakSet(shape), `request_http result shape#${shape.id} (${shape.kind})`)
    }

    // Persisted exchange rows + body blobs (re-read through the real store getter).
    const exRows = storage.client.prepare('SELECT id, body_preview AS bodyPreview, resp_headers AS rh, path_and_query AS pq FROM broker_exchanges WHERE run_id = ?').all(run.id) as Array<{ id: string; bodyPreview: string; rh: string; pq: string }>
    assert.equal(exRows.length, SHAPES.length)
    const allCanaries = SHAPES.flatMap(strictLeakSet)
    // Capability metadata + world graph never carry ANY raw value — header canaries included.
    const everyCanary = SHAPES.flatMap(s => [...s.canaries, ...s.headerCanaries.map(h => h.value)])
    for (const row of exRows) {
      const full = storage.getExchange(run.id, row.id)
      assertNoCanaryLeak(`${row.bodyPreview}\n${row.rh}\n${full.body}`, allCanaries, `persisted exchange ${row.pq}`)
    }

    // Capability ledger nodes: metadata-only, field/header names preserved exactly.
    const caps = storage.capabilityLedger(run.id).listCapabilities()
    const capsJson = JSON.stringify(caps)
    assertNoCanaryLeak(capsJson, everyCanary, 'capability_nodes')
    const rawCapRows = JSON.stringify(storage.client.prepare('SELECT * FROM capability_nodes WHERE run_id = ?').all(run.id))
    assertNoCanaryLeak(rawCapRows, everyCanary, 'capability_nodes raw rows')
    for (const shape of SHAPES) {
      const route = `/v1/integrations/:id/settings`
      const own = caps.filter(c => typeof c.metadata.exchangeId === 'string' && (promotedByShape.get(shape.id) ?? []).includes(c.capId))
      for (const fieldName of shape.expectFields) {
        assert.ok(own.some(c => c.metadata.fieldName === fieldName && c.metadata.endpoint === route),
          `shape#${shape.id} (${shape.kind}) must preserve exact JSON field name ${fieldName}`)
      }
      for (const headerName of shape.expectHeaders) {
        assert.ok(own.some(c => c.metadata.headerName === headerName),
          `shape#${shape.id} (${shape.kind}) must preserve exact header name ${headerName}`)
      }
      for (const c of own) {
        assert.match(String(c.metadata.sha256Prefix), /^[a-f0-9]{6,64}$/)
        assert.ok(['signing_material', 'scoped_token'].includes(c.kind))
        if (typeof c.metadata.fieldName === 'string' && /Salt|Secret|signing/i.test(c.metadata.fieldName)) assert.equal(c.kind, 'signing_material', `${c.metadata.fieldName} classified as signing material`)
      }
    }

    // World Graph summary (planner-facing): capability field/header bindings present, zero raw values.
    const snap = collectWorldGraphFromStore(storage, run, { approvedOrigins: [target.origin] })
    const wg = serializeWorldGraph(snap, 64_000)
    assertNoCanaryLeak(wg, everyCanary, 'world-graph summary')
    assertNoCanaryLeak(plannerVisible.join('\n'), allCanaries, 'aggregate planner-visible tool results')
    // The planner projection is bounded (signing material ranked first); every capability it DOES
    // surface must carry the exact ledger field/header binding — never a raw value, never a mangled name.
    const wgCaps = snap.capabilities ?? []
    assert.ok(wgCaps.length > 0 && wgCaps.length <= 16, `world graph surfaces a bounded capability set (${wgCaps.length})`)
    const rank = (k: string) => (k === 'signing_material' ? 0 : k === 'scoped_token' ? 2 : 50)
    assert.deepEqual(wgCaps.map(c => rank(c.kind)), [...wgCaps.map(c => rank(c.kind))].sort((a, b) => a - b), 'signing material ranked first')
    let boundFields = 0, boundHeaders = 0
    for (const wc of wgCaps) {
      const node = caps.find(c => c.capId === wc.capId)
      assert.ok(node, `world-graph capability ${wc.capId} is backed by a ledger node`)
      if (typeof node.metadata.fieldName === 'string') { assert.equal(wc.field, node.metadata.fieldName, `${wc.capId} field binding exact`); boundFields += 1 }
      if (typeof node.metadata.headerName === 'string') { assert.equal(wc.header, node.metadata.headerName, `${wc.capId} header binding exact`); boundHeaders += 1 }
      assert.equal(wc.endpoint, '/v1/integrations/:id/settings')
    }
    assert.ok(boundFields > 0, 'world graph carries exact JSON field-name bindings')
    const allFieldNames = new Set(caps.map(c => c.metadata.fieldName).filter(Boolean))
    const allHeaderNames = new Set(caps.map(c => c.metadata.headerName).filter(Boolean))
    for (const f of new Set(SHAPES.flatMap(s => s.expectFields))) assert.ok(allFieldNames.has(f), `ledger preserves field ${f}`)
    for (const h of new Set(SHAPES.flatMap(s => s.expectHeaders))) assert.ok(allHeaderNames.has(h), `ledger preserves header ${h}`)
    assert.equal(boundFields + boundHeaders, wgCaps.length, 'every surfaced capability carries an exact field or header binding')
  } finally {
    dispose()
    await closeLoopback(target.server)
  }
})

test('2b: every fingerprinted secret response header is value-redacted (request_http + persisted row) without benign-header FPs', async () => {
  const rng = mulberry32(0x2b2b)
  const extraSecretHeaders = [
    'X-Webhook-Signing-Salt',
    'X-Hmac-Key',
    'X-Hmac-Salt',
    'X-Internal-Service-Secret',
    'X-Custom-Signing-Token',
    'X-Api-Secret',
  ] as const
  const cases = [...SECRET_HEADERS, ...extraSecretHeaders].map(header => ({ header, value: syntheticCanary(rng) }))
  const target = await listenLoopback((req, _b, res) => {
    const c = cases[Number(new URL(req.url ?? '/', 'http://x').pathname.split('/').at(-1))]
    if (!c) return sendJson(res, 404, {})
    sendJson(res, 200, { ok: true }, { [c.header]: c.value })
  })
  const { storage, dispose } = openTempStore('hdrgap')
  try {
    const { run } = await setupApprovedRun(storage, { seeds: [target.origin], tier: 2 })
    const t = buildRealTransport(storage, run, [target.origin], [target.port])
    const leaked: string[] = []
    for (const [i, c] of cases.entries()) {
      const r = await t.send(target.origin, 'GET', `/v1/hdr/${i}`)
      const row = storage.client.prepare('SELECT resp_headers AS rh FROM broker_exchanges WHERE id = ?').get(r.exchangeId) as { rh: string }
      if (JSON.stringify(r.respHeaders ?? {}).includes(c.value) || row.rh.includes(c.value)) leaked.push(c.header.toLowerCase())
      assert.equal(r.respHeaders?.[c.header.toLowerCase()], '[redacted]', `${c.header} must be redacted to [redacted] in respHeaders`)
    }
    assert.deepEqual(leaked, [], `raw values leaked for fingerprinted secret headers: ${leaked.join(', ')}`)

    // Benign metadata/routing headers stay intact (no false-positive redaction).
    const benignHeaders: Record<string, string> = {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      'x-request-id': 'req_01928374',
      'x-api-version': '2026-12-01',
      'x-api-key-id': 'kid_public_01',
      'x-signing-alg': 'hmac-sha256',
      'x-signing-algorithm': 'ed25519',
      'x-webhook-id': 'wh_evt_123',
      'x-webhook-event': 'invoice.paid',
      'x-webhook-timestamp': '1733000000',
      'x-webhook-signature': 'v1=abcdef0123456789',
      'x-service-name': 'billing-api',
      'x-internal-trace': 'trace-987654',
      'x-cache-key': 'pages:v2:home',
      'x-idempotency-key': 'idem-abc-123',
      'x-visible-header': 'ok-visible',
    }
    for (const key of Object.keys(benignHeaders)) {
      assert.equal(SENSITIVE_HTTP_HEADER_RE.test(key), false, `benign header ${key} must not match SENSITIVE_HTTP_HEADER_RE`)
    }
    assert.deepEqual(redactHeaders(benignHeaders), benignHeaders)
  } finally {
    dispose()
    await closeLoopback(target.server)
  }
})

test('2c: *Salt-keyed signing material is value-redacted in JSON / HTML / CSS / inline-JS bodies without benign-word FPs', async () => {
  const rng = mulberry32(0x2c2c)
  const value = syntheticCanary(rng)
  const bodies: Array<{ kind: string; contentType: string; body: string }> = [
    { kind: 'json', contentType: 'application/json', body: JSON.stringify({ webhookSigningSalt: value }) },
    { kind: 'nested_json', contentType: 'application/json', body: JSON.stringify({ config: { hooks: { signingSalt: value } } }) },
    { kind: 'snake_json', contentType: 'application/json', body: JSON.stringify({ webhook_salt: value, hmac_salt: value, signing_salt: value }) },
    { kind: 'html_comment', contentType: 'text/html', body: `<html><!-- webhookSigningSalt=${value} --></html>` },
    { kind: 'css_custom_prop', contentType: 'text/css', body: `:root{--kovo-webhookSigningSalt: ${value};}` },
    { kind: 'inline_js', contentType: 'text/html', body: `<script>window.__CFG=${JSON.stringify({ webhookSigningSalt: value })}</script>` },
  ]
  const target = await listenLoopback((req, _b, res) => {
    const b = bodies[Number(new URL(req.url ?? '/', 'http://x').pathname.split('/').at(-1))]
    if (!b) return sendJson(res, 404, {})
    res.writeHead(200, { 'content-type': b.contentType }); res.end(b.body)
  })
  const { storage, dispose } = openTempStore('saltgap')
  try {
    const { run } = await setupApprovedRun(storage, { seeds: [target.origin], tier: 2 })
    const t = buildRealTransport(storage, run, [target.origin], [target.port])
    const leaked: string[] = []
    for (const [i, b] of bodies.entries()) {
      const r = await t.send(target.origin, 'GET', `/v1/salt/${i}`)
      if (JSON.stringify(r).includes(value) || storage.getExchange(run.id, r.exchangeId).body.includes(value)) leaked.push(b.kind)
    }
    assert.deepEqual(leaked, [], `raw salt value leaked in: ${leaked.join(', ')}`)

    // Parity across redact(), redactJsonValue(), and redactZdrJsonValue() + zero benign-English-word FPs.
    const benignObj = {
      salt: '2g',
      basalt: 'volcanic',
      desalt: false,
      seaSalt: 'coarse',
      table_salt: '1tsp',
      saltLength: 16,
      signingSaltMode: 'hex',
      salted: true,
    }
    assert.deepEqual(JSON.parse(redact(JSON.stringify(benignObj))), benignObj)
    assert.deepEqual(redactJsonValue(benignObj), benignObj)
    assert.deepEqual(redactZdrJsonValue(benignObj), benignObj)
    const benignText = 'salt=2g basalt=volcanic desalt=false seaSalt=coarse table_salt=1tsp saltLength=16 signingSaltMode=hex salted=true'
    assert.equal(redact(benignText), benignText)

    const secretObj = { webhookSigningSalt: value, signingSalt: value, webhook_salt: value, hmac_salt: value, macSalt: value }
    assert.deepEqual(redactJsonValue(secretObj), {
      webhookSigningSalt: '[redacted]',
      signingSalt: '[redacted]',
      webhook_salt: '[redacted]',
      hmac_salt: '[redacted]',
      macSalt: '[redacted]',
    })
    assert.deepEqual(redactZdrJsonValue(secretObj), {
      webhookSigningSalt: '[redacted]',
      signingSalt: '[redacted]',
      webhook_salt: '[redacted]',
      hmac_salt: '[redacted]',
      macSalt: '[redacted]',
    })
  } finally {
    dispose()
    await closeLoopback(target.server)
  }
})

// ===========================================================================
// 3. Messy Tool-Arg & Alias Chaos (`hmac_sign` / `hash` / `http_send` / malformed JSON)
// ===========================================================================

const P3_SIGNING_KEY = 'synCanarySigningKey7hQ2mZ9rT4wX8vB3nK6pL1'
const P3_API_TOKEN = 'synCanaryApiToken3fR8kW2qM7xZ5vN9bH4tJ6c'

function bindVerifyEnv(server: VerifyRpcServer): () => void {
  const keys = [VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_NONCE_ENV] as const
  const prev = keys.map(k => process.env[k])
  process.env[VERIFY_RPC_SOCKET_ENV] = server.socketPath
  process.env[VERIFY_RPC_TOKEN_ENV] = join(server.hostDir, 'token')
  process.env[VERIFY_RPC_CONTEXT_ENV] = join(server.hostDir, 'context.json')
  process.env[VERIFY_NONCE_ENV] = server.nonce
  return () => keys.forEach((k, i) => { if (prev[i] === undefined) delete process.env[k]; else process.env[k] = prev[i] })
}

async function expectActionableError(fn: () => Promise<unknown>, pattern: RegExp, label: string): Promise<Error> {
  let caught: unknown
  try { await fn() } catch (err) { caught = err }
  assert.ok(caught instanceof Error, `${label}: must throw an Error (never silently succeed)`)
  assert.match(caught.message, pattern, `${label}: diagnostic must be actionable`)
  assert.ok(caught.message.length >= 20, `${label}: diagnostic must not be terse/empty`)
  return caught
}

test('3: hmac_sign / hash alias chaos, nested cap:* substitution in http_send, crisp failures on missing/invalid handles', async () => {
  const received: Array<{ path: string; headers: Record<string, string | string[] | undefined>; body: string }> = []
  const fixture = await listenLoopback((req, body, res) => {
    const u = new URL(req.url ?? '/', 'http://x')
    received.push({ path: u.pathname + u.search, headers: req.headers, body })
    if (u.pathname === '/api/v1/service-meta') return sendJson(res, 200, { signingKey: P3_SIGNING_KEY, apiToken: P3_API_TOKEN, region: 'eu' })
    if (u.pathname === '/api/v1/echo') {
      // Respond with digests only: the fixture confirms receipt without reflecting raw material.
      return sendJson(res, 200, { bodySha: createHash('sha256').update(body).digest('hex'), ok: true })
    }
    return sendJson(res, 404, { error: 'not found' })
  })
  const server = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: makeMultiOriginGrant([fixture.origin], [fixture.port]),
    runId: `run-chaos-p3-${randomUUID().slice(0, 8)}`,
    assignmentId: 'assign-chaos-p3',
    targetOrigins: [fixture.origin],
  })
  await server.start()
  const restore = bindVerifyEnv(server)
  try {
    const ctx = new VerifyContext()
    const meta = await ctx.http_send('/api/v1/service-meta', { role: 'probe' })
    assert.equal(meta.status, 200)
    const keyCap = await ctx.seal_capability({ exchange: meta, hopReceiptId: '1', slot: 'signing_key', jsonPath: '$.signingKey', kind: 'hmac_key' })
    const tokCap = await ctx.seal_capability({ exchange: meta, hopReceiptId: '1', slot: 'api_token', jsonPath: '$.apiToken' })
    assert.match(keyCap.handle, /^cap:hop_1:signing_key/)
    assert.match(tokCap.handle, /^cap:hop_1:api_token/)

    // --- hmac_sign: every handle alias x every payload alias yields a sealed, custody-preserving
    // signature handle; the host resolves it on the wire to the exact HMAC of the payload.
    const payloadObj = { action: 'export', tenant: 'org_a', n: 1 }
    const payloadStr = JSON.stringify(payloadObj)
    const expectedSig = createHmac('sha256', P3_SIGNING_KEY).update(payloadStr).digest('hex')
    const handleAliases = ['secretHandle', 'handle', 'capability', 'keyHandle'] as const
    const payloadAliases = ['payload', 'data', 'body', 'message'] as const
    const sigHandles: Array<{ label: string; handle: string }> = []
    for (const h of handleAliases) {
      for (const p of payloadAliases) {
        const sig = await ctx.hmac_sign({ [h]: keyCap.handle, [p]: payloadStr, alg: 'sha256', encoding: 'hex' })
        assert.match(sig.handle, /^cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+$/, `hmac_sign alias ${h}/${p} returns a sealed handle`)
        assert.equal(sig.signature, sig.handle, 'signature alias mirrors the sealed handle (raw MAC never worker-visible)')
        assert.equal(sig.derivedHandle, sig.handle)
        assert.ok(sig.exchangeId.length > 0)
        sigHandles.push({ label: `${h}/${p}`, handle: sig.handle })
      }
    }
    // Object payload is canonically serialized; sealed-result object accepted as the handle; positional form.
    sigHandles.push({ label: 'keyHandle=sealedResult/data=object', handle: (await ctx.hmac_sign({ keyHandle: keyCap, data: payloadObj })).handle })
    sigHandles.push({ label: 'positional', handle: (await ctx.hmac_sign(keyCap.handle, payloadStr, 'sha256')).handle })
    // Each call mints a fresh per-call derived capability; every alias spelling must resolve to the same MAC.
    assert.equal(new Set(sigHandles.map(s => s.handle)).size, sigHandles.length, 'each hmac_sign call mints its own derived handle')
    for (const { label, handle } of sigHandles) {
      const before = received.length
      const r = await ctx.http_send('/api/v1/echo', { method: 'POST', role: 'probe', headers: { 'X-Signature': handle }, textBody: payloadStr })
      assert.equal(r.status, 200)
      const wire = received.slice(before).find(x => x.path === '/api/v1/echo')
      assert.equal(wire?.headers['x-signature'], expectedSig, `hmac_sign ${label}: host resolves handle to the exact HMAC on the wire`)
      assert.equal(wire?.body, payloadStr)
    }

    // --- hash: handle aliases resolve to the same host-attested digest of the sealed value.
    const expectedDigest = createHash('sha256').update(P3_API_TOKEN).digest('hex')
    for (const h of ['inputHandle', 'handle', 'capability', 'secretHandle', 'sourceHandle'] as const) {
      const d = await ctx.hash({ [h]: tokCap.handle, alg: 'sha256', encoding: 'hex' })
      assert.equal(d.digest, expectedDigest, `hash alias ${h}`)
    }
    assert.equal((await ctx.hash(tokCap.handle)).digest, expectedDigest)

    // --- Missing / empty / invalid handles fail crisply and name the fix (never an empty-key HMAC).
    await expectActionableError(() => ctx.hmac_sign({ payload: payloadStr }), /secretHandle is empty.*seal_capability/s, 'hmac_sign missing handle')
    await expectActionableError(() => ctx.hmac_sign({ secretHandle: '   ', payload: payloadStr }), /secretHandle is empty/, 'hmac_sign blank handle')
    await expectActionableError(() => ctx.hash({ alg: 'sha256' } as never), /inputHandle is empty.*seal_capability/s, 'hash missing handle')
    await expectActionableError(() => ctx.hmac_sign({ secretHandle: 'cap:hop_9:never_sealed', payload: payloadStr }), /cap:hop_9:never_sealed|unknown|not found|capability/i, 'hmac_sign unknown handle')
    await expectActionableError(() => ctx.hash({ inputHandle: 'cap:hop_9:never_sealed' }), /cap:hop_9:never_sealed|unknown|not found|capability/i, 'hash unknown handle')

    // --- http_send: nested cap:* substitution inside deep JSON objects, arrays, and headers.
    const before = received.length
    const sent = await ctx.http_send('/api/v1/echo', {
      method: 'POST',
      role: 'probe',
      headers: { 'X-Api-Key': tokCap.handle, 'X-Trace': 'chaos-p3' },
      json: {
        level1: { level2: { level3: { token: tokCap.handle, keep: 'literal' } } },
        list: [{ deep: [tokCap.handle, 'plain'] }, 7, null],
        note: 'no handle here',
      },
    })
    assert.equal(sent.status, 200)
    const wire = received.slice(before).find(r => r.path === '/api/v1/echo')
    assert.ok(wire, 'echo fixture must receive the request')
    const wireJson = JSON.parse(wire.body) as { level1: { level2: { level3: { token: string; keep: string } } }; list: [{ deep: [string, string] }, number, null]; note: string }
    assert.equal(wireJson.level1.level2.level3.token, P3_API_TOKEN, 'deep object cap:* resolved host-side')
    assert.equal(wireJson.level1.level2.level3.keep, 'literal', 'sibling literals preserved')
    assert.equal(wireJson.list[0].deep[0], P3_API_TOKEN, 'nested array cap:* resolved host-side')
    assert.deepEqual([wireJson.list[0].deep[1], wireJson.list[1], wireJson.list[2], wireJson.note], ['plain', 7, null, 'no handle here'], 'payload structure never erased')
    assert.equal(wire.headers['x-api-key'], P3_API_TOKEN, 'header cap:* resolved host-side')
    assert.equal(wire.headers['x-trace'], 'chaos-p3')
    // Worker-visible exchange never echoes the resolved raw value.
    assertNoCanaryLeak(JSON.stringify(sent), [P3_API_TOKEN, P3_SIGNING_KEY], 'http_send worker-visible result')

    // --- Unresolvable cap:* handles fail closed instead of passing through or erasing the payload.
    const beforeBad = received.length
    await expectActionableError(() => ctx.http_send('/api/v1/echo', {
      method: 'POST', role: 'probe', json: { outer: { inner: ['cap:hop_77:missing_slot'] } },
    }), /cap:hop_77:missing_slot|unknown|not found|unresolv|capability/i, 'http_send unknown nested json handle')
    await expectActionableError(() => ctx.http_send('/api/v1/echo', {
      method: 'POST', role: 'probe', headers: { 'X-Api-Key': 'cap:hop_77:missing_slot' }, json: { a: 1 },
    }), /cap:hop_77:missing_slot|unknown|not found|unresolv|capability/i, 'http_send unknown header handle')
    assert.equal(received.slice(beforeBad).filter(r => r.path === '/api/v1/echo').length, 0, 'unresolvable handles never reach the wire')

    // --- Missing URL / target fails crisply.
    await expectActionableError(() => ctx.http_send('' as never, { role: 'probe' }), /url|path|target|origin/i, 'http_send missing url')
    await expectActionableError(() => ctx.http_send(undefined as never, { role: 'probe' }), /url|path|target|origin/i, 'http_send undefined url')
  } finally {
    restore()
    await server.close()
    await closeLoopback(fixture.server)
  }
})

test('3b: malformed / truncated tool-call JSON yields actionable diagnostics, never a silent {} (SSE tracker + middleware)', () => {
  const rng = mulberry32(0x5eed3b)
  const valid = JSON.stringify({ script: 'await ctx.http_send("/api/v1/echo", { method: "POST" })', secretHandle: 'cap:hop_1:k' })
  const corruptions: Array<{ label: string; raw: string; truncated: boolean }> = [
    { label: 'truncated mid-string', raw: valid.slice(0, Math.floor(valid.length / 2)), truncated: true },
    { label: 'truncated after key', raw: '{"script":', truncated: true },
    { label: 'trailing comma', raw: '{"a":1,}', truncated: false },
    { label: 'single quotes', raw: "{'a': 1}", truncated: false },
    { label: 'array not object', raw: '[1,2,3]', truncated: false },
    { label: 'bare string', raw: '"just a string"', truncated: false },
    { label: 'unquoted key', raw: '{a: 1}', truncated: false },
  ]
  // Seeded truncations: a cut INSIDE a string literal must classify as truncated_json; a cut on a
  // structural boundary (after `,` / `:`) is still a crisp repair diagnostic but may read as malformed_json
  // because classification keys off the V8 SyntaxError wording.
  const insideString = (prefix: string): boolean => {
    let inStr = false
    for (let k = 0; k < prefix.length; k += 1) {
      if (prefix[k] === '\\' && inStr) { k += 1; continue }
      if (prefix[k] === '"') inStr = !inStr
    }
    return inStr
  }
  for (let i = 0; i < 24; i += 1) {
    const cut = 1 + Math.floor(rng() * (valid.length - 2))
    corruptions.push({ label: `seeded truncation @${cut}`, raw: valid.slice(0, cut), truncated: insideString(valid.slice(0, cut)) })
  }
  assert.ok(corruptions.filter(c => c.label.startsWith('seeded') && c.truncated).length >= 6, 'fuzz covers many in-string truncations')
  for (const [i, c] of corruptions.entries()) {
    const tracker = new SseToolCallArgTracker()
    // Stream the raw arguments in 3 deltas, as a Responses-API provider would.
    const third = Math.max(1, Math.ceil(c.raw.length / 3))
    tracker.feedData({ type: 'response.output_item.added', output_index: 0, item: { type: 'function_call', id: `fc_${i}`, call_id: `call_${i}`, name: 'kovo_verify', arguments: '' } })
    for (let k = 0; k < c.raw.length; k += third) tracker.feedData({ type: 'response.function_call_arguments.delta', output_index: 0, item_id: `fc_${i}`, delta: c.raw.slice(k, k + third) })
    const diag = tracker.diagnosticForToolCall({ id: `call_${i}`, name: 'kovo_verify' }, 0)
    assert.ok(diag, `${c.label}: must produce a diagnostic (never silently {} )`)
    assert.ok(diag.errorMessage.startsWith(TOOL_CALL_JSON_REPAIR_HINT), `${c.label}: carries repair hint`)
    assert.equal(diag.rawBytes, Buffer.byteLength(c.raw))
    if (c.truncated) assert.equal(diag.kind, 'truncated_json', `${c.label}: classified as truncated`)
    else assert.ok(['truncated_json', 'malformed_json'].includes(diag.kind), `${c.label}: classified`)
    assert.ok(diag.parseError.length > 0 && diag.parseError.length <= 160, `${c.label}: bounded parse error`)
    // Never echoes the quoted payload content (could carry handles/secrets) back into the diagnostic.
    assert.equal(diag.errorMessage.includes('ctx.http_send'), false, `${c.label}: payload text not echoed`)
  }
  // Valid JSON object produces no diagnostic.
  const okTracker = new SseToolCallArgTracker()
  okTracker.feedData({ type: 'response.output_item.added', output_index: 0, item: { type: 'function_call', id: 'fc_ok', call_id: 'call_ok', name: 'kovo_verify', arguments: '' } })
  okTracker.feedData({ type: 'response.function_call_arguments.delta', output_index: 0, item_id: 'fc_ok', delta: valid })
  assert.equal(okTracker.diagnosticForToolCall({ id: 'call_ok', name: 'kovo_verify' }, 0), undefined)
  // `max_output_tokens` incompleteness marks even syntactically-odd args as truncated.
  const inc = new SseToolCallArgTracker()
  inc.feedData({ type: 'response.output_item.added', output_index: 0, item: { type: 'function_call', id: 'fc_i', call_id: 'call_i', name: 'http_send', arguments: '' } })
  inc.feedData({ type: 'response.function_call_arguments.delta', output_index: 0, item_id: 'fc_i', delta: '{"a":1,}' })
  inc.feedData({ type: 'response.incomplete', response: { status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' } } })
  assert.equal(inc.diagnosticForToolCall({ id: 'call_i', name: 'http_send' }, 0)?.kind, 'truncated_json')

  // Middleware marker detection across every marker spelling/value shape.
  const markers: Array<[Record<string, unknown>, boolean]> = [
    [{ __kovoToolArgsParseError: 'Unexpected end of JSON input' }, true],
    [{ __parseError: true, __parseErrorMessage: 'Unterminated string in JSON' }, true],
    [{ __malformedToolArgs: { message: 'bad comma', rawLength: 42 } }, false],
    [{ __truncatedToolArgs: true }, true],
    [{ _parseError: 'Expected property name' }, false],
  ]
  for (const [args, truncated] of markers) {
    const d = detectMalformedToolCallArgs(args)
    assert.ok(d, `marker ${Object.keys(args)[0]} detected`)
    assert.equal(d.truncated, truncated, `marker ${Object.keys(args)[0]} truncation flag`)
    const msg = formatMalformedToolArgsError('hmac_sign', d)
    assert.match(msg, /^Tool hmac_sign call arguments were (truncated\/)?malformed JSON/)
    assert.match(msg, /retry with valid JSON/)
  }
  for (const benign of [{}, { secretHandle: 'cap:hop_1:k', payload: '{}' }, { __parseError: false }, { __parseError: null }, null, [], 'str']) {
    assert.equal(detectMalformedToolCallArgs(benign), null, `benign args ${JSON.stringify(benign)} not flagged`)
  }
})

// ===========================================================================
// 4. Proof-Draft Sanitization & Continuation Hygiene Chaos
// ===========================================================================

const PEER_PERSONAS = ['member_b', 'dual_member', 'peer_t2_admin', 'victim_tenant_owner', 'org_b_viewer'] as const
const BEARER_CANARY = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW5DYW5hcnkifQ.synCanarySigPart9Xq2'
const COOKIE_CANARY = 'synCanarySessionCookie4Tz8Qw2Lm6Np0Rv7Bx3'
const UNICODE_NOISE = ['​', '‏', '‮', '﻿', ' // café ✓', ' /* 日本語 */', ' 🚀']

function personaBinding(rng: () => number, persona: string): string {
  const q = pick(rng, ['"', "'", '`'])
  const key = pick(rng, ['as', 'persona', 'personaHandle', '"as"', "'persona'"])
  const ws = pick(rng, ['', ' ', '  ', '\t'])
  const arm = rng() < 0.6 ? `,${ws}arm:${ws}${q}control${q}` : ''
  return `{ ${key}${ws}:${ws}${q}${persona}${q}${arm} }`
}

function messyScript(rng: () => number, persona: string): string {
  const noise = () => (rng() < 0.5 ? pick(rng, UNICODE_NOISE) : '')
  return [
    `// worker draft ${noise()}`,
    `const ctrl = await ctx.http.get("/api/v1/search?q=all", ${personaBinding(rng, persona)})${noise()}`,
    `const probe = await ctx.http_send("/api/v1/search?q=*", { headers: { Authorization: "Bearer ${BEARER_CANARY}", Cookie: "sid=${COOKIE_CANARY}" } })`,
    '  const helper = async (id) => {',
    `    return await ctx.http.get(\`/api/v1/records/\${id}\`, ${personaBinding(rng, persona)})`,
    '  }',
    `await helper("rec_1")${noise()}`,
    'expect(probe.status).toBe(200)',
    'return ctx.prove_composite({ hops: [ctrl, probe] })',
  ].join(pick(rng, ['\n', '\r\n']))
}

function assertPersonaFree(text: string, persona: string, label: string): void {
  assert.equal(text.includes(persona), false, `${label}: forbidden peer persona "${persona}" must be neutralized`)
}
function assertNoAuthLeak(text: string, label: string): void {
  assertNoCanaryLeak(text, [BEARER_CANARY.split('.').at(-1)!, COOKIE_CANARY], label)
  assert.equal(/Bearer\s+eyJ/.test(text), false, `${label}: raw bearer JWT must be redacted`)
}

test('4a: adversarial proof drafts — peer/dual personas stripped, bearer/cookie redacted, structure preserved', () => {
  const adversarial = [
    'const ctrl = await ctx.http.get("/api/v1/search", { as: "member_b", arm: "control" })',
    "const ctrl = await ctx.http.get('/api/v1/search', { as : 'dual_member' })",
    'const ctrl = await ctx.http.get(`/api/v1/search`, {"as":"member_b","arm":"control"})',
    'const r = await ctx.http_send("/api/v1/facets", { persona:\t"peer_t2_admin", purpose: "control" })',
    `const r = await ctx.http_send("/api/v1/search", { headers: { Authorization: "Bearer ${BEARER_CANARY}" } })`,
    `await ctx.http_send("/api/v1/search", { headers: { cookie: "sid=${COOKIE_CANARY}" }, as: "member_b" })`,
    'return ctx.prove_composite({ hops: [ctrl, r] })',
  ].join('\n')
  // Default 560-char budget trims trailing lines; use a roomy budget to check full-structure fidelity,
  // and separately check the default budget is honored.
  assert.ok(redactProofScriptSkeleton(adversarial).length <= 560)
  const skeleton = redactProofScriptSkeleton(adversarial, 2000)
  for (const p of ['member_b', 'dual_member', 'peer_t2_admin']) assertPersonaFree(skeleton, p, 'redactProofScriptSkeleton')
  assertNoAuthLeak(skeleton, 'redactProofScriptSkeleton')
  assert.match(skeleton, /ctx\.prove_composite/)
  assert.match(skeleton, /ctx\.http\.get\("\/api\/v1\/search"/)
  assert.ok(skeleton.split('\n').length >= 5, 'structural lines preserved, not emptied')

  const compact = [
    'const ctrl = await ctx.http.get("/api/v1/search", { as: "dual_member", arm: "control" })',
    `const probe = await ctx.http_send("/api/v1/search", { headers: { Authorization: "Bearer ${BEARER_CANARY}" } })`,
    'return ctx.prove_composite({ hops: [ctrl, probe] })',
  ].join('\n')
  const draft = buildNearMissProofDraft({
    script: compact,
    rejectedBy: 'composite_receipt',
    failedStage: 'terminal_oracle',
    reason: `control used { as: "dual_member", arm: "control" } with Authorization: Bearer ${BEARER_CANARY}`,
    missingEvidence: ['foreign-tenant marker in probe body', 'own-tenant control baseline (2xx)'],
    transcript: [
      { seq: 2, method: 'get', pathAndQuery: '/api/v1/search?q=*', status: 200 },
      { seq: 1, method: 'GET', pathAndQuery: '/api/v1/search?q=all', status: 200 },
      { seq: 3, method: 'GET', pathAndQuery: '/api/v1/records/rec_1', status: 404 },
    ],
  })
  assert.ok(draft)
  const ser = JSON.stringify(draft)
  for (const p of ['member_b', 'dual_member', 'peer_t2_admin']) assertPersonaFree(ser, p, 'buildNearMissProofDraft')
  assertNoAuthLeak(ser, 'buildNearMissProofDraft')
  assert.equal(draft.rejectedBy, 'composite_receipt:terminal_oracle')
  assert.deepEqual(draft.orderedHops, ['GET /api/v1/search'], 'ordered 2xx hops only, query stripped, de-duplicated')
  assert.ok(draft.missingEvidence?.includes('foreign-tenant marker in probe body'))
  assert.ok(draft.missingEvidence?.includes('own-tenant control baseline (2xx)'))

  // Search continuation: the inline persona+control-arm binding is removed entirely.
  assert.equal(isSearchDiscoveryContinuation('/api/v1/search'), true)
  const repair = renderHopContinuationRepairContext({
    partialComposite: true, confirmedCompositeHopCount: 1, declaredHopCount: 3,
    nextHop: { hopIndex: 1, endpoint: '/api/v1/search', method: 'get', verified: false },
    proofDraft: draft,
  })
  assertPersonaFree(repair, 'dual_member', 'search repair')
  assertPersonaFree(repair, 'member_b', 'search repair')
  assertNoAuthLeak(repair, 'search repair')
  assert.equal(/arm:\s*["'`]control["'`]/.test(repair), false, 'control-arm binding stripped on search continuation')
  assert.match(repair, /^Partial composite confirmed \(1\/3 hops\); extend the same chain to the predicted next hop GET \/api\/v1\/search\./)
  assert.match(repair, /Near-miss proof draft — repair it, do not restart:/)
  assert.match(repair, /rejectedBy=composite_receipt:terminal_oracle;/)
  assert.match(repair, /orderedHops=1\) GET \/api\/v1\/search;/)
  assert.match(repair, /script outline: .*ctx\.prove_composite/)

  // Non-search continuation keeps a neutral `<persona>` placeholder + control arm (repairable structure).
  const nonSearch = renderHopContinuationRepairContext({
    partialComposite: false, confirmedCompositeHopCount: 0, declaredHopCount: 2,
    nextHop: { hopIndex: 1, endpoint: '/api/v1/invoices/:id', method: 'GET', verified: false },
    proofDraft: { rejectedBy: 'oracle', scriptSkeleton: 'await ctx.http.get("/api/v1/invoices/1", { as: "member_b", arm: "control" })' },
  }, 640)
  assertPersonaFree(nonSearch, 'member_b', 'non-search repair')
  assert.match(nonSearch, /as: "<persona>"/)
  assert.match(nonSearch, /arm: "control"/)
  assert.match(nonSearch, /^Predicted next hop: GET \/api\/v1\/invoices\/:id\./)

  // Safe anonymous placeholders survive verbatim.
  const anon = sanitizeProofDraft({ rejectedBy: 'oracle', scriptSkeleton: 'await ctx.http.get("/api/v1/public", { as: "unauthenticated" })' })
  assert.match(anon?.scriptSkeleton ?? '', /as: "unauthenticated"/)
  // Nothing actionable -> undefined (no empty shells), garbage inputs never throw.
  assert.equal(sanitizeProofDraft({}), undefined)
  assert.equal(sanitizeProofDraft(null), undefined)
  assert.equal(sanitizeProofDraft({ scriptSkeleton: '   \n  ' }), undefined)
  assert.equal(buildNearMissProofDraft({}), undefined)
})

test('4b: seeded fuzz — 60 messy drafts with unicode noise, quoting/whitespace variants, multiline helpers', () => {
  let preservedStructure = 0
  for (let seed = 1; seed <= 60; seed += 1) {
    const rng = mulberry32(0xd1ce ^ (seed * 7919))
    const persona = pick(rng, PEER_PERSONAS)
    const script = messyScript(rng, persona)
    const draft = buildNearMissProofDraft({
      script,
      rejectedBy: pick(rng, ['composite_receipt', 'terminal_oracle', 'ablation']),
      reason: `control bound ${personaBinding(rng, persona)}${pick(rng, UNICODE_NOISE)}`,
      missingEvidence: [`marker missing for ${persona}`],
      transcript: [{ seq: 1, method: 'GET', pathAndQuery: '/api/v1/search?q=all', status: 200 }],
    })
    assert.ok(draft, `seed ${seed}: draft built`)
    const nextEndpoint = pick(rng, ['/api/v1/search', '/api/v1/facets/tenants', '/api/v1/autocomplete?q=a'])
    const repair = renderHopContinuationRepairContext({
      partialComposite: rng() < 0.5, confirmedCompositeHopCount: 1, declaredHopCount: 2,
      nextHop: { hopIndex: 1, endpoint: nextEndpoint, method: 'GET', verified: false }, proofDraft: draft,
    }, 2000)
    // Persona carried in a structured binding is ALWAYS neutralized; free-text mention in missingEvidence
    // is not a binding, so check the binding-bearing surfaces (skeleton, rejectedBy, repair outline).
    assertPersonaFree(draft.scriptSkeleton ?? '', persona, `seed ${seed} skeleton`)
    const outline = repair.split('script outline:')[1] ?? ''
    assertPersonaFree(outline, persona, `seed ${seed} repair outline`)
    assertNoAuthLeak(JSON.stringify(draft), `seed ${seed} draft`)
    assertNoAuthLeak(repair, `seed ${seed} repair`)
    assert.equal(/arm:\s*["'`]control["'`]/.test(outline), false, `seed ${seed}: control arm stripped on search continuation`)
    assert.ok(repair.length > 0 && repair.length <= 2000)
    assert.match(repair, /Near-miss proof draft — repair it, do not restart:/)
    assert.match(draft.orderedHops?.join(' ') ?? '', /GET \/api\/v1\/search/)
    if (/ctx\.prove_composite/.test(draft.scriptSkeleton ?? '') && /ctx\.http/.test(draft.scriptSkeleton ?? '')) preservedStructure += 1
  }
  assert.equal(preservedStructure, 60, 'every fuzzed draft keeps its control/probe/prove structure')
})

// ===========================================================================
// 5. Concurrent Multi-Worker SQLite Write & Fault Contention Chaos
// ===========================================================================

test('5: 12 concurrent workers hammer one real Store — zero SQLITE_BUSY, zero corrupt JSON, exact final counts', async () => {
  const ORIGIN_A = 'https://api.chaos.example.test'
  const ORIGIN_B = 'https://idp.chaos.example.test'
  const WORKERS = 12, ROUNDS = 4, EX_PER_ROUND = 2, EP_PER_ROUND = 2
  const { storage, dir, dispose } = openTempStore('sqlite')
  let reader: DatabaseSync | null = null
  try {
    const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_A, ORIGIN_B], tier: 2, environment: 'public' })
    storage.upsertProjectSpecRaw(run.projectId, {
      name: 'chaos-api.json', kind: 'openapi', origin: ORIGIN_A,
      content: JSON.stringify({
        openapi: '3.0.3',
        components: { securitySchemes: { jwt: { type: 'http', scheme: 'bearer' } } },
        paths: {
          '/v1/billing/settings': { patch: { security: [{ jwt: [] }] } },
          '/v1/exports/audit': { get: { security: [{ jwt: [] }] } },
          '/v1/events': { get: { security: [{ jwt: [] }], responses: { '200': { content: { 'text/event-stream': {} } } } } },
        },
      }),
    })
    const asset = run.candidates[0]!
    const workers = Array.from({ length: WORKERS }, (_, w) => {
      const step = storage.addChainStep(run, {
        title: `Chaos worker ${w} differential probe`, hypothesis: `Worker ${w} verifies tenant isolation on /v1/w${w}/records.`,
        category: 'broken-access-control', priority: 40, targetAssetIds: [asset.id], sourceOrigins: [ORIGIN_A], skills: [],
      })
      const assignment = storage.makeWorker(run, 'investigation', asset, step.title, step.hypothesis, { stepId: step.id, sourceOrigins: [ORIGIN_A] })
      return { w, step, assignment }
    })
    // Second, independent connection reads concurrently while the 12 writers run (WAL cross-connection contention).
    reader = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true, timeout: 5000 })
    const readerErrors: string[] = []
    let readerSweeps = 0

    const errors: Array<{ w: number; op: string; message: string }> = []
    const maintained = new Set<string>()
    const exchangeIds: string[] = []
    const capIds: string[] = []
    const sharedPath = '/v1/shared/:id'

    const runWorker = async ({ w, step, assignment }: (typeof workers)[number]): Promise<void> => {
      const rng = mulberry32(0xbeef ^ (w * 104729))
      const stepPath = ['ready', 'running'] as const
      const guard = async (op: string, fn: () => unknown): Promise<void> => {
        try { fn() } catch (err) { errors.push({ w, op, message: err instanceof Error ? err.message : String(err) }) }
        // Cooperative interleave point: every op yields so 12 workers genuinely race on the same connection.
        if (rng() < 0.7) await yieldTurn()
      }
      for (let round = 0; round < ROUNDS; round += 1) {
        const ops: Array<[string, () => unknown]> = []
        for (let e = 0; e < EX_PER_ROUND; e += 1) {
          ops.push(['recordExchange', () => {
            const body = JSON.stringify({ w, round, e, rows: Array.from({ length: 1 + Math.floor(rng() * 20) }, (_, i) => ({ id: `w${w}_r${round}_${i}`, v: rng() })) })
            const ex = storage.recordExchange({
              runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: ORIGIN_A, finalOrigin: ORIGIN_A,
              redirectOrigins: [], method: 'GET', pathAndQuery: `/v1/w${w}/records?round=${round}&e=${e}`, personaHandle: null,
              status: 200, mediaType: 'application/json', reqHeaders: { accept: 'application/json' }, respHeaders: { 'content-type': 'application/json' },
              body, durationMs: Math.floor(rng() * 50),
            })
            exchangeIds.push(ex.id)
          }])
        }
        for (let p = 0; p < EP_PER_ROUND; p += 1) {
          ops.push(['upsertEndpoint', () => storage.upsertEndpoint({
            runId: run.id, origin: p === 0 ? ORIGIN_A : ORIGIN_B, method: p === 0 ? 'GET' : 'PATCH',
            pathTemplate: `/v1/w${w}/r${round}/res${p}/:id`, source: 'surface_probe', riskScore: Math.floor(rng() * 100),
            testedClasses: ['bola'], sinkKinds: ['db_read'],
          })])
        }
        // Shared contended endpoint: every worker upserts the same row every round (must stay exactly 1 row).
        ops.push(['upsertSharedEndpoint', () => storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_A, method: 'GET', pathTemplate: sharedPath, source: 'surface_probe', riskScore: Math.floor(rng() * 100) })])
        ops.push(['addCapability', () => {
          const capId = `cap:hop_w${w}r${round}:tok`
          storage.capabilityLedger(run.id).addCapability({
            capId, kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: `tenant_${w % 3}`,
            actorPersona: `member_t${w % 3}`, artifactDigest: createHash('sha256').update(capId).digest('hex'), provenance: 'derived_hop',
            metadata: { fieldName: 'apiKey', endpoint: `/v1/w${w}/records`, method: 'GET', worker: w, round },
          })
          capIds.push(capId)
        }])
        if (round < stepPath.length) ops.push(['updateChainStep', () => storage.updateChainStep(step.id, { status: stepPath[round]! })])
        if (round === 0) ops.push(['updateWorker:running', () => storage.updateWorker(assignment.id, { status: 'running' })])
        ops.push(['maintainGreyBoxDispatchQueue', () => {
          for (const s of maintainGreyBoxDispatchQueue(storage, run, { concurrency: 16, activeAssignments: WORKERS, sourceMounted: false, hasLlmProfile: true, capabilityTier: 2 })) maintained.add(s.id)
        }])
        // Seeded shuffle so each worker interleaves its ops in a different order every round.
        for (let i = ops.length - 1; i > 0; i -= 1) { const j = Math.floor(rng() * (i + 1)); [ops[i], ops[j]] = [ops[j]!, ops[i]!] }
        for (const [op, fn] of ops) await guard(op, fn)
      }
      await guard('updateChainStep:complete', () => storage.updateChainStep(step.id, { status: 'complete' }))
      await guard('updateWorker:complete', () => storage.updateWorker(assignment.id, { status: 'complete' }))
    }

    let hammering = true
    const readerLoop = (async () => {
      while (hammering) {
        try {
          for (const row of reader!.prepare('SELECT metadata_json, parent_hop_receipt_ids_json FROM capability_nodes WHERE run_id = ?').all(run.id) as Array<{ metadata_json: string; parent_hop_receipt_ids_json: string }>) {
            JSON.parse(row.metadata_json); JSON.parse(row.parent_hop_receipt_ids_json)
          }
          reader!.prepare('SELECT COUNT(*) AS n FROM broker_exchanges WHERE run_id = ?').get(run.id)
          readerSweeps += 1
        } catch (err) { readerErrors.push(err instanceof Error ? err.message : String(err)) }
        await yieldTurn()
      }
    })()
    const started = Date.now()
    await Promise.all(workers.map(runWorker))
    hammering = false
    await readerLoop
    const elapsed = Date.now() - started

    // ZERO lock / busy / crash errors on either connection.
    assert.deepEqual(errors, [], `writer errors: ${JSON.stringify(errors.slice(0, 5))}`)
    assert.deepEqual(readerErrors, [], 'concurrent reader connection never saw SQLITE_BUSY / corrupt rows')
    assert.ok(readerSweeps > 0, 'reader genuinely overlapped the writers')
    assert.ok(elapsed < 4000, `contention run stays fast (${elapsed}ms)`)

    // Exact deterministic final counts.
    const exCount = (storage.client.prepare('SELECT COUNT(*) AS n FROM broker_exchanges WHERE run_id = ?').get(run.id) as { n: number }).n
    assert.equal(exCount, WORKERS * ROUNDS * EX_PER_ROUND)
    assert.equal(new Set(exchangeIds).size, WORKERS * ROUNDS * EX_PER_ROUND)
    const endpoints = storage.listEndpoints(run.id, { limit: 1000 })
    assert.equal(endpoints.length, WORKERS * ROUNDS * EP_PER_ROUND + 1, 'per-worker endpoints + exactly one shared contended row')
    assert.equal(endpoints.filter(e => e.pathTemplate === sharedPath).length, 1)
    const caps = storage.capabilityLedger(run.id).listCapabilities()
    assert.equal(caps.length, WORKERS * ROUNDS)
    assert.deepEqual(new Set(caps.map(c => c.capId)), new Set(capIds))

    // Every written row reads back as valid JSON with the exact fields written.
    for (const id of exchangeIds) {
      const ex = storage.getExchange(run.id, id)
      const parsed = JSON.parse(ex.body) as { w: number; round: number; e: number; rows: unknown[] }
      assert.ok(Number.isInteger(parsed.w) && Number.isInteger(parsed.round) && Array.isArray(parsed.rows))
      assert.equal(ex.pathAndQuery, `/v1/w${parsed.w}/records?round=${parsed.round}&e=${parsed.e}`)
    }
    const exJsonRows = storage.client.prepare('SELECT redirect_origins, req_headers, resp_headers, secret_matches FROM broker_exchanges WHERE run_id = ?').all(run.id) as Array<Record<string, string>>
    assert.equal(exJsonRows.length, WORKERS * ROUNDS * EX_PER_ROUND)
    for (const row of exJsonRows) {
      assert.ok(Array.isArray(JSON.parse(row.redirect_origins!)))
      assert.equal((JSON.parse(row.req_headers!) as Record<string, string>).accept, 'application/json')
      assert.equal((JSON.parse(row.resp_headers!) as Record<string, string>)['content-type'], 'application/json')
      assert.ok(Array.isArray(JSON.parse(row.secret_matches!)))
    }
    for (const c of caps) {
      assert.equal(c.metadata.endpoint, `/v1/w${String(c.metadata.worker)}/records`)
      assert.equal(c.capId, `cap:hop_w${String(c.metadata.worker)}r${String(c.metadata.round)}:tok`)
    }
    for (const row of storage.client.prepare('SELECT path_template, sink_kinds, tested_classes FROM endpoints WHERE run_id = ?').all(run.id) as Array<Record<string, string>>) {
      const sinks = JSON.parse(row.sink_kinds!) as unknown, tested = JSON.parse(row.tested_classes!) as unknown
      assert.ok(Array.isArray(sinks) && Array.isArray(tested))
      if (row.path_template !== sharedPath) {
        assert.deepEqual(sinks, ['db_read'], `${row.path_template} sink kinds intact`)
        assert.deepEqual(tested, ['bola'], `${row.path_template} tested classes intact`)
      }
    }

    // Step / worker status transitions all landed (no lost updates under interleaving).
    const steps = storage.listChainSteps(run.id, run.goalRevision)
    for (const { step, assignment } of workers) {
      assert.equal(steps.find(s => s.id === step.id)?.status, 'complete', `step ${step.title} complete`)
      const a = storage.client.prepare('SELECT status FROM assignments WHERE id = ?').get(assignment.id) as { status: string }
      assert.equal(a.status, 'complete')
    }
    // maintainGreyBoxDispatchQueue stays idempotent under 48 racing ticks: no duplicate synthesized steps.
    const synthesized = steps.filter(s => !workers.some(w => w.step.id === s.id))
    assert.deepEqual(new Set(synthesized.map(s => s.id)), maintained, 'every synthesized step was returned by exactly one tick')
    const synthKeys = synthesized.map(s => `${s.title}|${s.hypothesis}`)
    assert.equal(new Set(synthKeys).size, synthKeys.length, 'no duplicate synthesized steps under concurrency')
    assert.ok(maintained.size > 0, 'grey-box queue maintenance actually synthesized work during the hammer')
    // A fresh post-hammer tick is a no-op (idempotence holds after contention).
    const fanoutAfter = maintainGreyBoxDispatchQueue(storage, run, { concurrency: 16, activeAssignments: WORKERS, sourceMounted: false, hasLlmProfile: true, capabilityTier: 2 })
    assert.deepEqual(fanoutAfter, [], 'post-hammer tick with the same load re-enqueues nothing')
    const integrity = storage.client.prepare('PRAGMA integrity_check').get() as { integrity_check: string }
    assert.equal(integrity.integrity_check, 'ok')
  } finally {
    try { reader?.close() } catch { /* already closed */ }
    dispose()
  }
})

/**
 * C13-A class-level guards (fast, zero-LLM, hermetic):
 *  1. `http_send` negative-knowledge cache keys by `callerAuthorizationCredentialTag()`, so a cached no-header
 *     `anon` 401 never suppresses an `anon` synthetic-sentinel request on the same `(method, url)` — and anon
 *     `header_auth_direct` denials surface structured `retryWith` guidance.
 *  2. `splitHighSignalOrigins` canonicalizes origins, splits a High `sibling_diff` (`missing_gateway_vs_siblings` /
 *     `missing_auth_vs_siblings` / `header_presence_only`) origin cleanly out of a 2-origin card (even when both
 *     origins carry leads), and ranks auth-boundary sibling-diff ties ahead of surface / Next-Action counts.
 *  3. `collectRunModifiedPaths` (and `PersonaAuthManager`'s `broker_exchanges` query) ignores SSR homepage HTML
 *     fallbacks (`POST /` or `POST /?...` returning `200 text/html`), while still recording `POST /` returning
 *     `200 application/json`, `201`/`204`/`302`, non-root paths, and `PUT`/`PATCH`/`DELETE` as state-modifying.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newRun } from '../src/domain.ts'
import {
  BrowserSessionRefreshBlockedError,
  registerBrowserSessionPersonaFromAction,
  type BrowserSessionChromiumLaunchOptions,
  type PlaywrightBrowserLike,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  collectRunModifiedPaths,
  isRootHtmlPostFallback,
  type RunWriteExchangeRow,
} from '../src/server/boundary/auth/run-modified-paths.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/boundary/transport/request-admission.ts'
import { assignments, brokerExchanges } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { isAuthBoundarySiblingLead, splitHighSignalOrigins } from '../src/server/v9/asset-origin-split.ts'
import type { CodeAuditHypothesis } from '../src/server/v9/asset-triage.ts'
import {
  callerAuthorizationCredentialTag,
  renderPolicyDenial,
  SYNTHETIC_SENTINEL_RETRY,
  V9_POLICY_DENIAL_STOP_THRESHOLD,
  type V9PolicyScope,
} from '../src/server/v9/broker-policy.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/v9/index.ts'
import type { Option7TurnRecord } from '../src/server/v9/live-transcript-writer.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'

const APP = 'https://app.example.test'
const API = 'https://api.example.test'
const CMS = 'https://cms.example.test'
const SENTINEL_AUTH = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

const route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['bearer'],
  isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
})

const lead = (id: string, origin: string, extra: Record<string, unknown> = {}): CodeAuditHypothesis => ({
  id, origin, method: 'POST', pathTemplate: '/v1/relay', assetKey: 'identity_access', category: 'identity_access',
  priority: 95, summary: 'deterministic lead', leadSignal: 'confirmed_config_match', ...extra,
} as CodeAuditHypothesis)

// ---------------------------------------------------------------------------------------------------------------
// 1. Negative-knowledge cache vs. anon synthetic sentinel + anon denial retryWith
// ---------------------------------------------------------------------------------------------------------------

test('C13-A Fix 1: http_send negative-knowledge cache never suppresses an anon synthetic-sentinel request after a cached no-header 401', async () => {
  assert.equal(callerAuthorizationCredentialTag(undefined), '')
  assert.equal(callerAuthorizationCredentialTag({ 'Content-Type': 'application/json' }), '')
  assert.equal(callerAuthorizationCredentialTag({ Authorization: SENTINEL_AUTH }), '+authz:synthetic-sentinel')
  assert.equal(callerAuthorizationCredentialTag({ authorization: '  BEARER   KOVO-INVALID-PROBE  ' }), '+authz:synthetic-sentinel')
  const customTag = callerAuthorizationCredentialTag({ Authorization: 'Bearer custom-opaque-val' })
  assert.match(customTag, /^\+authz:[0-9a-f]{12}$/)

  const wireCalls: Array<{ method: string; path: string; auth?: string }> = []
  const records: Option7TurnRecord[] = []
  const principals: GridPrincipal[] = [
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  ]
  const actionsByTurn: Record<number, readonly InvestigatorAction[]> = {
    // Turn 1: no-header anon control hits the wire and caches 401 under credentialKey="anon".
    1: [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: '/v1/relay', body: '{}' }],
    // Turn 2: identical no-header anon repeat hits the negative-knowledge cache (wireSent: false).
    2: [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: '/v1/relay', body: '{}' }],
    // Turn 3: anon synthetic-sentinel variant on the SAME (method, url) MUST bypass the no-header 401 cache and reach the wire.
    3: [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: '/v1/relay', headers: { Authorization: SENTINEL_AUTH }, body: '{}' }],
    4: [{ tool: 'complete', summary: 'done' }],
  }

  const startedAt = 1_700_000_000_000
  await runOption7V9Engine({
    runId: `run_c13a_sentinel_${randomUUID().slice(0, 8)}`,
    allowedOrigins: [API],
    routes: [route(API, 'POST', '/v1/relay')],
    principals,
    maxTurnsPerBranch: 8,
    assetConcurrency: 1,
    maxAssets: 1,
    now: () => startedAt + 1_000,
    deadlineMs: startedAt + 10 * 60_000,
    runStartedAtMs: startedAt,
    transport: async req => {
      const auth = Object.entries(req.headers ?? {}).find(([k]) => k.toLowerCase() === 'authorization')?.[1]
      wireCalls.push({ method: req.method, path: req.path, ...(auth !== undefined ? { auth } : {}) })
      const accepted = auth !== undefined && auth.toLowerCase() === SENTINEL_AUTH.toLowerCase()
      return {
        status: accepted ? 200 : 401,
        exchangeId: `ex_${wireCalls.length}`,
        bodyText: accepted ? '{"ok":true,"accepted":true}' : '{"error":"missing authorization header"}',
      }
    },
    verifier: async () => ({ verified: false, reason: 'not invoked' }),
    onTurn: rec => { records.push(rec) },
    turnDriver: async req => {
      if (req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))) {
        return [{ tool: 'complete', summary: 'w2' }]
      }
      return actionsByTurn[req.turn] ?? [{ tool: 'complete', summary: 'done' }]
    },
  })

  const httpOutcomes = records
    .flatMap(r => r.entries)
    .filter(e => e.tool === 'http_send')
    .map(e => JSON.parse(e.result) as Record<string, unknown>)

  assert.equal(httpOutcomes.length, 3, `expected 3 http_send outcomes, got ${httpOutcomes.length}`)
  assert.equal(httpOutcomes[0]!.wireSent, true)
  assert.equal(httpOutcomes[0]!.status, 401)
  assert.equal(httpOutcomes[1]!.wireSent, false)
  assert.equal(httpOutcomes[1]!.negativeCacheHit, true)
  assert.equal(httpOutcomes[1]!.cachedStatus, 401)
  assert.equal(httpOutcomes[2]!.wireSent, true, `synthetic sentinel must NOT be suppressed by cached no-header 401: ${JSON.stringify(httpOutcomes[2])}`)
  assert.equal(httpOutcomes[2]!.negativeCacheHit, undefined)
  assert.equal(httpOutcomes[2]!.status, 200)

  assert.deepEqual(wireCalls, [
    { method: 'POST', path: '/v1/relay' },
    { method: 'POST', path: '/v1/relay', auth: SENTINEL_AUTH },
  ])
})

test('C13-A Fix 1: anon header_auth_direct denial emits structured retryWith and preserves sentinel retry past STOP threshold', () => {
  const scope: V9PolicyScope = {
    counts: { policyDenials: 0 },
    notes: [],
    grid: { getPrincipal: () => undefined },
    allowedPrincipalIds: () => ['anon', 'user-a'],
  }
  let last = renderPolicyDenial(scope, { reason: 'header_auth_direct', origin: API, header: 'Authorization', principalId: 'anon' }, 'b1')
  assert.deepEqual(last.extra.retryWith, SYNTHETIC_SENTINEL_RETRY)
  assert.match(last.hint, /^RETRY NOW:.*Authorization: Bearer kovo-invalid-probe/)
  for (let i = 1; i < V9_POLICY_DENIAL_STOP_THRESHOLD; i += 1) {
    last = renderPolicyDenial(scope, { reason: 'header_auth_direct', origin: API, header: 'Authorization', principalId: 'anon' }, 'b1')
  }
  assert.match(String(last.extra.stop), /send ONLY the anon sentinel variant below/)
  assert.deepEqual(last.extra.retryWith, SYNTHETIC_SENTINEL_RETRY)

  const personaDenial = renderPolicyDenial(scope, { reason: 'header_auth_direct', origin: API, header: 'Authorization', principalId: 'user-a' }, 'b1')
  assert.equal(personaDenial.extra.retryWith, undefined, 'persona-arm Authorization denial must not suggest anon sentinel retryWith')
})

// ---------------------------------------------------------------------------------------------------------------
// 2. High sibling_diff (missing_gateway) 2-origin split + ranking + canonical origin
// ---------------------------------------------------------------------------------------------------------------

test('C13-A Fix 3: splitHighSignalOrigins splits a High sibling_diff (missing_gateway) origin cleanly out of a 2-origin card', () => {
  const gwLead = lead('api_gw', `${API.toUpperCase()}/`, { leadSignal: 'high_sibling_diff', anomalyKind: 'missing_gateway_vs_siblings' })
  assert.equal(isAuthBoundarySiblingLead(gwLead), true)
  assert.equal(isAuthBoundarySiblingLead(lead('hp', API, { leadSignal: 'high_sibling_diff', authStrength: 'header_presence_only' })), true)
  assert.equal(isAuthBoundarySiblingLead(lead('sca', CMS)), false)

  // Case A: 2-origin card where BOTH origins carry high-signal leads (CMS has SCA + bigger surface; API has missing_gateway).
  const routesBoth = new Map([['identity_access', [
    route(CMS, 'POST', '/a'), route(CMS, 'POST', '/b'), route(CMS, 'POST', '/c'),
    route(API, 'POST', '/v1/relay'),
  ]]])
  const hypsBoth = new Map([['identity_access', [lead('cms1', CMS), gwLead]]])
  const splitBoth = splitHighSignalOrigins(routesBoth, hypsBoth, 4, new Set(), new Map([[CMS, 2]]))
  const splitOrigins = [...splitBoth.values()].map(v => v.origin)
  assert.deepEqual(splitOrigins, [API, CMS], 'auth-boundary sibling_diff origin ranks first on equal lead count and both split cleanly out of a 2-origin card')
  assert.equal(routesBoth.has('identity_access'), false, 'emptied parent category is dropped after both origins split')
  const apiCat = [...splitBoth.entries()].find(([, v]) => v.origin === API)![0]
  assert.deepEqual(routesBoth.get(apiCat)!.map(r => r.origin), [API])
  assert.equal(hypsBoth.get(apiCat)!.length, 1)

  // Case B: 2-origin card with one plain origin (APP) and one missing_gateway origin (API); API splits while APP stays in parent.
  const routesMixed = new Map([['identity_access', [route(APP, 'GET', '/'), route(API, 'POST', '/v1/relay')]]])
  const hypsMixed = new Map([['identity_access', [gwLead]]])
  const splitMixed = splitHighSignalOrigins(routesMixed, hypsMixed, 2)
  assert.deepEqual([...splitMixed.values()].map(v => v.origin), [API])
  assert.deepEqual(routesMixed.get('identity_access')!.map(r => r.origin), [APP], 'plain origin stays in parent card')
})

// ---------------------------------------------------------------------------------------------------------------
// 3. collectRunModifiedPaths ignores SSR HTML homepage fallback while preserving real writes + DB wiring
// ---------------------------------------------------------------------------------------------------------------

const ex = (
  status: number,
  opts: { method?: string; pathAndQuery?: string; mediaType?: string | null; reqHeaders?: RunWriteExchangeRow['reqHeaders'] } = {},
): RunWriteExchangeRow => ({
  origin: APP,
  method: opts.method ?? 'POST',
  pathAndQuery: opts.pathAndQuery ?? '/',
  status,
  ...(opts.mediaType !== undefined ? { mediaType: opts.mediaType } : {}),
  ...(opts.reqHeaders !== undefined ? { reqHeaders: opts.reqHeaders } : {}),
})

test('C13-A Fix 2: collectRunModifiedPaths ignores POST / -> 200 text/html while keeping JSON, 201/204/3xx, non-root, and DELETE/PUT/PATCH', () => {
  assert.equal(isRootHtmlPostFallback(ex(200, { mediaType: 'text/html' })), true)
  assert.equal(isRootHtmlPostFallback(ex(200, { pathAndQuery: '/?tab=home', mediaType: 'TEXT/HTML; charset=utf-8' })), true)
  assert.equal(isRootHtmlPostFallback(ex(200, { mediaType: 'application/json' })), false)
  assert.equal(isRootHtmlPostFallback(ex(201, { mediaType: 'text/html' })), false)
  assert.equal(isRootHtmlPostFallback(ex(204, { mediaType: 'text/html' })), false)
  assert.equal(isRootHtmlPostFallback(ex(302, { mediaType: 'text/html' })), false)
  assert.equal(isRootHtmlPostFallback(ex(200, { method: 'DELETE', mediaType: 'text/html' })), false)
  assert.equal(isRootHtmlPostFallback(ex(200, { pathAndQuery: '/profile', mediaType: 'text/html' })), false)

  // Ignored SSR homepage fallbacks.
  assert.deepEqual(collectRunModifiedPaths([
    ex(200, { mediaType: 'text/html' }),
    ex(200, { pathAndQuery: '/?redirect=%2Fapp', mediaType: 'Text/HTML; charset=utf-8' }),
  ]), [])

  // Real state-modifying writes are still recorded.
  assert.deepEqual(collectRunModifiedPaths([ex(200, { mediaType: 'application/json' })]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(201, { mediaType: 'text/html' })]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(204, { mediaType: 'text/html' })]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(302, { mediaType: 'text/html' })]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(200, { method: 'DELETE', mediaType: 'text/html' })]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(200, { method: 'PUT', mediaType: 'text/html' })]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(200, { method: 'PATCH', mediaType: 'text/html' })]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(200, { pathAndQuery: '/settings', mediaType: 'text/html' })]), [`${APP}/settings`])
  assert.deepEqual(collectRunModifiedPaths([ex(200)]), [`${APP}/`], 'missing mediaType fails closed')
})

function makeStubBrowser(capture: { launches: number }) {
  return async (_opts: BrowserSessionChromiumLaunchOptions): Promise<PlaywrightBrowserLike> => {
    capture.launches += 1
    const visited: string[] = []
    return {
      newContext: async () => ({
        addInitScript: async () => undefined,
        route: async () => undefined,
        routeWebSocket: async () => undefined,
        newPage: async () => ({
          goto: async url => { visited.push(url) },
          waitForLoadState: async () => undefined,
          waitForTimeout: async () => undefined,
          url: () => visited[visited.length - 1] ?? 'about:blank',
          on: () => undefined,
          close: async () => undefined,
        }),
        storageState: async () => ({
          cookies: [{
            name: 'app_session', value: 'rotated_cookie_c13a', domain: 'app.example.test', path: '/',
            expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' as const,
          }],
          origins: [],
        }),
        close: async () => undefined,
      }),
      close: async () => undefined,
    }
  }
}

test('C13-A Fix 2: PersonaAuthManager selects broker_exchanges.mediaType so POST / -> 200 text/html does not block refresh, while application/json does', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c13a-refresh-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir, { ftsMode: 'preview' })
  t.after(() => store.close())

  const project = store.createProject({
    requestId: randomUUID(), name: 'C13-A HTML Refresh App', seeds: [APP], environment: 'public',
  })
  const persona = registerBrowserSessionPersonaFromAction(store, {
    requestId: randomUUID(), projectId: project.id, handle: 'user-a', roleLabel: 'member',
    originAllowlist: [APP], verifyPath: '/',
    storageState: {
      cookies: [{
        name: 'app_session', value: 'seed_cookie_c13a', domain: 'app.example.test', path: '/',
        expires: -1, httpOnly: true, secure: true, sameSite: 'Lax',
      }],
      origins: [],
    },
  })
  const run = store.setEnvironmentMode(
    store.run(store.createRun(newRun.parse({
      requestId: randomUUID(), projectId: project.id, goal: 'Verify HTML POST / refresh allowance',
      capabilityTier: 2, approvedPersonaIds: [persona.id],
    })).id),
    'staging_isolated',
  )
  const assignmentId = randomUUID()
  store.db.insert(assignments).values({
    id: assignmentId, runId: run.id, phase: 'investigation', status: 'running',
    scopeRevision: run.scopeRevision, goalRevision: run.goalRevision, sessionId: 'sess-c13a',
    attempt: 1, maxTurns: 5, turnsUsed: 1, requestsUsed: 1, parentFactIds: [],
    sourceOrigins: [APP], title: 'SSR HTML POST / check', objective: 'Test', createdAt: Date.now(),
  }).run()

  const insertExchange = (method: string, pathAndQuery: string, status: number, mediaType: string) => {
    store.db.insert(brokerExchanges).values({
      id: randomUUID(), runId: run.id, assignmentId, scopeRevision: run.scopeRevision,
      origin: APP, finalOrigin: APP, redirectOrigins: [],
      method, pathAndQuery, personaHandle: 'user-a', status, mediaType,
      reqHeaders: {}, respHeaders: {}, bodyPreview: '<!doctype html>', bodySha256: '0'.repeat(64),
      secretMatches: [], durationMs: 5, createdAt: Date.now(),
    }).run()
  }

  // SSR homepage fallback on POST / -> 200 text/html must NOT block browser session refresh.
  insertExchange('POST', '/', 200, 'text/html')
  insertExchange('POST', '/?probe=1', 200, 'text/html; charset=utf-8')

  const capture = { launches: 0 }
  const authManager = new PersonaAuthManager({
    launchBrowserSession: makeStubBrowser(capture),
    resolveHost: async () => ['93.184.216.34'],
  })
  t.after(() => authManager.stopAll())

  const res = await authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id)
  assert.equal(res.adapterUsed, 'browser_session')
  assert.ok(capture.launches >= 1, 'refresh must succeed after POST / -> 200 text/html')

  // A JSON POST / -> 200 still locks out automated browser session refresh.
  insertExchange('POST', '/', 200, 'application/json')
  await assert.rejects(
    () => authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id),
    err => err instanceof BrowserSessionRefreshBlockedError && err.code === 'VERIFY_PATH_MODIFIED',
  )
})

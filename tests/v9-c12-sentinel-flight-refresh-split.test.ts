/**
 * C12-A class-level guards (fast, zero-LLM, hermetic):
 *  1. The fixed, public anon header-presence probe sentinel survives heuristic secret redaction verbatim (bearer,
 *     header-line and key/value shapes) while every other / extended / real bearer value still redacts identically.
 *  2. `Next-Action` dossiers (only when live Server Action leads exist) state the exact Next.js App Router Server Action
 *     Flight wire format: `Accept: text/x-component`, `Content-Type: text/plain;charset=UTF-8`, positional JSON-array body.
 *  3. Run-modified paths ignore 4xx AND 5xx writes and case-variant / JSON-encoded `Next-Action` page RPCs, while a real
 *     2xx/3xx non-RPC write still locks out automated browser session refresh on that path.
 *  4. Dedicated high-signal origin splits rank by white-box signal (SCA + high sibling-diff, then live `Next-Action`
 *     routes, then surface), give every distinct origin a card before any repeat, honor the raised cap, and never split
 *     `edge_protected` origins.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { collectRunModifiedPaths, isPageRpcRequest, requestHeaderNames, type RunWriteExchangeRow } from '../src/server/boundary/auth/run-modified-paths.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/boundary/transport/request-admission.ts'
import { isSyntheticProbeSentinelValue, redact } from '../src/server/redact.ts'
import {
  dedicatedOriginCap, MAX_SPLITS_PER_SMALL_CARD, MIN_DEDICATED_ORIGIN_SPLITS, splitHighSignalOrigins,
} from '../src/server/v9/asset-origin-split.ts'
import { triageCrownJewelAssets, type CodeAuditHypothesis, type CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import { SYNTHETIC_SENTINEL_HINT } from '../src/server/v9/broker-policy.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/v9/prompt-views.ts'
import type { GridRoute } from '../src/server/v9/proxy-grid.ts'

// ---------------------------------------------------------------------------------------------------------------
// 1. Synthetic probe sentinel vs. secret redaction
// ---------------------------------------------------------------------------------------------------------------

test('C12-A Fix 1: redactor preserves the exact synthetic probe sentinel and still redacts every other bearer value', () => {
  assert.equal(SYNTHETIC_INVALID_BEARER_SENTINEL, 'kovo-invalid-probe', 'redact.ts sentinel mirror drifted from request-admission')
  const sentinel = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
  assert.ok(isSyntheticProbeSentinelValue(sentinel) && isSyntheticProbeSentinelValue(SYNTHETIC_INVALID_BEARER_SENTINEL))

  const preserved = [
    `For an anon header-presence-only guard differential, the ONLY allowed synthetic value is exactly "${sentinel}".`,
    `the ONLY allowed synthetic value is exactly "Authorization: ${sentinel}".`,
    SYNTHETIC_SENTINEL_HINT,
    `variant with header Authorization: ${sentinel} (200).`,
    `Authorization: ${sentinel}`,
    `{"authorization":"${sentinel}"}`,
    'x BEARER KOVO-INVALID-PROBE y',
    `token=${SYNTHETIC_INVALID_BEARER_SENTINEL}`,
  ]
  for (const text of preserved) assert.equal(redact(text), text, `sentinel preserved verbatim: ${text}`)

  const leaked = ['real_secret_token_12345', 'kovo-invalid-probe-extended', 'kovo-invalid-probe_tail9876', 'abcdefghijkl12345']
  for (const token of leaked) {
    for (const text of [`Bearer ${token}`, `Authorization: Bearer ${token}`, `exactly "Authorization: Bearer ${token}".`, `{"authorization":"Bearer ${token}"}`]) {
      const out = redact(text)
      assert.ok(!out.includes(token.slice(-5)), `token tail must be redacted in ${JSON.stringify(text)} -> ${JSON.stringify(out)}`)
      assert.match(out, /\[redacted\]/)
    }
  }
  // A real secret on the same header line after the sentinel is still scrubbed.
  const mixed = redact(`Authorization: ${sentinel} Cookie: sid=abcdef1234567890`)
  assert.ok(mixed.startsWith(`Authorization: ${sentinel}`) && !mixed.includes('abcdef1234567890'), mixed)
})

// ---------------------------------------------------------------------------------------------------------------
// 2. Next-Action Flight wire format in dossiers
// ---------------------------------------------------------------------------------------------------------------

const APP = 'https://app.example.test'
const API = 'https://api.example.test'
const CMS = 'https://cms.example.test'
const WEB = 'https://web.example.test'
const EDGE = 'https://preview.example.test'
const HASH = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'

const route = (origin: string, method: string, path: string): GridRoute => ({
  routeKey: `${origin} ${method} ${path}`, origin, method, pathTemplate: path, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const lead = (id: string, origin: string, extra: Partial<CodeAuditHypothesis> = {}): CodeAuditHypothesis => ({
  id, origin, method: 'POST', pathTemplate: '/api/records', assetKey: 'identity_access', category: 'identity_access', priority: 94,
  summary: 'deterministic lead', leadSignal: 'confirmed_config_match', ...extra,
})
const assetOf = (origins: readonly string[]): CrownJewelAsset => ({
  assetId: 'asset_identity_access', category: 'identity_access', title: 'identity', origins, routes: origins.map(o => route(o, 'POST', '/settings')),
  principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
})

test('C12-A Fix 2: Next-Action dossiers state the Server Action Flight wire format only when live leads exist', () => {
  const withActions = renderAssetOwnerSystemPrompt({
    asset: assetOf([APP]), principals: [], allowedOrigins: [APP], hasSourceTools: true,
    runtimeServerActions: [{ origin: APP, actionId: HASH, exportName: 'updateSettings', pagePath: '/settings' }],
  })
  assert.ok(withActions.includes(`Next-Action: ${HASH}`))
  assert.match(withActions, /ALWAYS send the exact 40-character hex hash in the Next-Action header/)
  assert.match(withActions, /40- or 42-hex/)
  assert.ok(withActions.includes('Accept: text/x-component'))
  assert.ok(withActions.includes('Content-Type: text/plain;charset=UTF-8'))
  assert.match(withActions, /JSON ARRAY of the positional arguments/)
  assert.ok(withActions.includes('[] for a 0-arg action') && withActions.includes('[{"key":"val"}]'))
  assert.match(withActions, /NEVER send a bare JSON object body \{\} with Content-Type: application\/json/)

  const plain = renderAssetOwnerSystemPrompt({ asset: assetOf([APP]), principals: [], allowedOrigins: [APP], hasSourceTools: true })
  assert.ok(!plain.includes('text/x-component') && !plain.includes('Flight wire format'), 'general prompts stay clean without Next-Action leads')
})

// ---------------------------------------------------------------------------------------------------------------
// 3. Run-modified paths: only successful non-RPC writes lock out browser session refresh
// ---------------------------------------------------------------------------------------------------------------

const ex = (status: number, reqHeaders?: RunWriteExchangeRow['reqHeaders'], method = 'POST', pathAndQuery = '/'): RunWriteExchangeRow => ({
  origin: APP, method, pathAndQuery, status, ...(reqHeaders !== undefined ? { reqHeaders } : {}),
})

test('C12-A Fix 3: 4xx/5xx writes and case-variant Next-Action page RPCs never mark "/" modified', () => {
  for (const status of [400, 403, 404, 409, 422, 500, 502, 503, 504]) {
    assert.deepEqual(collectRunModifiedPaths([ex(status)]), [], `POST / -> ${status} must not mark "/" modified`)
  }
  for (const name of ['Next-Action', 'next-action', 'NEXT-ACTION', ' Next-action ']) {
    assert.deepEqual(collectRunModifiedPaths([ex(200, { [name]: HASH })]), [], `${JSON.stringify(name)} page RPC is not a document write`)
  }
  // Legacy / double-encoded header rows are still recognized case-insensitively.
  assert.ok(isPageRpcRequest({ reqHeaders: JSON.stringify({ 'NEXT-ACTION': HASH }) }))
  assert.ok(isPageRpcRequest({ reqHeaders: [['Next-Action', HASH]] }))
  assert.deepEqual(requestHeaderNames('not json'), [])
  assert.equal(isPageRpcRequest({ reqHeaders: { 'content-type': 'text/plain' } }), false)

  // Real successful non-RPC writes still lock the path out.
  assert.deepEqual(collectRunModifiedPaths([ex(200)]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(201, { 'content-type': 'application/json' })]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(302, JSON.stringify({ 'content-type': 'text/plain' }))]), [`${APP}/`])
  assert.deepEqual(collectRunModifiedPaths([ex(500), ex(200, { 'Next-Action': HASH }), ex(201, {}, 'PUT', '/profile')]), [`${APP}/profile`])
  assert.deepEqual(collectRunModifiedPaths([ex(200, {}, 'GET')]), [], 'read-only methods never modify')
})

// ---------------------------------------------------------------------------------------------------------------
// 4. High-signal origin split ranking + cap
// ---------------------------------------------------------------------------------------------------------------

test('C12-A Fix 4: split candidates rank by SCA/high sibling-diff, then Next-Action routes, then surface', () => {
  // A 5-origin card: CMS (2 SCA leads), API (1 high sibling-diff), WEB (1 SCA, 1 Next-Action route), APP (1 SCA, big surface).
  const routes = [
    ...[CMS, API, WEB, EDGE].map(o => route(o, 'POST', '/api/records')),
    ...['/a', '/b', '/c', '/d'].map(p => route(APP, 'POST', p)),
  ]
  const hyps = [
    lead('cms1', CMS), lead('cms2', CMS), lead('api1', API, { leadSignal: 'high_sibling_diff', priority: 96 }), lead('web1', WEB), lead('app1', APP),
    lead('edge1', EDGE), lead('edge2', EDGE), lead('edge3', EDGE),
  ]
  const mk = () => ({ r: new Map([['identity_access', [...routes]]]), h: new Map([['identity_access', [...hyps]]]) })

  // Cap 2: the two strongest origins win (CMS by lead count, then WEB by live Next-Action routes over APP's larger surface).
  const two = mk()
  const split2 = splitHighSignalOrigins(two.r, two.h, 2, new Set([EDGE]), new Map([[WEB, 1]]))
  assert.deepEqual([...split2.values()].map(v => v.origin), [CMS, WEB])

  // Without Next-Action counts, APP's larger surface outranks the single-route API/WEB origins at equal lead count.
  const surf = mk()
  const splitSurface = splitHighSignalOrigins(surf.r, surf.h, 2, new Set([EDGE]))
  assert.deepEqual([...splitSurface.values()].map(v => v.origin), [CMS, APP])

  // Raised per-card cap: all four non-edge high-signal origins (CMS, WEB, APP AND the API auth-boundary origin) split.
  const four = mk()
  const split4 = splitHighSignalOrigins(four.r, four.h, 8, new Set([EDGE]), new Map([[WEB, 1]]))
  assert.equal(MAX_SPLITS_PER_SMALL_CARD, 4)
  assert.deepEqual([...split4.values()].map(v => v.origin), [CMS, WEB, APP, API])
  assert.ok(![...split4.values()].some(v => v.origin === EDGE), 'edge_protected origin never splits')
  assert.deepEqual(four.r.get('identity_access')!.map(r => r.origin), [EDGE], 'parent keeps the remaining origin')
})

test('C12-A Fix 4: distinct origins get a dedicated card before any origin repeats across categories', () => {
  const cats = ['identity_access', 'financial_ledger', 'documents_storage']
  const r = new Map<string, GridRoute[]>(cats.map(c => [c, [CMS, WEB, APP].map(o => route(o, 'POST', `/api/${c}`))]))
  // CMS is hot in every category (3 leads each); API's single high sibling-diff lead lives only in the last category.
  const h = new Map<string, CodeAuditHypothesis[]>(cats.map(c => [c, [lead(`${c}_c1`, CMS), lead(`${c}_c2`, CMS), lead(`${c}_c3`, CMS)]]))
  r.get('documents_storage')!.push(route(API, 'GET', '/api/documents_storage'))
  h.get('documents_storage')!.push(lead('api', API, { leadSignal: 'high_sibling_diff' }))
  const split = splitHighSignalOrigins(r, h, 2)
  assert.deepEqual([...split.values()].map(v => v.origin).sort(), [API, CMS].sort(), 'API auth-boundary origin is not starved by a repeat CMS split')
})

test('C12-A Fix 4: run-wide dedicated cap floor and triage wiring of live Next-Action counts', () => {
  assert.equal(MIN_DEDICATED_ORIGIN_SPLITS, 4)
  assert.equal(dedicatedOriginCap(8), 4)
  assert.equal(dedicatedOriginCap(6), 4, 'floor raises the cap above half the budget')
  assert.equal(dedicatedOriginCap(4), 2, 'always leaves category coverage slots')
  assert.equal(dedicatedOriginCap(3), 1)
  assert.equal(dedicatedOriginCap(1), 0)
  assert.equal(dedicatedOriginCap(20), 10)

  const routes = [CMS, WEB, APP, API, EDGE].map(o => route(o, 'POST', '/api/records'))
  const hyps = [lead('c', CMS), lead('w', WEB), lead('a', APP), lead('api', API, { leadSignal: 'high_sibling_diff' }), lead('e', EDGE)]
  const assets = triageCrownJewelAssets({
    routes, principals: [], codeAuditHypotheses: hyps, maxAssets: 6, edgeProtectedOrigins: [EDGE],
    runtimeServerActions: [{ origin: `${WEB}/` }],
  })
  const dedicated = assets.filter(a => a.category.includes('_origin_')).map(a => a.origins[0])
  assert.ok(dedicated.includes(API), `API auth-boundary origin earns a dedicated card: ${assets.map(a => a.assetId).join(', ')}`)
  assert.ok(!dedicated.includes(EDGE))
  assert.equal(dedicated.length, 4)
})

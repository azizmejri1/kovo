/**
 * CA-W2 (xff / static / triage / cache) class-level guards:
 *  1. `trust_proxy_rate_limit_bypass` is promoted deterministically even at `severity: 'medium'` and carries an XFF
 *     control-vs-variant hint; static extraction sees inline / factory limiters, keyers reading `x-forwarded-for`
 *     (with or without `trust proxy`), call-site keyed limiters, and anchors on a business route (never `/health`).
 *  2. `ProxyGrid` negative cache distinguishes `X-Forwarded-For` values and webhook signature headers, and never caches a
 *     denial carrying rate-limit response headers.
 *  3. `asset-triage` keeps a high-signal lead on an unmapped origin in its own pinned card.
 *  4. White-box hypothesis selection never lets one large app starve smaller apps.
 * Synthetic, generic fixtures only (reserved `example.test` origins, RFC 5737 documentation IPs).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { selectWithPerKeyFloor } from '../src/server/run-safety-budgets.ts'
import { corroboratedLeadKind, isHighSignalHypothesis } from '../src/server/v9/asset-origin-split.ts'
import { triageCrownJewelAssets, type CodeAuditHypothesis } from '../src/server/v9/asset-triage.ts'
import { negativeCacheVariantTag, ProxyGrid, type GridRoute } from '../src/server/v9/proxy-grid.ts'
import { buildStaticRouteMatrix } from '../src/server/v9/static-route-matrix.ts'
import type { StaticRouteMatrix } from '../src/server/v9/static-route-types.ts'
import { promoteDeterministicHypotheses, type CodeGuidedHypothesis } from '../src/server/v9/whitebox-app-auditor.ts'
import { deduplicateAndSelectDossiers } from '../src/server/v9/whitebox-hypothesis-selection.ts'
import { detectWorkspaceApps } from '../src/server/v9/workspace-apps.ts'

const lines = (...l: string[]): string => `${l.join('\n')}\n`

function withApp<T>(deps: Record<string, string>, files: Record<string, string>, fn: (m: StaticRouteMatrix) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ca-w2-xff-'))
  try {
    const put = (rel: string, content: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), content, 'utf8') }
    put('package.json', JSON.stringify({ name: 'svc', dependencies: deps }))
    for (const [rel, content] of Object.entries(files)) put(rel, content)
    const app = detectWorkspaceApps(root, 'svc').apps[0]
    assert.ok(app, 'single-app repo detected')
    return fn(buildStaticRouteMatrix(app))
  } finally { rmSync(root, { recursive: true, force: true }) }
}

const xffAnomalies = (m: StaticRouteMatrix) => m.anomalies.filter(a => a.type === 'trust_proxy_rate_limit_bypass')

// ---------------------------------------------------------------------------------------------------------------------
// 1. Static detection + deterministic promotion
// ---------------------------------------------------------------------------------------------------------------------

test('static: inline app.use(rateLimit({...keyPrefix})) + trust proxy -> IP limiter, anchored on a business route (not /health)', () => {
  withApp({ express: '4', 'express-rate-limit': '7' }, {
    'src/index.ts': lines(
      `import express from 'express'`,
      `import rateLimit from 'express-rate-limit'`,
      `const app = express()`,
      `app.set('trust proxy', true)`,
      `app.get('/health', (req, res) => res.json({ ok: true }))`,
      `app.use(rateLimit({ windowMs: 60000, max: 5, keyPrefix: 'rl:' }))`,
      `app.get('/api/items/:id', (req, res) => res.json({}))`,
      `app.post('/api/contact', (req, res) => res.json({}))`,
      `app.listen(8080)`,
    ),
  }, m => {
    assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter'), 'inline limiter classified (keyPrefix is namespacing, not custom keying)')
    assert.ok(!m.appSignals.some(s => s.code === 'rate_limiter_custom_key'))
    const xff = xffAnomalies(m)
    assert.equal(xff.length, 1)
    assert.equal(xff[0]!.path, '/api/contact')
    assert.deepEqual(xff[0]!.missingGuards, ['trusted_proxy_hop_count'])
  })
})

test('static: keyGenerator reading x-forwarded-for fires WITHOUT trust proxy; a user-id keyer behind trust proxy never fires', () => {
  withApp({ express: '4', 'express-rate-limit': '7' }, {
    'src/index.ts': lines(
      `import express from 'express'`,
      `import rateLimit from 'express-rate-limit'`,
      `const app = express()`,
      `const limiter = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => String(req.headers['x-forwarded-for'] ?? 'anon') })`,
      `app.post('/api/login', limiter, (req, res) => res.json({}))`,
      `app.listen(8080)`,
    ),
  }, m => {
    assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter' && s.detail === 'xff_keyer'))
    const xff = xffAnomalies(m)
    assert.equal(xff.length, 1)
    assert.equal(xff[0]!.path, '/api/login')
    assert.deepEqual(xff[0]!.missingGuards, ['trusted_client_ip_source'])
    assert.equal(xff[0]!.suggestedAuthState, 'anonymous_spoofed_forwarded_for')
  })
  withApp({ express: '4', 'express-rate-limit': '7' }, {
    'src/index.ts': lines(
      `import express from 'express'`,
      `import rateLimit from 'express-rate-limit'`,
      `const app = express()`,
      `app.set('trust proxy', true)`,
      `function userKey(req) { return String(req.user?.id ?? 'anon') }`,
      `const limiter = rateLimit({ windowMs: 60000, max: 5, keyGenerator: userKey })`,
      `app.post('/api/login', limiter, (req, res) => res.json({}))`,
      `app.listen(8080)`,
    ),
  }, m => {
    assert.ok(m.appSignals.some(s => s.code === 'rate_limiter_custom_key'))
    assert.equal(xffAnomalies(m).length, 0, 'custom non-IP keyer is precision-safe')
  })
})

test('static: factory-returned limiter and call-site keyed limiter reading x-forwarded-for are both detected', () => {
  withApp({ express: '4', 'express-rate-limit': '7' }, {
    'src/limits.ts': lines(
      `import rateLimit from 'express-rate-limit'`,
      `export function makeLimiter(max: number) { return rateLimit({ windowMs: 60000, max }) }`,
    ),
    'src/index.ts': lines(
      `import express from 'express'`,
      `import { makeLimiter } from './limits'`,
      `const app = express()`,
      `app.set('trust proxy', true)`,
      `app.post('/api/reset', makeLimiter(3), (req, res) => res.json({}))`,
      `app.listen(8080)`,
    ),
  }, m => {
    assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter' && s.file.endsWith('limits.ts')), 'factory return classified')
    assert.equal(xffAnomalies(m).length, 1)
  })
  withApp({ hono: '4', '@upstash/ratelimit': '2' }, {
    'src/index.ts': lines(
      `import { Hono } from 'hono'`,
      `import { Ratelimit } from '@upstash/ratelimit'`,
      `const ratelimit = new Ratelimit({ redis: {} as any, limiter: Ratelimit.slidingWindow(5, '60 s') })`,
      `const app = new Hono()`,
      `app.post('/api/signup', async (c) => {`,
      `  const ip = c.req.header('x-forwarded-for') ?? 'anon'`,
      `  const { success } = await ratelimit.limit(ip)`,
      `  return success ? c.json({ ok: true }) : c.json({ error: 'slow down' }, 429)`,
      `})`,
      `export default app`,
    ),
  }, m => {
    assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter' && s.detail === 'xff_keyer'), 'call-site XFF keyer detected')
    assert.equal(xffAnomalies(m).length, 1)
  })
})

test('promotion: trust_proxy_rate_limit_bypass promotes at medium severity with an XFF hint and classifies as a corroborated XFF lead', () => {
  const promoted = promoteDeterministicHypotheses({
    units: [{ appId: 'svc', relRoot: '', name: 'svc' }],
    guardAnomalies: [
      { appId: 'svc', kind: 'trust_proxy_rate_limit_bypass', severity: 'medium', method: 'POST', path: '/api/login', file: 'src/index.ts', line: 4, missingGuards: ['trusted_proxy_hop_count'], authState: 'anon' },
      { appId: 'svc', kind: 'missing_admin_vs_siblings', severity: 'medium', method: 'POST', path: '/api/roles', file: 'src/index.ts', line: 9, missingGuards: ['requireAdmin'] },
    ],
    allowedOrigins: ['https://api.example.test'],
  })
  assert.equal(promoted.length, 1, 'medium XFF lead promoted; unrelated medium sibling kind still gated')
  const h = promoted[0]!
  assert.equal(h.anomalyKind, 'trust_proxy_rate_limit_bypass')
  assert.equal(h.evidenceSource, 'sibling_diff')
  assert.deepEqual(h.verificationHint?.requiredHeaders, ['X-Forwarded-For'])
  assert.ok(h.verificationHint?.controlVsVariant?.includes('verify_corroborated'))
  assert.equal(corroboratedLeadKind(h), 'xff_ratelimit_bypass')
  assert.equal(isHighSignalHypothesis(h), true)
})

// ---------------------------------------------------------------------------------------------------------------------
// 2. ProxyGrid negative cache: variant headers + rate-limit responses
// ---------------------------------------------------------------------------------------------------------------------

const ORIGIN = 'https://api.example.test'
function gridWithRoute(pathTemplate: string): { grid: ProxyGrid; route: GridRoute } {
  const grid = new ProxyGrid()
  const route: GridRoute = { routeKey: `POST ${ORIGIN}${pathTemplate}`, origin: ORIGIN, method: 'POST', pathTemplate, authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }
  grid.upsertRoute(route)
  return { grid, route }
}
let seq = 0
const observe = (grid: ProxyGrid, route: GridRoute, status: number, extra: { requestHeaders?: Record<string, string>; responseHeaders?: Record<string, string> } = {}): void => {
  seq += 1
  grid.recordObservation({ routeKey: route.routeKey, credentialKey: 'anon', status, stateEpoch: grid.getStateEpoch(), exchangeId: `ex_${seq}`, observedAt: seq, ...extra })
}
const lookup = (grid: ProxyGrid, route: GridRoute, requestHeaders?: Record<string, string>): boolean =>
  grid.negativeCache.checkNegativeCache({ origin: route.origin, method: route.method, pathTemplate: route.pathTemplate, credentialKey: 'anon', ...(requestHeaders ? { requestHeaders } : {}) }, grid.getStateEpoch()).hit

test('ProxyGrid: X-Forwarded-For values are distinct negative-cache keys (normalized), the plain control stays cached', () => {
  const { grid, route } = gridWithRoute('/api/login')
  observe(grid, route, 401)
  assert.equal(lookup(grid, route), true, 'plain control denial still short-circuits')
  assert.equal(lookup(grid, route, { 'X-Forwarded-For': '203.0.113.7' }), false, 'spoofed variant reaches the wire')
  observe(grid, route, 401, { requestHeaders: { 'X-Forwarded-For': '203.0.113.7' } })
  assert.equal(lookup(grid, route, { 'x-forwarded-for': ' 203.0.113.7 ' }), true, 'same normalized XFF value is the same proof')
  assert.equal(lookup(grid, route, { 'X-Forwarded-For': '198.51.100.9' }), false, 'a fresh XFF value is a new probe')
  const tag = negativeCacheVariantTag({ 'X-Forwarded-For': '203.0.113.7', 'Stripe-Signature': 't=1,v1=00' })
  assert.ok(tag.startsWith('|hv:x-forwarded-for=') && tag.includes(';stripe-signature='))
  assert.ok(!tag.includes('203.0.113.7') && !tag.includes('v1=00'), 'header values never enter the key in clear')
  assert.equal(negativeCacheVariantTag({ Accept: 'application/json' }), '')
})

test('ProxyGrid: webhook signature header variants never short-circuit on a prior unsigned / differently-signed denial', () => {
  const { grid, route } = gridWithRoute('/webhooks/events')
  observe(grid, route, 401)
  for (const name of ['Stripe-Signature', 'X-Hub-Signature-256', 'X-Hub-Signature', 'Svix-Signature', 'X-Webhook-Signature']) {
    assert.equal(lookup(grid, route, { [name]: 'sig-a' }), false, `${name} variant reaches the wire`)
    observe(grid, route, 401, { requestHeaders: { [name]: 'sig-a' } })
    assert.equal(lookup(grid, route, { [name]: 'sig-a' }), true, `${name} identical retry is cached`)
    assert.equal(lookup(grid, route, { [name]: 'sig-b' }), false, `${name} different value is a new probe`)
  }
})

test('ProxyGrid: 401/403/404 carrying RateLimit / X-RateLimit-* / Retry-After headers are never negative-cached (route stays open)', () => {
  for (const [header, status] of [['RateLimit-Remaining', 401], ['X-RateLimit-Remaining', 403], ['RateLimit', 404], ['Retry-After', 401]] as const) {
    const { grid, route } = gridWithRoute(`/api/limited-${status}`)
    observe(grid, route, status, { responseHeaders: { [header]: '3' } })
    assert.equal(lookup(grid, route), false, `${header} on ${status} not cached`)
    observe(grid, route, status)
    assert.equal(lookup(grid, route), false, 'a route that answered with rate-limit headers never short-circuits later')
  }
  const { grid, route } = gridWithRoute('/api/plain')
  observe(grid, route, 403, { responseHeaders: { 'Content-Type': 'application/json' } })
  assert.equal(lookup(grid, route), true, 'ordinary denial still cached')
})

// ---------------------------------------------------------------------------------------------------------------------
// 3. Asset triage: unmapped high-signal origin keeps a dedicated, pinned card
// ---------------------------------------------------------------------------------------------------------------------

test('asset-triage: high-signal lead on an unmapped origin gets its own pinned card (not card #0) despite 12 lead-heavy cards', () => {
  const app = 'https://app.example.test', hooks = 'https://hooks.example.test'
  const stems = ['widgets', 'gadgets', 'sprockets', 'gizmos', 'doohickeys', 'contraptions', 'trinkets', 'baubles', 'knickknacks', 'thingamajigs', 'whatsits', 'oddments']
  const routes: GridRoute[] = stems.flatMap(s => ['GET', 'POST'].map(method => ({
    routeKey: `${method} ${app}/api/${s}`, origin: app, method, pathTemplate: `/api/${s}`, authSchemes: [], isMutation: method === 'POST', isAuthInfra: false, authoritative: true,
  })))
  const hyps: CodeAuditHypothesis[] = stems.flatMap(s => Array.from({ length: 20 }, (_, i) => ({
    id: `llm_${s}_${i}`, origin: app, method: 'POST', pathTemplate: `/api/${s}`, priority: 80, summary: `llm lead ${s} ${i}`,
  })))
  // Route-less confirmed SCA x config lead (no grid route / category of its own) bound to an origin with no live routes.
  const strong: CodeAuditHypothesis = {
    id: 'det_sca_hooks', origin: hooks, file: 'services/relay/package.json', assetKey: 'identity_access', priority: 98, summary: 'confirmed config match on relay host', leadSignal: 'confirmed_config_match',
  }
  const assets = triageCrownJewelAssets({ routes, principals: [], codeAuditHypotheses: [...hyps, strong], maxAssets: 8 })
  assert.equal(assets.length, 8)
  const owner = assets.filter(a => (a.codeAuditHypotheses ?? []).some(h => h.id === strong.id))
  assert.equal(owner.length, 1)
  assert.deepEqual(owner[0]!.origins, [hooks], 'dedicated to the high-signal origin')
  assert.ok(owner[0]!.category.startsWith('domain_misc_'))
  assert.ok(!(assets[0]!.codeAuditHypotheses ?? []).some(h => h.id === strong.id) || assets[0] === owner[0], 'never dumped on the top card')
})

// ---------------------------------------------------------------------------------------------------------------------
// 4. Hypothesis selection fairness
// ---------------------------------------------------------------------------------------------------------------------

const dossier = (appId: string, i: number, priority: number, det = false): CodeGuidedHypothesis => ({
  id: `${appId}_${i}`, appId, summary: `${appId} lead ${i}`, priority, file: `apps/${appId}/src/f${i}.ts`, line: 1, routeOrAction: `POST /${appId}/r${i}`,
  evidenceSource: det ? 'sibling_diff' : 'llm_audit', ...(det ? { anomalyKind: 'missing_auth_vs_siblings' } : {}),
})

test('selection: one prolific app cannot starve six smaller apps (LLM fill capped at 30% of the total cap while others wait)', () => {
  const big = Array.from({ length: 60 }, (_, i) => dossier('big', i, 95))
  const small = ['a', 'b', 'c', 'd', 'e', 'f'].flatMap(app => [dossier(app, 0, 70), dossier(app, 1, 69)])
  const { hypotheses, perApp } = deduplicateAndSelectDossiers([...big, ...small], 20, true, 0)
  assert.equal(hypotheses.length, 20)
  for (const app of ['a', 'b', 'c', 'd', 'e', 'f']) assert.equal(perApp[app], 2, `${app} keeps both leads`)
  assert.equal(perApp.big, 8, 'big app holds its 30% share plus only true leftovers')
})

test('selection: deterministic reservation is fair too, and a lone app still absorbs leftovers', () => {
  const det = [...Array.from({ length: 20 }, (_, i) => dossier('big', i, 96, true)), ...[0, 1, 2].map(i => dossier('small', i, 90, true))]
  const { perApp } = deduplicateAndSelectDossiers(det, 10, true, det.length)
  assert.equal(perApp.small, 3, 'small app deterministic leads survive a 20-lead app')
  assert.equal(perApp.big, 7)
  const solo = selectWithPerKeyFloor([...Array.from({ length: 12 }, (_, i) => ({ k: 'x', i })), { k: 'y', i: 0 }], 10, v => v.k, { maxKeyShare: 0.3 })
  assert.equal(solo.length, 10, 'share cap never leaves slots empty')
  assert.equal(solo.filter(v => v.k === 'y').length, 1)
  const legacy = selectWithPerKeyFloor(Array.from({ length: 12 }, (_, i) => ({ k: i < 10 ? 'x' : 'y', i })), 5, v => v.k)
  assert.deepEqual(legacy.map(v => v.i), [0, 1, 2, 3, 10], 'no maxKeyShare -> unchanged floor + rank fill')
})

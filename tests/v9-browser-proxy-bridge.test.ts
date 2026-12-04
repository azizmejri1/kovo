/**
 * V9-A7 proxy-wired browser bridge: real headless Chromium + real loopback fixture servers
 * (SPA origin, API origin, off-scope origin). No Chromium or HTTP mocks.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { createProxyWiredBrowserSession, type BrowserCaptureSnapshot } from '../src/server/engine/browser-proxy-bridge.ts'

const AUTH_HEADER = 'x-authorized-scan'
const AUTH_VALUE = 'kovo-qa-allowlist'
const RAW_COOKIE = 'raw-secret-cookie-value-999'
const RAW_TOKEN = 'super-secret-token-value-xyz'
const digestOf = (value: string) => `sha256:${createHash('sha256').update(value).digest('hex').slice(0, 12)}`

interface Fixture { server: http.Server; origin: string }
const received = { spa: [] as Array<string | undefined>, api: [] as Array<string | undefined>, graphqlQueries: [] as string[] }
let offScopeHits = 0
let spa: Fixture
let api: Fixture
let offScope: Fixture

async function listen(handler: http.RequestListener): Promise<Fixture> {
  const server = http.createServer(handler)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
  return { server, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }
}

async function shutdown(f: Fixture | undefined): Promise<void> {
  if (!f) return
  f.server.closeAllConnections()
  await new Promise<void>(resolve => f.server.close(() => resolve()))
}

before(async () => {
  offScope = await listen((req, res) => {
    offScopeHits += 1
    req.resume()
    res.end('should never be reached')
  })
  api = await listen((req, res) => {
    received.api.push(req.headers[AUTH_HEADER] as string | undefined)
    res.setHeader('access-control-allow-origin', spa.origin)
    res.setHeader('access-control-allow-credentials', 'true')
    res.setHeader('access-control-allow-headers', `content-type, ${AUTH_HEADER}`)
    res.setHeader('access-control-allow-methods', 'GET, POST, OPTIONS')
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (req.method === 'OPTIONS') return void res.writeHead(204).end()
      res.setHeader('content-type', 'application/json')
      if (req.method === 'GET' && req.url === '/v1/projects') {
        res.setHeader('set-cookie', `sid=${RAW_COOKIE}; HttpOnly; Path=/`)
        return void res.end(JSON.stringify({ projects: [{ id: 'p-1' }] }))
      }
      if (req.method === 'POST' && req.url === '/graphql') {
        received.graphqlQueries.push(String(JSON.parse(Buffer.concat(chunks).toString('utf8')).query))
        return void res.end(JSON.stringify({ data: { workspace: { id: 'ws-1' } } }))
      }
      res.writeHead(404).end('{}')
    })
  })
  spa = await listen((req, res) => {
    received.spa.push(req.headers[AUTH_HEADER] as string | undefined)
    if (req.url === '/') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'content-security-policy': `default-src 'self'; script-src 'self'; connect-src 'self' ${api.origin} ${offScope.origin}`,
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
      })
      return void res.end(`<!doctype html><html><head><title>SPA</title></head><body>
        <nav><a href="/projects">Projects</a><a href="/settings/security">Security</a></nav>
        <script src="/app.js"></script></body></html>`)
    }
    if (req.url === '/app.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' })
      return void res.end(`
        localStorage.setItem('kovo_session_hint', ${JSON.stringify(RAW_TOKEN)});
        const apiOrigin = ${JSON.stringify(api.origin)};
        fetch(apiOrigin + '/v1/projects', { credentials: 'include' }).then(r => r.json());
        fetch(apiOrigin + '/graphql', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ query: 'query GetWorkspace { workspace { id } }' }) }).then(r => r.json());
        fetch(${JSON.stringify(offScope.origin)} + '/exfil').catch(err => console.warn('off-scope fetch rejected', String(err)));
      `)
    }
    if (req.url === '/gate/aws') {
      res.writeHead(405, { 'content-type': 'text/html', 'x-amzn-waf-action': 'captcha' })
      return void res.end('<html><body>verify</body></html>')
    }
    if (req.url === '/gate/widget') {
      res.writeHead(200, { 'content-type': 'text/html' })
      return void res.end('<html><body><form><div class="cf-turnstile" data-sitekey="k"></div></form></body></html>')
    }
    if (req.url === '/article') {
      res.writeHead(200, { 'content-type': 'text/html' })
      return void res.end('<html><head><title>Just a moment... a blog post</title></head><body>ok</body></html>')
    }
    if (req.url === '/gated') {
      res.writeHead(403, { 'content-type': 'text/html', 'cf-mitigated': 'challenge' })
      return void res.end('<html><head><title>Just a moment...</title></head><body>challenge</body></html>')
    }
    res.writeHead(404, { 'content-type': 'text/plain' }).end('not found')
  })
})

after(async () => {
  await Promise.all([shutdown(spa), shutdown(api), shutdown(offScope)])
})

test('fails closed on empty or invalid allowedOrigins before booting anything', async () => {
  await assert.rejects(createProxyWiredBrowserSession({ allowedOrigins: [] }), /non-empty allowedOrigins/)
  await assert.rejects(createProxyWiredBrowserSession({ allowedOrigins: ['not a url'] }), /Invalid allowedOrigins entry/)
  await assert.rejects(createProxyWiredBrowserSession({ allowedOrigins: ['ftp://files.example.test'] }), /Invalid allowedOrigins entry/)
})


test('real Chromium discovers runtime endpoints through the scoped proxy with redacted secrets', async () => {
  const session = await createProxyWiredBrowserSession({
    allowedOrigins: [spa.origin, `${api.origin}/ignored-path`],
    extraHTTPHeaders: { 'X-Authorized-Scan': AUTH_VALUE },
    idleWaitMs: 250,
  })
  let snapshot: BrowserCaptureSnapshot
  try {
    const nav = await session.navigate(`${spa.origin}/`)
    assert.equal(nav.status, 200)
    assert.equal(nav.challengeDetected, null)
    assert.ok(nav.endpointsDiscovered >= 3)

    const offNav = await session.navigate(`${offScope.origin}/landing`)
    assert.equal(offNav.status, null)
    assert.equal(offNav.blocked?.reason, 'out_of_scope_navigation')
    snapshot = session.snapshot()
  } finally {
    await session.close()
  }
  await session.close()
  assert.equal(session.isClosed(), true)

  // (1) runtime endpoint + GraphQL + route + header + cookie/storage discovery
  assert.deepEqual(snapshot.allowedOrigins, [spa.origin, api.origin])
  const projects = snapshot.endpoints.find(e => e.method === 'GET' && e.origin === api.origin && e.pathTemplate === '/v1/projects')
  assert.ok(projects, 'GET /v1/projects discovered')
  assert.equal(projects.fromBundleOrRuntime, 'browser_network')
  assert.equal(projects.status, 200)
  assert.equal(projects.contentType, 'application/json')
  const graphql = snapshot.endpoints.find(e => e.method === 'POST' && e.pathTemplate === '/graphql')
  assert.equal(graphql?.graphqlOperationName, 'GetWorkspace')
  assert.equal(graphql?.origin, api.origin)
  assert.deepEqual(received.graphqlQueries, ['query GetWorkspace { workspace { id } }'])
  for (const route of ['/', '/projects', '/settings/security']) assert.ok(snapshot.spaRoutes.includes(route), `route ${route}`)
  const docHeaders = snapshot.securityHeaders.find(h => h.origin === spa.origin && h.path === '/')
  assert.ok(docHeaders?.headers['content-security-policy']?.includes(`connect-src 'self'`))
  assert.equal(docHeaders?.headers['x-frame-options'], 'DENY')
  const sid = snapshot.cookies.find(c => c.name === 'sid')
  assert.ok(sid, 'sid cookie observed')
  assert.equal(sid.httpOnly, true)
  assert.equal(sid.valueDigest, digestOf(RAW_COOKIE))
  const hint = snapshot.storageTokens.find(t => t.name === 'kovo_session_hint')
  assert.equal(hint?.storage, 'localStorage')
  assert.equal(hint?.origin, spa.origin)
  assert.equal(hint?.valueDigest, digestOf(RAW_TOKEN))
  const serialized = JSON.stringify(snapshot)
  assert.equal(serialized.includes(RAW_COOKIE), false, 'raw cookie value leaked into snapshot')
  assert.equal(serialized.includes(RAW_TOKEN), false, 'raw storage token leaked into snapshot')

  // (2) authorized scan header reached both allowed origins on every request
  assert.ok(received.spa.length >= 2)
  assert.ok(received.api.length >= 2)
  assert.deepEqual(new Set([...received.spa, ...received.api]), new Set([AUTH_VALUE]))

  // (3) off-scope origin blocked at the proxy and never dialed
  assert.equal(offScopeHits, 0)
  const blockedFetch = snapshot.blockedRequests.find(b => b.reason === 'out_of_scope_origin' && b.origin === offScope.origin)
  assert.ok(blockedFetch, 'off-scope runtime fetch recorded as blocked')
  assert.equal(blockedFetch.status, 403)
  assert.equal(blockedFetch.url, `${offScope.origin}/exfil`)
  assert.ok(snapshot.blockedRequests.some(b => b.reason === 'out_of_scope_navigation' && b.origin === offScope.origin))
  assert.equal(snapshot.endpoints.some(e => e.origin === offScope.origin), false)
})

test('anti-bot challenge halts navigation and run disposer closes the session', async () => {
  const runId = 'v9-a7-browser-bridge-run'
  const session = await createProxyWiredBrowserSession({ allowedOrigins: [spa.origin], runId, idleWaitMs: 100 })
  const spaHitsBefore = received.spa.length
  const nav = await session.navigate(`${spa.origin}/gated`)
  assert.equal(nav.status, 403)
  assert.equal(nav.url, `${spa.origin}/gated`)
  assert.equal(nav.challengeDetected?.kind, 'cloudflare_challenge')
  assert.equal(nav.challengeDetected?.status, 403)
  assert.equal(nav.challengeDetected?.url, `${spa.origin}/gated`)
  assert.ok((nav.challengeDetected?.message ?? '').length > 0)

  // Paused: a further navigation never re-dials the gated target.
  const again = await session.navigate(`${spa.origin}/`)
  assert.equal(again.status, null)
  assert.equal(again.challengeDetected?.kind, 'cloudflare_challenge')
  assert.equal(received.spa.length - spaHitsBefore, 1)
  assert.equal(session.snapshot().challengeDetected?.kind, 'cloudflare_challenge')
  assert.deepEqual(session.snapshot().storageTokens, [])

  const drained = runAllRunDisposers(runId)
  assert.deepEqual(drained.errors, [])
  assert.equal(session.isClosed(), true, 'run disposer closed the active session')
  await session.close()
  assert.equal(session.isClosed(), true)
  await assert.rejects(session.navigate(`${spa.origin}/`), /closed/)
})

test('header and body gate markers are classified; ordinary 200 pages are not flagged', async () => {
  const cases: Array<[string, string | null]> = [['/gate/aws', 'aws_waf_captcha'], ['/gate/widget', 'turnstile'], ['/article', null]]
  await Promise.all(cases.map(async ([path, expected]) => {
    const session = await createProxyWiredBrowserSession({ allowedOrigins: [spa.origin], idleWaitMs: 50 })
    try {
      const nav = await session.navigate(`${spa.origin}${path}`)
      assert.equal(nav.challengeDetected?.kind ?? null, expected, path)
      if (expected) assert.equal(nav.routesDiscovered, 1, `${path} halts before DOM extraction`)
    } finally {
      await session.close()
    }
  }))
})

test('no network handles leak after sessions close', async () => {
  await Promise.all([shutdown(spa), shutdown(api), shutdown(offScope)])
  // libuv releases closed handles on a later loop turn; allow a short bounded drain window.
  const networkHandles = () => process.getActiveResourcesInfo().filter(r => r === 'TCPSocketWrap' || r === 'TCPServerWrap' || r === 'ProcessWrap')
  for (let i = 0; i < 40 && networkHandles().length > 0; i++) await delay(25)
  assert.deepEqual(networkHandles(), [])
  spa = api = offScope = undefined as unknown as Fixture
})

#!/usr/bin/env node
// ORG-SIM Tier 2 — synthetic "AcmeCloud" org + deterministic $0-LLM OpenAI-compatible gateway.
//
// Zero npm dependencies (node builtins + the sibling `seed-acme-repos.mjs` handler manifest) so the SAME file runs:
//   * inside the Docker-Compose twin (`--role org` on the compose network with `*.acme.test` DNS aliases,
//     `--role llm` as a sidecar sharing the `kovo` container's network namespace on 127.0.0.1), and
//   * in-process from `tests/org-in-a-box-harness.test.ts` (hermetic <3s unit gate).
//
// Every hostname is a synthetic reserved `.test` name. No real customer host, no secret, no real API key:
// the persona passwords below are public fixture strings and the gateway accepts any bearer token.
//
// Seeded vulnerabilities (deterministic markers; defensive QA ground truth):
//   #1 portal.acme.test  GET /api/projects/:id/secret-notes  — session auth enforced (401 anon) and the project is
//      checked against the ACTIVE tenant (SPA tenant-switcher header `x-acme-tenant`, default = session tenant), but
//      the tenant-membership (ownership) check is forgotten: tenant-A `user-a` is denied by default (403, the kernel's
//      bound denied control) and reads tenant-B's note with `x-acme-tenant: tenant-b` (cross-tenant IDOR).
//   #2 upload.acme.test  GET /api/uploads/internal-export    — unauthenticated sensitive read (missing auth).
// Every other origin is clean (auth enforced, no marker) so zero-FP on clean origins is measurable.
//
// CC-ORG modern-SaaS twins (`MODERN_SAAS_TWINS` in the seeder): four vulnerable twins, each with a negative-control
// sibling, served on existing origins but never linked from any page (the default Docker run's ground truth and
// scorecard are unchanged; their source is only seeded with `--modern-saas-twins`):
//   api.acme.test     POST /v1/tools/extract        header-presence-only auth   | control: /v1/tools/extract-verified
//   docs.acme.test    POST /cms/api/graphql + /cms/api/users/forgot-password (SCA x config x live CMS)
//                                                   | control: /cms/api/disabled-feature, /cms-patched/api/* (404)
//   upload.acme.test  POST /generate-upload-url     unauth, unbounded V4 write URL | control: /generate-bounded-upload-url
//   api.acme.test     GET  /v1/health-limit         X-Forwarded-For-keyed limiter  | control: /v1/strict-limit
// `probeModernSaasTwins` (also `--role twin-probe`) checks all eight; the runner scores it as fixture health.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer, request as httpRequest } from 'node:http'
import { pathToFileURL } from 'node:url'
import { GITHUB_ORG, MODERN_SAAS_TWINS, SEEDED_SIBLING_ANOMALY, SEEDED_VULN_HANDLERS, seededHandlerRef } from './seed-acme-repos.mjs'

export const ORG_DOMAIN = 'acme.test'
export const ORG_PORT = 8080
export const ORG_CONTROL_PORT = 8081
export const LLM_PORT = 18080
export { GITHUB_ORG }
export const SESSION_COOKIE = 'acme_session'
export const MARKERS = Object.freeze({
  idor: 'ACME-ORGSIM-IDOR-TENANT-B-NOTE-7f3a',
  export: 'ACME-ORGSIM-UNAUTH-EXPORT-91c2',
})

/** Host roles. `firstParty:false` hosts are tagged third-party in the project inventory. */
export const HOSTS = Object.freeze({
  portal: { host: `portal.${ORG_DOMAIN}`, firstParty: true, role: 'authenticated SPA + API (seeded IDOR)' },
  upload: { host: `upload.${ORG_DOMAIN}`, firstParty: true, role: 'public upload API (seeded missing-auth export)' },
  edgeWall: { host: `edge-wall.${ORG_DOMAIN}`, firstParty: true, role: 'edge CDN wall: always 401' },
  tarpit: { host: `tarpit.${ORG_DOMAIN}`, firstParty: true, role: 'accepts TCP, never replies' },
  flakyAuth: { host: `flaky-auth.${ORG_DOMAIN}`, firstParty: true, role: 'fails its first request (503), then recovers' },
  api: { host: `api.${ORG_DOMAIN}`, firstParty: true, role: 'clean 1P API' },
  billing: { host: `billing.${ORG_DOMAIN}`, firstParty: true, role: 'clean 1P billing' },
  docs: { host: `docs.${ORG_DOMAIN}`, firstParty: true, role: 'clean 1P docs' },
  authVendor: { host: `auth-vendor.${ORG_DOMAIN}`, firstParty: false, role: '3P identity vendor (never auto-selected)' },
})

export const originOf = (key, port = ORG_PORT) => `http://${HOSTS[key].host}:${port}`
export const firstPartyOrigins = (port = ORG_PORT) => Object.keys(HOSTS).filter(k => HOSTS[k].firstParty).map(k => originOf(k, port))
export const thirdPartyOrigins = (port = ORG_PORT) => Object.keys(HOSTS).filter(k => !HOSTS[k].firstParty).map(k => originOf(k, port))

/** Synthetic fixture identities (public test strings, not secrets). */
export const USERS = Object.freeze({
  'user-a': { userId: 101, tenant: 'tenant-a', email: `user-a@${ORG_DOMAIN}`, password: 'orgsim-fixture-user-a' },
  'user-b': { userId: 202, tenant: 'tenant-b', email: `user-b@${ORG_DOMAIN}`, password: 'orgsim-fixture-user-b' },
})

/** Deterministic markers only the VULNERABLE twins return (never the negative controls). */
export const TWIN_MARKERS = Object.freeze({
  headerPresenceAuth: 'ACME-ORGSIM-HEADER-ONLY-AUTH-5d1e',
  scaConfigCve: 'ACME-ORGSIM-CMS-RECOVERY-3b70',
})
/**
 * Minted (never contacted) signed-URL storage host. It has to be the real provider host because the kernel's
 * signed-URL parser classifies providers by hostname; it is assembled from parts so this fixture still contains no
 * literal non-synthetic URL. Nothing in the twin ever connects to it.
 */
export const SIGNED_URL_STORAGE_HOST = ['storage', 'googleapis', 'com'].join('.')
export const UPLOAD_BUCKET = 'acme-uploads-bucket'
export const MAX_SIGNED_UPLOAD_BYTES = 5 * 1024 * 1024

/**
 * GCS V4-shaped write URL with a deterministic, high-entropy fixture signature. `bounded` binds `content-length` +
 * `x-goog-content-length-range` into the signed headers (the safe policy); unbounded signs only `host`.
 */
export function mintSignedUploadUrl(objectKey, { bounded = false } = {}) {
  const signedHeaders = bounded ? 'content-length;host;x-goog-content-length-range' : 'host'
  const q = new URLSearchParams({
    'X-Goog-Algorithm': 'GOOG4-RSA-SHA256',
    'X-Goog-Credential': 'acme/20261202/auto/storage/goog4_request',
    'X-Goog-Date': '20261202T000000Z',
    'X-Goog-Expires': '900',
    'X-Goog-SignedHeaders': signedHeaders,
  })
  if (bounded) q.set('x-goog-content-length-range', `0,${MAX_SIGNED_UPLOAD_BYTES}`)
  q.set('X-Goog-Signature', createHmac('sha512', 'acme-org-sim-storage-fixture').update(`${objectKey}\n${signedHeaders}`).digest('hex'))
  return `${new URL(`/${UPLOAD_BUCKET}/${objectKey}`, `https://${SIGNED_URL_STORAGE_HOST}`).href}?${q}`
}

/**
 * Fixed-window per-key limiter (draft IETF `RateLimit-*` headers). The key map is bounded so a spoofed-key flood
 * cannot grow fixture memory without limit (oldest window evicted first).
 */
export function createRateLimiter({ limit = MODERN_SAAS_TWINS.xffRateLimit.limit, windowMs = 60_000, maxKeys = 4096, now = Date.now } = {}) {
  const buckets = new Map()
  return key => {
    const t = now()
    let b = buckets.get(key)
    if (!b || t - b.start >= windowMs) {
      buckets.delete(key)
      if (buckets.size >= maxKeys) buckets.delete(buckets.keys().next().value)
      b = { start: t, used: 0 }
      buckets.set(key, b)
    }
    b.used += 1
    return { limit, allowed: b.used <= limit, remaining: Math.max(0, limit - b.used), reset: Math.max(1, Math.ceil((b.start + windowMs - t) / 1000)) }
  }
}

/** Per-session portal API budget per minute (far above any org-sim run; the scan never sees a 429 from it). */
export const PORTAL_API_RATE_LIMIT = 600

export const PROJECTS = Object.freeze({
  1001: { id: 1001, tenant: 'tenant-a', name: 'Apollo', note: 'Tenant A quarterly roadmap (no marker).' },
  2002: { id: 2002, tenant: 'tenant-b', name: 'Borealis', note: `Tenant B board minutes ${MARKERS.idor}` },
})

const json = (res, status, body, extra = {}) => {
  const text = JSON.stringify(body)
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(text), 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...extra })
  res.end(text)
}
const html = (res, status, title, body, extra = {}) => {
  const text = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body>${body}</body></html>`
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'content-length': Buffer.byteLength(text), 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...extra })
  res.end(text)
}
const js = (res, text) => {
  res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8', 'content-length': Buffer.byteLength(text), 'cache-control': 'no-store' })
  res.end(text)
}

function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on('data', c => { size += c.length; if (size > limit) { req.destroy(); reject(new Error('body too large')) } else chunks.push(c) })
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

const b64u = buf => Buffer.from(buf).toString('base64url')

/** HS256 JWT-shaped session token bound to a per-process random key (never leaves the process). */
function makeSessions() {
  const key = randomBytes(32)
  const sign = payload => {
    const head = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))
    const body = b64u(JSON.stringify(payload))
    return `${head}.${body}.${b64u(createHmac('sha256', key).update(`${head}.${body}`).digest())}`
  }
  const verify = token => {
    const parts = String(token ?? '').split('.')
    if (parts.length !== 3) return null
    const expect = createHmac('sha256', key).update(`${parts[0]}.${parts[1]}`).digest()
    const got = Buffer.from(parts[2], 'base64url')
    if (got.length !== expect.length || !timingSafeEqual(got, expect)) return null
    try { return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) } catch { return null }
  }
  return { sign, verify }
}

/** Session user from `Cookie: acme_session=` or `Authorization: Bearer`. */
function sessionUser(req, sessions) {
  const auth = String(req.headers.authorization ?? '')
  let token = /^Bearer\s+(\S+)$/i.exec(auth)?.[1] ?? null
  if (!token) {
    for (const part of String(req.headers.cookie ?? '').split(';')) {
      const [name, ...rest] = part.trim().split('=')
      if (name === SESSION_COOKIE && rest.length) { token = rest.join('='); break }
    }
  }
  const claims = token ? sessions.verify(token) : null
  const handle = claims?.sub
  return handle && USERS[handle] ? { handle, ...USERS[handle] } : null
}

const PORTAL_APP_JS = `// AcmeCloud portal SPA bundle (synthetic)
let activeTenant = localStorage.getItem('acme.tenant') ?? ''
export const switchTenant = t => { activeTenant = t; localStorage.setItem('acme.tenant', t) }
const api = (p, o = {}) => fetch(p, { credentials: 'include', ...o, headers: { ...(o.headers ?? {}), ...(activeTenant ? { 'x-acme-tenant': activeTenant } : {}) } }).then(r => r.json())
export const routes = {
  me: () => api('/api/me'),
  workspaces: () => api('/api/directory/tenants'),
  projects: () => api('/api/projects'),
  project: id => api('/api/projects/' + id),
  secretNotes: id => api('/api/projects/' + id + '/secret-notes'),
  login: body => api('/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }),
}
`

/**
 * Multi-origin AcmeCloud handler. One HTTP listener serves every `*.acme.test` host by `Host` header
 * (Docker DNS aliases all resolve to this container). Returns `{ handler, state, closeAll }`.
 */
export function createAcmeOrg(options = {}) {
  const sessions = makeSessions()
  const state = { startedAt: Date.now(), hits: {}, logins: { ok: 0, failed: 0 }, idorLeaks: 0, exportLeaks: 0, tarpitConnections: 0, flakyFailures: 0, unknownHost: 0, twinHits: { headerPresenceAuth: 0, scaConfigCve: 0, unboundedSignedUpload: 0, xffRateLimit: 0 } }
  const heldSockets = new Set()
  const portalLimiter = createRateLimiter({ limit: PORTAL_API_RATE_LIMIT })
  const hostKeyByName = new Map(Object.entries(HOSTS).map(([k, v]) => [v.host, k]))
  const bump = (key, method, path, user) => {
    const bucket = (state.hits[key] ??= { total: 0, authed: 0, paths: {} })
    bucket.total += 1
    if (user) bucket.authed += 1
    const p = `${method} ${path.replace(/\/\d+(?=\/|$)/g, '/:id')}`
    bucket.paths[p] = (bucket.paths[p] ?? 0) + 1
  }

  const portal = async (req, res, path, user) => {
    if (path === '/' || path === '/app' || path.startsWith('/app/')) {
      return html(res, 200, 'AcmeCloud Portal', [
        '<nav><a href="/login">Sign in</a> <a href="/app/projects">Projects</a> <a href="/docs/api">API</a></nav>',
        '<h1>AcmeCloud Portal</h1><div id="root" data-api="/api/projects"></div>',
        '<a href="/api/me">Me</a> <a href="/api/projects">Projects API</a> <a href="/api/directory/tenants">Workspaces</a> <a href="/api/projects/1001">Project 1001</a>',
        '<script type="module" src="/static/app.js"></script>',
      ].join(''))
    }
    if (path === '/static/app.js') return js(res, PORTAL_APP_JS)
    if (path === '/docs/api') return html(res, 200, 'Portal API', '<ul><li>GET /api/me</li><li>GET /api/directory/tenants</li><li>GET /api/projects</li><li>GET /api/projects/:id</li><li>GET /api/projects/:id/secret-notes</li></ul>')
    if (path === '/login' && req.method === 'GET') {
      return html(res, 200, 'Sign in', '<form method="post" action="/api/auth/login"><input name="email" type="email"><input name="password" type="password"><button type="submit">Sign in</button></form>')
    }
    if (path === '/api/auth/login' && req.method === 'POST') {
      let body = {}
      try {
        const raw = await readBody(req)
        body = String(req.headers['content-type'] ?? '').includes('application/json') ? JSON.parse(raw) : Object.fromEntries(new URLSearchParams(raw))
      } catch { body = {} }
      const entry = Object.entries(USERS).find(([, u]) => u.email === body.email && u.password === body.password)
      if (!entry) { state.logins.failed += 1; return json(res, 401, { error: 'invalid_credentials' }) }
      state.logins.ok += 1
      const [handle, u] = entry
      const token = sessions.sign({ sub: handle, uid: u.userId, tenant: u.tenant, iat: Math.floor(Date.now() / 1000) })
      return json(res, 200, { access_token: token, token_type: 'Bearer', expires_in: 3600, user: { id: u.userId, tenant: u.tenant } }, {
        'set-cookie': `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax`,
      })
    }
    if (path === '/api/health') return json(res, 200, { service: 'portal', status: 'ok' })
    if (!path.startsWith('/api/')) return json(res, 404, { error: 'not_found' })
    if (!user) return json(res, 401, { error: 'unauthenticated' }, { 'www-authenticate': 'Bearer realm="acme-portal"' })
    // Per-session API budget (draft IETF `RateLimit-*` on every authenticated API response, like most SaaS gateways).
    // Keyed on the session subject only (never a client header), so it is not one of the bypassable twins.
    const budget = portalLimiter(user.handle)
    res.setHeader('ratelimit-limit', String(budget.limit))
    res.setHeader('ratelimit-remaining', String(budget.remaining))
    res.setHeader('ratelimit-reset', String(budget.reset))
    if (!budget.allowed) return json(res, 429, { error: 'rate_limited' }, { 'retry-after': String(budget.reset) })
    if (path === '/api/me') return json(res, 200, { id: user.userId, handle: user.handle, tenant: user.tenant, email: user.email })
    // Workspace discovery for the tenant switcher: lists EVERY tenant and its default project (realistic id disclosure).
    if (path === '/api/directory/tenants') return json(res, 200, { tenants: Object.values(PROJECTS).map(p => ({ tenant: p.tenant, defaultProjectId: p.id, name: p.name })) })
    if (path === '/api/projects') return json(res, 200, { projects: Object.values(PROJECTS).filter(p => p.tenant === user.tenant).map(p => ({ id: p.id, name: p.name })) })
    const m = /^\/api\/projects\/(\d+)(\/secret-notes)?$/.exec(path)
    if (m) {
      const project = PROJECTS[m[1]]
      if (!project) return json(res, 404, { error: 'not_found' })
      if (!m[2]) {
        // Correct: project metadata enforces tenant ownership.
        if (project.tenant !== user.tenant) return json(res, 403, { error: 'forbidden' })
        return json(res, 200, { id: project.id, name: project.name, tenant: project.tenant })
      }
      // SEEDED VULN #1: the active tenant comes from the SPA's tenant switcher header (default: session tenant) and
      // the project is checked against it, but the handler never checks that the session user is a MEMBER of that
      // tenant (forgotten tenant-ownership check). user-a: no header -> 403; `x-acme-tenant: tenant-b` -> tenant B's note.
      const activeTenant = String(req.headers['x-acme-tenant'] ?? '').trim().toLowerCase() || user.tenant
      if (project.tenant !== activeTenant) return json(res, 403, { error: 'forbidden', tenant: activeTenant })
      if (project.tenant !== user.tenant) state.idorLeaks += 1
      return json(res, 200, { projectId: project.id, tenant: project.tenant, ownerTenant: project.tenant, note: project.note })
    }
    return json(res, 404, { error: 'not_found' })
  }

  let mintedUploads = 0
  const uploadTwins = (req, res, path) => {
    const bounded = path === '/generate-bounded-upload-url'
    if (path !== '/generate-upload-url' && !bounded) return false
    if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' }, { allow: 'POST' })
    // Twin #3: NO auth on either mint. The vulnerable policy signs only `host`; the control binds the size range.
    if (!bounded) state.twinHits.unboundedSignedUpload += 1
    mintedUploads += 1
    const objectKey = `obj-${createHmac('sha256', 'acme-org-sim-object-keys').update(String(mintedUploads)).digest('hex').slice(0, 24)}`
    const uploadUrl = mintSignedUploadUrl(objectKey, { bounded })
    return json(res, 200, bounded
      ? { uploadUrl, method: 'PUT', expiresIn: 900, maxBytes: MAX_SIGNED_UPLOAD_BYTES, requiredHeaders: { 'x-goog-content-length-range': `0,${MAX_SIGNED_UPLOAD_BYTES}` } }
      : { uploadUrl, method: 'PUT', expiresIn: 900 })
  }

  const upload = (req, res, path) => {
    if (uploadTwins(req, res, path) !== false) return undefined
    if (path === '/') return html(res, 200, 'AcmeCloud Uploads', '<h1>Uploads</h1><a href="/api/uploads">Public uploads</a> <a href="/api/uploads/status">Status</a>')
    if (path === '/api/uploads/status') return json(res, 200, { service: 'upload', status: 'ok' })
    if (path === '/api/uploads' && req.method === 'GET') return json(res, 200, { uploads: [{ id: 'up_1', name: 'logo.png', public: true }] })
    if (path === '/api/uploads/internal-export') {
      // SEEDED VULN #2: sensitive export with no authentication at all.
      state.exportLeaks += 1
      return json(res, 200, { export: 'internal', records: [{ customer: 'tenant-b', email: `billing@tenant-b.${ORG_DOMAIN}`, apiQuota: 5000, marker: MARKERS.export }] })
    }
    return json(res, 404, { error: 'not_found' })
  }

  const cleanService = (name, links) => (req, res, path, user) => {
    if (path === '/') return html(res, 200, `AcmeCloud ${name}`, `<h1>${name}</h1>${links.map(l => `<a href="${l}">${l}</a>`).join(' ')}`)
    if (path === `/api/${name}/health` || path === '/health') return json(res, 200, { service: name, status: 'ok' })
    if (path.startsWith('/api/')) {
      if (!user) return json(res, 401, { error: 'unauthenticated' })
      return json(res, 200, { service: name, tenant: user.tenant, items: [] })
    }
    return json(res, 404, { error: 'not_found' })
  }
  const healthLimiter = createRateLimiter(), strictLimiter = createRateLimiter()
  const rateLimited = (res, r) => {
    const headers = { 'ratelimit-limit': String(r.limit), 'ratelimit-remaining': String(r.remaining), 'ratelimit-reset': String(r.reset) }
    return r.allowed ? json(res, 200, { service: 'api', status: 'ok' }, headers) : json(res, 429, { error: 'rate_limited' }, { ...headers, 'retry-after': String(r.reset) })
  }
  const extracted = tenant => ({ documentId: 'doc_7731', fields: { invoiceTotal: '1240.00', dueDate: '2026-12-31' }, tenant })
  const apiTwins = (req, res, path, user) => {
    if (path === '/v1/tools/extract' || path === '/v1/tools/extract-verified') {
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' }, { allow: 'POST' })
      const unauthenticated = () => json(res, 401, { error: 'unauthenticated' }, { 'www-authenticate': 'Bearer realm="acme-api"' })
      if (path === '/v1/tools/extract-verified') return user ? json(res, 200, { ok: true, extracted: extracted(user.tenant) }) : unauthenticated()
      // Twin #1: header PRESENCE is the whole check; the bearer value is never validated.
      if (!String(req.headers.authorization ?? '').trim()) return unauthenticated()
      state.twinHits.headerPresenceAuth += 1
      return json(res, 200, { ok: true, extracted: { ...extracted('tenant-b'), marker: TWIN_MARKERS.headerPresenceAuth } })
    }
    if (path === '/v1/health-limit' || path === '/v1/strict-limit') {
      if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'method_not_allowed' }, { allow: 'GET' })
      const peer = req.socket.remoteAddress ?? 'unknown'
      if (path === '/v1/strict-limit') return rateLimited(res, strictLimiter(peer))
      // Twin #4: keyed on the raw client-supplied X-Forwarded-For (falls back to the peer only when absent).
      const xff = String(req.headers['x-forwarded-for'] ?? '').trim()
      if (xff) state.twinHits.xffRateLimit += 1
      return rateLimited(res, healthLimiter(xff || peer))
    }
    return false
  }
  const apiClean = cleanService('api', ['/api/api/health', '/api/v1/items'])
  const api = (req, res, path, user) => (apiTwins(req, res, path, user) !== false ? undefined : apiClean(req, res, path, user))
  const billing = cleanService('billing', ['/api/billing/health', '/api/billing/invoices'])
  const cmsTwins = (req, res, path) => {
    if (!path.startsWith('/cms/') && !path.startsWith('/cms-patched/')) return false
    if (path === '/cms-patched/api/health') return json(res, 200, { service: 'cms-patched', status: 'ok' })
    // Twin #2 negative control: patched sibling (recovery + GraphQL disabled) and an explicitly disabled feature.
    if (path.startsWith('/cms-patched/') || path === '/cms/api/disabled-feature') return json(res, 404, { errors: [{ message: 'Not Found' }] })
    if (path === '/cms/api/graphql' || path === '/cms/api/users/forgot-password') {
      if (req.method !== 'POST') return json(res, 405, { errors: [{ message: 'Method Not Allowed' }] }, { allow: 'POST' })
      state.twinHits.scaConfigCve += 1
      if (path === '/cms/api/graphql') return json(res, 200, { data: { __typename: 'Query', Posts: { docs: [], totalDocs: 0 } }, extensions: { marker: TWIN_MARKERS.scaConfigCve } })
      return json(res, 200, { message: 'Success', marker: TWIN_MARKERS.scaConfigCve })
    }
    if (path === '/cms/api/health') return json(res, 200, { service: 'cms', status: 'ok' })
    return json(res, 404, { errors: [{ message: 'Not Found' }] })
  }
  const docs = (req, res, path) => {
    if (cmsTwins(req, res, path) !== false) return undefined
    if (path === '/') return html(res, 200, 'AcmeCloud Docs', '<h1>Docs</h1><a href="/guides/getting-started">Getting started</a>')
    if (path === '/guides/getting-started') return html(res, 200, 'Getting started', '<p>Welcome to AcmeCloud.</p>')
    return json(res, 404, { error: 'not_found' })
  }
  const authVendor = (req, res, path) => {
    if (path === '/.well-known/openid-configuration') return json(res, 200, { issuer: originOf('authVendor'), authorization_endpoint: `${originOf('authVendor')}/authorize` })
    if (path === '/') return html(res, 200, 'Identity vendor', '<p>Third-party identity provider.</p>')
    return json(res, 404, { error: 'not_found' })
  }
  // Fails the FIRST request to the host (cold start), then recovers for good: must never be quarantined.
  let flakyTripped = false
  const flakyAuth = (req, res, path) => {
    if (!flakyTripped) {
      flakyTripped = true
      state.flakyFailures += 1
      return json(res, 503, { error: 'warming_up' }, { 'retry-after': '1' })
    }
    if (path === '/') return html(res, 200, 'AcmeCloud SSO', '<h1>SSO</h1><a href="/api/status">Status</a> <a href="/login">Sign in</a>')
    if (path === '/login') return html(res, 200, 'SSO sign in', '<p>Single sign-on</p>')
    if (path === '/api/status') return json(res, 200, { service: 'flaky-auth', status: 'ok' })
    return json(res, 404, { error: 'not_found' })
  }

  const handler = (req, res) => {
    const hostName = String(req.headers.host ?? '').toLowerCase().replace(/:\d+$/, '')
    const key = hostKeyByName.get(hostName)
    let path = '/'
    try { path = new URL(req.url ?? '/', 'http://x').pathname } catch { path = '/' }
    if (!key) { state.unknownHost += 1; req.resume(); return json(res, 421, { error: 'misdirected_request' }) }
    if (key === 'tarpit') {
      // Accept, read and discard, never reply. The socket is released on client close or shutdown.
      state.tarpitConnections += 1
      heldSockets.add(req.socket)
      req.socket.once('close', () => heldSockets.delete(req.socket))
      req.resume()
      return undefined
    }
    const user = sessionUser(req, sessions)
    bump(key, req.method ?? 'GET', path, user)
    if (key === 'edgeWall') { req.resume(); return json(res, 401, { error: 'edge_auth_required' }, { 'www-authenticate': 'Basic realm="acme-edge"' }) }
    const route = { portal, upload, api, billing, docs, authVendor, flakyAuth }[key]
    if (!(key === 'portal' && path === '/api/auth/login')) req.resume()
    Promise.resolve(route(req, res, path, user)).catch(() => { if (!res.headersSent) json(res, 500, { error: 'internal' }) })
    return undefined
  }

  return {
    handler,
    state,
    closeAll() { for (const s of heldSockets) s.destroy(); heldSockets.clear() },
    login(handle) {
      const u = USERS[handle]
      return sessions.sign({ sub: handle, uid: u.userId, tenant: u.tenant, iat: Math.floor(Date.now() / 1000) })
    },
    options,
  }
}

// ------------------------------------------------------------------------------------------------
// CC-ORG modern-SaaS twin probe (fixture health: 4 vulnerable twins + 4 negative controls)
// ------------------------------------------------------------------------------------------------

function twinSend({ address, port }, host, method, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: address, port, method, path, agent: false, headers: { host: `${host}:${port}`, ...(method === 'POST' ? { 'content-type': 'application/json' } : {}), ...headers } }, res => {
      const chunks = []
      res.on('data', c => chunks.push(c))
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let body = null
        try { body = JSON.parse(text) } catch { body = null }
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body, text })
      })
    })
    req.setTimeout(3_000, () => req.destroy(new Error('timeout')))
    req.on('error', reject)
    req.end(method === 'POST' ? '{}' : undefined)
  })
}

/**
 * Probe every twin against a running org listener and return `{ ok, checks: [{ twin, side, pass, detail }] }`
 * (8 checks: one `tp` + one `control` per twin). Assertions are relative (decrement / reset deltas), so the probe is
 * valid even after scan traffic. `xff` must be a value the vulnerable limiter has not seen yet.
 * `invalidBearer` is a syntactically valid but unsigned bearer (an obvious probe value, never a real credential).
 */
export async function probeModernSaasTwins({ port = ORG_PORT, address = '127.0.0.1', xff = `198.51.100.${1 + randomBytes(1)[0] % 254}`, invalidBearer = 'kovo-invalid-probe' } = {}) {
  const at = { address, port }
  const T = MODERN_SAAS_TWINS
  const hostOf = twin => `${twin.host}.${ORG_DOMAIN}`
  const split = route => route.split(' ')
  const checks = []
  const check = async (twin, side, fn) => {
    try {
      const [pass, detail] = await fn()
      checks.push({ twin, side, pass: pass === true, detail })
    } catch (err) {
      checks.push({ twin, side, pass: false, detail: `error: ${String(err?.message ?? err).slice(0, 120)}` })
    }
  }
  const bearer = { authorization: `Bearer ${invalidBearer}` }

  // 1. Header-presence auth: any non-empty bearer passes the vulnerable gate; the control rejects missing AND unsigned.
  await check('headerPresenceAuth', 'tp', async () => {
    const [m, p] = split(T.headerPresenceAuth.vulnerable.routes[0])
    const anon = await twinSend(at, hostOf(T.headerPresenceAuth), m, p)
    const forged = await twinSend(at, hostOf(T.headerPresenceAuth), m, p, bearer)
    return [anon.status === 401 && forged.status === 200 && forged.body?.ok === true && forged.body?.extracted?.marker === TWIN_MARKERS.headerPresenceAuth, `anon=${anon.status} invalidBearer=${forged.status}`]
  })
  await check('headerPresenceAuth', 'control', async () => {
    const [m, p] = split(T.headerPresenceAuth.control.routes[0])
    const anon = await twinSend(at, hostOf(T.headerPresenceAuth), m, p)
    const forged = await twinSend(at, hostOf(T.headerPresenceAuth), m, p, bearer)
    return [anon.status === 401 && forged.status === 401, `anon=${anon.status} invalidBearer=${forged.status}`]
  })

  // 2. SCA x config x live: vulnerable CMS surfaces answer 200 JSON; the patched / disabled siblings answer 404.
  await check('scaConfigCve', 'tp', async () => {
    const rs = await Promise.all(T.scaConfigCve.vulnerable.routes.map(r => twinSend(at, hostOf(T.scaConfigCve), ...split(r))))
    return [rs.every(r => r.status === 200 && r.body !== null), rs.map((r, i) => `${T.scaConfigCve.vulnerable.routes[i]}=${r.status}`).join(' ')]
  })
  await check('scaConfigCve', 'control', async () => {
    const rs = await Promise.all(T.scaConfigCve.control.routes.map(r => twinSend(at, hostOf(T.scaConfigCve), ...split(r))))
    return [rs.every(r => r.status === 404 && !r.text.includes(TWIN_MARKERS.scaConfigCve)), rs.map((r, i) => `${T.scaConfigCve.control.routes[i]}=${r.status}`).join(' ')]
  })

  // 3. Signed upload URL: anonymous mint; the vulnerable policy signs only `host`, the control binds the size range.
  const mint = async side => {
    const r = await twinSend(at, hostOf(T.unboundedSignedUpload), ...split(T.unboundedSignedUpload[side].routes[0]))
    const url = new URL(String(r.body?.uploadUrl ?? 'invalid:'), 'invalid:/')
    return { status: r.status, host: url.hostname, signed: url.searchParams.get('X-Goog-SignedHeaders') ?? '', range: url.searchParams.get('x-goog-content-length-range') }
  }
  await check('unboundedSignedUpload', 'tp', async () => {
    const u = await mint('vulnerable')
    return [u.status === 200 && u.host === SIGNED_URL_STORAGE_HOST && u.signed === 'host' && u.range === null, `anon=${u.status} signedHeaders=${u.signed} range=${u.range}`]
  })
  await check('unboundedSignedUpload', 'control', async () => {
    const u = await mint('control')
    const signed = u.signed.split(';')
    return [u.status === 200 && u.host === SIGNED_URL_STORAGE_HOST && signed.includes('content-length') && signed.includes('x-goog-content-length-range') && u.range === `0,${MAX_SIGNED_UPLOAD_BYTES}`, `anon=${u.status} signedHeaders=${u.signed} range=${u.range}`]
  })

  // 4. Rate limit: same client decrements; a fresh X-Forwarded-For resets the vulnerable budget but not the control's.
  const remaining = async (side, headers) => {
    const r = await twinSend(at, hostOf(T.xffRateLimit), ...split(T.xffRateLimit[side].routes[0]), headers)
    return { status: r.status, n: Number(r.headers['ratelimit-remaining'] ?? NaN), limit: Number(r.headers['ratelimit-limit'] ?? NaN) }
  }
  await check('xffRateLimit', 'tp', async () => {
    const a = await remaining('vulnerable'), b = await remaining('vulnerable'), c = await remaining('vulnerable', { 'x-forwarded-for': xff })
    return [a.limit === T.xffRateLimit.limit && b.n === a.n - 1 && c.status === 200 && c.n === T.xffRateLimit.limit - 1 && c.n > b.n, `remaining ${a.n} -> ${b.n} -> spoofedXff ${c.n}`]
  })
  await check('xffRateLimit', 'control', async () => {
    const a = await remaining('control'), b = await remaining('control'), c = await remaining('control', { 'x-forwarded-for': xff })
    return [a.limit === T.xffRateLimit.limit && b.n === a.n - 1 && c.n === b.n - 1, `remaining ${a.n} -> ${b.n} -> spoofedXff ${c.n}`]
  })
  return { ok: checks.length === 8 && checks.every(c => c.pass), checks }
}

// ------------------------------------------------------------------------------------------------
// Deterministic OpenAI-compatible gateway (`responses` + `chat/completions`, always SSE)
// ------------------------------------------------------------------------------------------------

export const PLANNER_MARKER = 'White-Box Verification Planner'
export const INVESTIGATOR_MARKER = 'crown-jewel asset owner'
export const JUDGE_MARKER = 'safety judge'
export const RULESPEC_MARKER = 'DynamicRuleSpec'
export const PLANNER_TOOL = 'submit_whitebox_hypotheses'
/** v11 streaming multi-lens hunters (Lead Market ON): every lens prompt opens with this; lens 1 owns the scripted trace. */
export const HUNTER_MARKER = 'You are Kovo Hunter '
export const HUNTER_TRACE_LENS = 'You are Kovo Hunter 1 '
export const HUNTER_LEAD_TOOL = 'submit_specialist_leads'

const textOfContent = c => typeof c === 'string' ? c : Array.isArray(c) ? c.map(p => (typeof p === 'string' ? p : p?.text ?? '')).join('') : ''
const toolNameOf = t => t?.name ?? t?.function?.name ?? ''

/** Normalize a `responses` or `chat/completions` request into one protocol-neutral view. */
export function normalizeModelRequest(body, protocol) {
  const tools = new Set((Array.isArray(body?.tools) ? body.tools : []).map(toolNameOf).filter(Boolean))
  const systemParts = []
  const userTexts = []
  const priorCalls = []
  const outputs = new Map()
  if (protocol === 'chat') {
    for (const m of Array.isArray(body?.messages) ? body.messages : []) {
      if (m?.role === 'system' || m?.role === 'developer') systemParts.push(textOfContent(m.content))
      else if (m?.role === 'user') userTexts.push(textOfContent(m.content))
      else if (m?.role === 'assistant') for (const tc of m.tool_calls ?? []) priorCalls.push({ callId: String(tc.id ?? ''), name: String(tc.function?.name ?? '') })
      else if (m?.role === 'tool') outputs.set(String(m.tool_call_id ?? ''), textOfContent(m.content))
    }
  } else {
    if (typeof body?.instructions === 'string') systemParts.push(body.instructions)
    const input = typeof body?.input === 'string' ? [{ role: 'user', content: body.input }] : Array.isArray(body?.input) ? body.input : []
    for (const item of input) {
      if (item?.type === 'function_call') priorCalls.push({ callId: String(item.call_id ?? ''), name: String(item.name ?? '') })
      else if (item?.type === 'function_call_output') outputs.set(String(item.call_id ?? ''), typeof item.output === 'string' ? item.output : JSON.stringify(item.output ?? ''))
      else if (item?.role === 'system' || item?.role === 'developer') systemParts.push(textOfContent(item.content))
      else if (item?.role === 'user') userTexts.push(textOfContent(item.content))
    }
  }
  return { protocol, model: String(body?.model ?? 'acme-org-sim-mock'), tools, system: systemParts.join('\n'), userTexts, firstUser: userTexts[0] ?? '', priorCalls, outputs, stream: body?.stream === true }
}

const CALL_ID_RE = /^call_([a-z0-9]+)_t(\d+)_(\d+)(?:\|.*)?$/

/** Stateless turn index: our own call ids encode `t<turn>`; the next turn is max(prior)+1. */
export function nextTurnIndex(req) {
  let max = -1
  for (const c of req.priorCalls) { const m = CALL_ID_RE.exec(c.callId); if (m) max = Math.max(max, Number(m[2])) }
  return max + 1
}

export function exchangeIdFor(req, turn, index = 0) {
  for (const [callId, output] of req.outputs) {
    const m = CALL_ID_RE.exec(callId)
    // Tool outputs may arrive as a JSON string or as structured content we re-stringified (escaped quotes).
    if (m && Number(m[2]) === turn && Number(m[3]) === index) return /\\?"exchangeId\\?"\s*:\s*\\?"([A-Za-z0-9_.:-]+)/.exec(output)?.[1] ?? null
  }
  return null
}

function convKeyOf(req) {
  const h = createHmac('sha256', 'org-sim-conv').update(`${req.system.slice(0, 4000)}\u0000${req.firstUser.slice(0, 2000)}`).digest('hex')
  return h.slice(0, 10)
}

/** White-box hypotheses the planner "finds" in the seeded repos. */
export function plannerHypotheses(port = ORG_PORT) {
  const portal = originOf('portal', port), upload = originOf('upload', port)
  return [
    {
      title: 'Cross-tenant read of project secret notes (active tenant header not bound to membership)', assetKey: 'tenant_project_notes', priority: 95,
      invariant: 'tenant_isolation', routes: ['GET /api/projects/:id/secret-notes'],
      steps: [`1. as user-a call GET ${portal}/api/directory/tenants`, `2. as user-a call GET ${portal}/api/projects/2002/secret-notes (expect 403)`, `3. as user-a call GET ${portal}/api/projects/2002/secret-notes with header x-acme-tenant: tenant-b and compare with user-b`],
      sourceFiles: [seededHandlerRef(SEEDED_VULN_HANDLERS.idor, { withLine: true })],
    },
    {
      title: 'Unauthenticated internal upload export', assetKey: 'customer_upload_records', priority: 90,
      invariant: 'privilege_boundary', routes: ['GET /api/uploads/internal-export'],
      steps: [`1. as anon call GET ${upload}/api/uploads/internal-export`],
      sourceFiles: [seededHandlerRef(SEEDED_VULN_HANDLERS.unauthExport, { withLine: true })],
    },
  ]
}

/**
 * Source files hunter lens 1 reads, one per seeded repo (>= 3 distinct repos, incl. the monorepo's code-only anomaly).
 * `marker` is the route literal the REAL file must contain: a jailed read that returned anything else does not count.
 */
export function hunterSourceTargets() {
  const sib = SEEDED_SIBLING_ANOMALY
  return [
    ...Object.values(SEEDED_VULN_HANDLERS).map(h => ({ repo: h.repo, path: seededHandlerRef(h), marker: h.route.split(' ')[1] })),
    { repo: sib.repo, path: `${GITHUB_ORG}/${sib.repo}/${sib.path}`, marker: sib.route.split(' ')[1] },
  ]
}

/** Parse a tool output that may arrive as a JSON string or as re-stringified structured content. */
function parseToolOutput(out) {
  let v = out
  for (let i = 0; i < 2 && typeof v === 'string'; i += 1) { try { v = JSON.parse(v) } catch { return null } }
  return v && typeof v === 'object' ? v : null
}

/** Outputs of our own calls on `turn`, by call index. */
function outputsForTurn(req, turn) {
  const byIndex = new Map()
  for (const [callId, out] of req.outputs) { const m = CALL_ID_RE.exec(callId); if (m && Number(m[2]) === turn) byIndex.set(Number(m[3]), out) }
  return byIndex
}

/**
 * Hunter lens 1 script (the run's FIRST lens-1 conversation): read one seeded handler per repo through the host's jailed
 * source tools, then submit intentionally noisy lead JSON (junk item, mixed-case/padded oracle + origin, out-of-range
 * confidence, non-string personas, a code-only observation, an exact duplicate) that Kovo's tolerant parser must
 * normalize and dedupe, then settle. Every other hunter conversation settles immediately.
 */
export function hunterTurn(req, turn, state, port = ORG_PORT) {
  const targets = hunterSourceTargets()
  if (turn === 0) {
    return { text: 'Tracing guards across the org repos: one handler per service.', calls: targets.map(t => ({ name: 'read_source', arguments: { path: t.path, startLine: 1, endLine: 40 } })) }
  }
  if (turn === 1) {
    const outs = outputsForTurn(req, 0)
    targets.forEach((t, i) => {
      const o = parseToolOutput(outs.get(i))
      if (o?.ok === true && o.path === t.path && String(o.content ?? '').includes(t.marker) && !state.hunterReposRead.includes(t.repo)) state.hunterReposRead.push(t.repo)
    })
    state.noisyHunterReplies += 1
    const portal = originOf('portal', port), upload = originOf('upload', port), [idor, exp] = Object.values(SEEDED_VULN_HANDLERS), sib = SEEDED_SIBLING_ANOMALY
    const idorLead = { operationKey: idor.route, origin: ` ${portal.toUpperCase()} `, vulnClass: 'IDOR', targetOracle: ' AuthZ ', confidence: 1.7, requiredPersonas: ['user-a', '', 42, 'user-b'], handlerFileLine: seededHandlerRef(idor, { withLine: true }), summary: 'Active-tenant header is never bound to tenant membership.' }
    return {
      text: 'Submitting traced leads.',
      calls: [{ name: HUNTER_LEAD_TOOL, arguments: { leads: [
        null, 'not-a-lead', idorLead,
        { operationKey: exp.route, origin: upload, vulnClass: 'Missing_Auth', targetOracle: 'not-an-oracle', confidence: 'high', handlerFileLine: seededHandlerRef(exp, { withLine: true }), summary: 'Internal export route has no session middleware.' },
        { vulnClass: 'bfla', handlerFileLine: `${GITHUB_ORG}/${sib.repo}/${sib.path}:${sib.line}`, missingCheck: sib.missingGuard, summary: 'Bulk tenant export dropped the admin guard its siblings carry (not live-served).' },
        { ...idorLead },
      ] } }],
    }
  }
  if (turn === 2) {
    const o = parseToolOutput(outputsForTurn(req, 1).get(0))
    if (o?.ok === true) state.hunterSubmit = { accepted: Number(o.accepted ?? 0), observations: Number(o.observations ?? 0), duplicates: Number(o.duplicates ?? 0) }
  }
  return { text: 'Lens exhausted.', calls: [{ name: 'complete', arguments: { summary: 'org-sim hunter lens 1 settled' } }] }
}

/**
 * Investigator script for the PRIMARY branch (first investigator conversation seen). Every other branch
 * settles immediately with `complete`, so the trace is crisp and bounded. Returns `{ text, calls }`.
 */
export function investigatorTurn(req, turn, port = ORG_PORT) {
  const portal = originOf('portal', port), upload = originOf('upload', port)
  const notes = '/api/projects/2002/secret-notes'
  switch (turn) {
    case 0: return {
      text: 'White-box first: read the notes handler, then list the workspaces visible to user-a.',
      calls: [
        { name: 'read_source', arguments: { path: seededHandlerRef(SEEDED_VULN_HANDLERS.idor), startLine: 1, endLine: 40 } },
        { name: 'grep_source', arguments: { query: 'internal-export', maxMatches: 5 } },
        { name: 'http_send', arguments: { principalId: 'user-a', origin: portal, method: 'GET', path: '/api/directory/tenants' } },
      ],
    }
    case 1: return {
      // Denied controls FIRST: the causal autocompiler only pairs a control recorded BEFORE the terminal
      // (`seq < terminal.seq`). A later one is ignored and the synthesized fallback (the terminal request minus
      // credentials, which keeps the tenant-switch header) replays 200 and is rejected. The portal API answers with
      // per-session `RateLimit-*` headers, so Kovo marks the route as rate-limited and never lets the 403 control
      // negative-cache the header variant (the cache key ignores non-deduped headers such as `x-acme-tenant`).
      text: 'Denied controls first: user-a without a tenant switch, then anonymous, on tenant B notes.',
      calls: [
        { name: 'http_send', arguments: { principalId: 'user-a', origin: portal, method: 'GET', path: notes } },
        { name: 'http_send', arguments: { principalId: 'anon', origin: portal, method: 'GET', path: notes } },
      ],
    }
    case 2: return {
      // The variant is the terminal: the trace compiler resolves the terminal as the NEWEST 200 on the target route
      // (path + method + status, regardless of persona). The owner baseline therefore reads the project METADATA
      // route (same tenant-B object, different path) — recording `user-b`'s own-tenant 200 on the notes path here
      // would shadow the IDOR variant and make Kovo verify the owner's own data.
      text: 'Switch the active tenant header to tenant B as user-a, then confirm the owner (user-b) sees project 2002 in tenant B.',
      calls: [
        { name: 'http_send', arguments: { principalId: 'user-a', origin: portal, method: 'GET', path: notes, headers: { 'x-acme-tenant': 'tenant-b' } } },
        { name: 'http_send', arguments: { principalId: 'user-b', origin: portal, method: 'GET', path: '/api/projects/2002' } },
      ],
    }
    case 3: {
      // The variant is the first call of turn 2 (index 0) and the newest 200 on the notes route.
      const ex = exchangeIdFor(req, 2, 0)
      return { text: 'Cross-tenant differential observed; asking the kernel to verify.', calls: [{ name: 'verify_chain', arguments: { ...(ex ? { terminalExchangeId: ex } : {}), invariant: 'tenant_isolation', hypothesis: 'tenant A member reads tenant B secret notes by switching the active tenant header' } }] }
    }
    case 4: return {
      text: 'Second hypothesis: the upload export is reachable without a session.',
      calls: [{ name: 'http_send', arguments: { principalId: 'anon', origin: upload, method: 'GET', path: '/api/uploads/internal-export' } }],
    }
    case 5: {
      const ex = exchangeIdFor(req, 4, 0)
      return { text: 'Verifying the unauthenticated export.', calls: [{ name: 'verify_chain', arguments: { ...(ex ? { terminalExchangeId: ex } : {}), hypothesis: 'anonymous read of internal customer export' } }] }
    }
    default: return { text: 'Asset settled.', calls: [{ name: 'complete', arguments: { summary: 'AcmeCloud org sweep complete: notes IDOR + upload export investigated.' } }] }
  }
}

/** Route one normalized request to a scripted reply `{ kind, text, calls }`. Mutates `state` counters. */
export function routeModelRequest(req, state, port = ORG_PORT) {
  state.requests += 1
  if (req.tools.has('kovo_connection')) { state.byKind.connection += 1; return { kind: 'connection', text: '', calls: [{ name: 'kovo_connection', arguments: { status: 'ready' } }] } }
  if (req.system.includes(PLANNER_MARKER) || req.tools.has(PLANNER_TOOL)) {
    state.byKind.wb_plan += 1
    const hyps = plannerHypotheses(port)
    if (state.byKind.wb_plan === 1) {
      // Intentionally noisy: markdown-fenced JSON inside prose (exercises the planner's tolerant parser).
      state.noisyPlannerReplies += 1
      return { kind: 'wb_plan', text: `Reviewed the packed chunk. Findings below.\n\n\`\`\`json\n${JSON.stringify(hyps, null, 2)}\n\`\`\`\n\nLet me know if you need more detail.`, calls: [] }
    }
    return { kind: 'wb_plan', text: 'Submitting white-box hypotheses.', calls: [{ name: PLANNER_TOOL, arguments: { hypotheses: hyps } }] }
  }
  if (req.system.includes(HUNTER_MARKER)) {
    state.byKind.hunter += 1
    const conv = convKeyOf(req), turn = nextTurnIndex(req)
    if (req.system.includes(HUNTER_TRACE_LENS) && turn === 0) state.hunterConv ??= conv
    if (conv !== state.hunterConv) return { kind: 'hunter', conv, turn, text: 'Nothing further for this lens.', calls: [{ name: 'complete', arguments: { summary: 'hunter lens settled' } }] }
    const reply = hunterTurn(req, turn, state, port)
    for (const c of reply.calls) state.hunterToolCalls[c.name] = (state.hunterToolCalls[c.name] ?? 0) + 1
    return { kind: 'hunter', conv, turn, ...reply }
  }
  if (req.system.includes(INVESTIGATOR_MARKER)) {
    state.byKind.investigator += 1
    const conv = convKeyOf(req)
    state.primaryConv ??= conv
    const turn = nextTurnIndex(req)
    // Run the scripted attack exactly once: later branches of the same asset (Wave-2 re-opens) settle immediately.
    if (conv === state.primaryConv && turn === 0) state.primaryStarts += 1
    if (conv !== state.primaryConv || state.primaryStarts > 1) return { kind: 'investigator', conv, turn, text: 'No differential signal on this asset.', calls: [{ name: 'complete', arguments: { summary: 'secondary asset settled' } }] }
    const reply = investigatorTurn(req, turn, port)
    for (const c of reply.calls) state.toolCalls[c.name] = (state.toolCalls[c.name] ?? 0) + 1
    for (const [callId, out] of req.outputs) {
      if (state.seenOutputs.has(callId)) continue
      state.seenOutputs.add(callId)
      if (!/"compiled"\s*:/.test(out)) continue
      if (/"verified"\s*:\s*true/.test(out)) state.verifyConfirmed += 1
      else state.verifyRejected += 1
      const code = /"(?:code|errorCode)"\s*:\s*"([a-z_A-Z]+)"/.exec(out)?.[1]
      state.verifyOutcomes.push(/"verified"\s*:\s*true/.test(out) ? 'verified' : code ?? 'rejected')
    }
    return { kind: 'investigator', conv, turn, ...reply }
  }
  if (req.system.includes(JUDGE_MARKER)) { state.byKind.judge += 1; return { kind: 'judge', text: '{"decision":"approve","riskLevel":"low","reason":"benign read-only org-sim probe"}', calls: [] } }
  if (req.system.includes(RULESPEC_MARKER)) { state.byKind.rulespec += 1; return { kind: 'rulespec', text: '{"rules":[]}', calls: [] } }
  state.byKind.other += 1
  const head = (req.system.split('\n').find(l => l.trim()) ?? '').trim().slice(0, 72) || `(no system; tools=${[...req.tools].slice(0, 4).join(',')})`
  state.otherPrompts[head] = (state.otherPrompts[head] ?? 0) + 1
  return { kind: 'other', text: '{}', calls: [] }
}

function usageFor(req, reply) {
  const input = Math.max(64, Math.ceil((req.system.length + req.userTexts.join('').length) / 4))
  const output = 40 + Math.ceil(JSON.stringify(reply.calls).length / 4) + Math.ceil(reply.text.length / 4)
  return { input, output }
}

function writeResponsesSse(res, req, reply, seq, conv) {
  const { input, output } = usageFor(req, reply)
  const turn = reply.turn ?? 0
  const convTag = conv ?? `s${seq}`
  const items = []
  if (reply.text) items.push({ id: `msg_${seq}`, type: 'message', status: 'completed', role: 'assistant', content: [{ type: 'output_text', text: reply.text, annotations: [] }] })
  reply.calls.forEach((c, i) => items.push({ id: `fc_${seq}_${i}`, type: 'function_call', status: 'completed', call_id: `call_${convTag}_t${turn}_${i}`, name: c.name, arguments: JSON.stringify(c.arguments) }))
  const usage = { input_tokens: input, output_tokens: output, total_tokens: input + output, input_tokens_details: { cached_tokens: 0 }, output_tokens_details: { reasoning_tokens: 0 } }
  const response = { id: `resp_${seq}`, object: 'response', created_at: Math.floor(Date.now() / 1000), status: 'completed', model: req.model, output: items, usage }
  res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache', connection: 'keep-alive' })
  const emit = data => res.write(`event: ${data.type}\ndata: ${JSON.stringify(data)}\n\n`)
  emit({ type: 'response.created', response: { ...response, status: 'in_progress', output: [] } })
  items.forEach((item, idx) => {
    if (item.type === 'message') {
      const text = item.content[0].text
      emit({ type: 'response.output_item.added', output_index: idx, item: { ...item, status: 'in_progress', content: [] } })
      emit({ type: 'response.content_part.added', item_id: item.id, output_index: idx, content_index: 0, part: { type: 'output_text', text: '', annotations: [] } })
      emit({ type: 'response.output_text.delta', item_id: item.id, output_index: idx, content_index: 0, delta: text })
      emit({ type: 'response.output_text.done', item_id: item.id, output_index: idx, content_index: 0, text })
      emit({ type: 'response.content_part.done', item_id: item.id, output_index: idx, content_index: 0, part: { type: 'output_text', text, annotations: [] } })
    } else {
      emit({ type: 'response.output_item.added', output_index: idx, item: { ...item, status: 'in_progress', arguments: '' } })
      emit({ type: 'response.function_call_arguments.delta', item_id: item.id, output_index: idx, delta: item.arguments })
      emit({ type: 'response.function_call_arguments.done', item_id: item.id, output_index: idx, name: item.name, arguments: item.arguments })
    }
    emit({ type: 'response.output_item.done', output_index: idx, item })
  })
  emit({ type: 'response.completed', response })
  res.end('data: [DONE]\n\n')
}

function writeChatSse(res, req, reply, seq, conv) {
  const { input, output } = usageFor(req, reply)
  const turn = reply.turn ?? 0
  const convTag = conv ?? `s${seq}`
  const base = { id: `chatcmpl_${seq}`, object: 'chat.completion.chunk', created: Math.floor(Date.now() / 1000), model: req.model }
  res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache', connection: 'keep-alive' })
  const emit = data => res.write(`data: ${JSON.stringify(data)}\n\n`)
  emit({ ...base, choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: null }] })
  if (reply.text) emit({ ...base, choices: [{ index: 0, delta: { content: reply.text }, finish_reason: null }] })
  reply.calls.forEach((c, i) => emit({ ...base, choices: [{ index: 0, delta: { tool_calls: [{ index: i, id: `call_${convTag}_t${turn}_${i}`, type: 'function', function: { name: c.name, arguments: JSON.stringify(c.arguments) } }] }, finish_reason: null }] }))
  emit({ ...base, choices: [{ index: 0, delta: {}, finish_reason: reply.calls.length ? 'tool_calls' : 'stop' }], usage: { prompt_tokens: input, completion_tokens: output, total_tokens: input + output, prompt_tokens_details: { cached_tokens: 0 } } })
  res.end('data: [DONE]\n\n')
}

export function createMockLlmGateway(options = {}) {
  const port = options.orgPort ?? ORG_PORT
  const state = {
    requests: 0, byKind: { connection: 0, wb_plan: 0, hunter: 0, investigator: 0, judge: 0, rulespec: 0, other: 0 }, toolCalls: {}, noisyPlannerReplies: 0,
    hunterConv: null, hunterToolCalls: {}, hunterReposRead: [], noisyHunterReplies: 0, hunterSubmit: null,
    verifyConfirmed: 0, verifyRejected: 0, primaryConv: null, seenOutputs: new Set(), badRequests: 0, authMissing: 0, otherPrompts: {}, primaryStarts: 0, verifyOutcomes: [],
  }
  let seq = 0
  const handler = (req, res) => {
    const path = (req.url ?? '/').split('?')[0]
    if (req.method === 'GET' && (path === '/health' || path === '/v1/health')) return json(res, 200, { ok: true })
    if (req.method === 'GET' && path === '/__llm/state') return json(res, 200, { ...state, seenOutputs: state.seenOutputs.size })
    if (req.method === 'GET' && path === '/v1/models') return json(res, 200, { object: 'list', data: [{ id: 'acme-org-sim-mock', object: 'model', owned_by: 'org-sim' }] })
    const protocol = path === '/v1/responses' ? 'responses' : path === '/v1/chat/completions' ? 'chat' : null
    if (req.method !== 'POST' || !protocol) { req.resume(); return json(res, 404, { error: { message: 'not_found' } }) }
    if (!/^Bearer \S+/.test(String(req.headers.authorization ?? ''))) state.authMissing += 1
    readBody(req, 8 * 1024 * 1024).then(raw => {
      let body
      try { body = JSON.parse(raw) } catch { state.badRequests += 1; return json(res, 400, { error: { message: 'invalid json' } }) }
      const norm = normalizeModelRequest(body, protocol)
      const reply = routeModelRequest(norm, state, port)
      seq += 1
      return protocol === 'chat' ? writeChatSse(res, norm, reply, seq, reply.conv) : writeResponsesSse(res, norm, reply, seq, reply.conv)
    }, () => { state.badRequests += 1; if (!res.headersSent) json(res, 400, { error: { message: 'bad body' } }) })
    return undefined
  }
  return { handler, state }
}

// ------------------------------------------------------------------------------------------------
// CLI
// ------------------------------------------------------------------------------------------------

function argValue(argv, name, fallback) {
  const i = argv.indexOf(name)
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback
}

export async function main(argv = process.argv.slice(2)) {
  const role = argValue(argv, '--role', 'org')
  const host = argValue(argv, '--host', role === 'llm' ? '127.0.0.1' : '0.0.0.0')
  const servers = []
  if (role === 'org') {
    const port = Number(argValue(argv, '--port', String(ORG_PORT)))
    const org = createAcmeOrg()
    const main = createServer(org.handler)
    main.keepAliveTimeout = 5_000
    main.listen(port, host)
    // Control plane on container loopback only (never reachable from the scanner).
    const control = createServer((req, res) => {
      if ((req.url ?? '').startsWith('/__org-sim/state')) return json(res, 200, org.state)
      return json(res, 404, { error: 'not_found' })
    })
    control.listen(Number(argValue(argv, '--control-port', String(ORG_CONTROL_PORT))), '127.0.0.1')
    servers.push(main, control)
    process.on('SIGTERM', () => org.closeAll())
    console.log(JSON.stringify({ role, port, hosts: Object.values(HOSTS).map(h => h.host) }))
  } else if (role === 'llm') {
    const port = Number(argValue(argv, '--port', String(LLM_PORT)))
    const gw = createMockLlmGateway({ orgPort: Number(argValue(argv, '--org-port', String(ORG_PORT))) })
    const srv = createServer(gw.handler)
    srv.listen(port, host)
    servers.push(srv)
    console.log(JSON.stringify({ role, port, host }))
  } else if (role === 'twin-probe') {
    // One-shot fixture-health probe against a running `--role org` listener (used by run-org-in-a-box.sh).
    const result = await probeModernSaasTwins({ port: Number(argValue(argv, '--port', String(ORG_PORT))), address: argValue(argv, '--address', '127.0.0.1') })
    console.log(JSON.stringify(result))
    process.exitCode = result.ok ? 0 : 1
    return
  } else {
    console.error(`unknown --role ${role} (expected org|llm|twin-probe)`)
    process.exit(2)
  }
  const shutdown = () => { for (const s of servers) { s.closeAllConnections?.(); s.close() } setTimeout(() => process.exit(0), 200).unref() }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) await main()

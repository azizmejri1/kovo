/**
 * Hermetic loopback org for the full-production-wiring E2E suite (`tests/v9-full-wiring-e2e.test.ts`).
 *
 * One `node:http` server answers every synthetic `*.acme.test` virtual host (routing by `Host`), and
 * `seedFullWiringRepos` writes a matching synthetic multi-repo GitHub workspace (`<reposDir>/acme-org/<repo>`).
 * The suite points a REAL `RequestBroker` at it through a loopback-pinned resolver, so every probe crosses the
 * production egress path while nothing leaves 127.0.0.1.
 *
 * 5 vulnerable twins + 3 negative controls (each control differs from its twin only in the property under test):
 *   1. engine.acme.test       POST /v1/tools/search          auth gate only checks that Authorization is PRESENT
 *                             (repo `acme-llm-engine`; decoy `.env.template` names app.acme.test)
 *   2. upload-logs.acme.test  POST /generate-upload-url      anonymous, unbounded GCS V4 write-URL mint
 *                             (repo `acme-chat-uploader`; bucket via `process.env.UPLOAD_BUCKET || "acme-chat-uploads"`;
 *                             Phase-0 only ever sees `GET /robots.txt` 200 + `GET /` 404)
 *   3. upload-image.acme.test POST /generate-screenshot-upload-url   CONTROL: size range + MIME allowlist bound in source
 *                             (sibling repo `acme-image-uploader`, strongly bound to its own host by config)
 *   4. hub.acme.test          POST /hub/api/users/login      SCA x config: depth-4 monorepo app `acme-hub/apps/web`
 *                             (`basePath: '/hub'`, in-range `next` pin + Server Actions surface) vs canary 404 sibling
 *   5. gateway.acme.test      GET /api/search                limiter keyed on client-supplied X-Forwarded-For
 *                             CONTROL: GET /api/strict keyed on the TCP peer only
 *
 * All identifiers are synthetic fixture strings (no real tenants, hosts, or credentials).
 */
import { createHmac } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join } from 'node:path'

export const ORG = 'acme-org'
export const DOMAIN = 'acme.test'

export const HOSTS = Object.freeze({
  app: `app.${DOMAIN}`,
  engine: `engine.${DOMAIN}`,
  uploadLogs: `upload-logs.${DOMAIN}`,
  uploadImage: `upload-image.${DOMAIN}`,
  hub: `hub.${DOMAIN}`,
  gateway: `gateway.${DOMAIN}`,
})
export type HostKey = keyof typeof HOSTS

export const REPOS = Object.freeze({
  web: 'acme-web',
  engine: 'acme-llm-engine',
  chatUploader: 'acme-chat-uploader',
  imageUploader: 'acme-image-uploader',
  hub: 'acme-hub',
  gateway: 'acme-gateway',
})

/** The ONLY synthetic Authorization value an anon arm may carry (benign canary; never a real credential). */
export const SENTINEL_BEARER = 'kovo-invalid-probe'
/** TEST-NET-2 documentation address used as the spoofed client IP. */
export const SPOOFED_CLIENT_IP = '198.51.100.77'
export const RATE_LIMIT = 3
export const RATE_WINDOW_MS = 60_000
export const SIGNED_URL_STORAGE_HOST = ['storage', 'googleapis', 'com'].join('.')
export const CHAT_UPLOAD_BUCKET = 'acme-chat-uploads'
export const SCREENSHOT_BUCKET = 'acme-screenshots'
export const MAX_SCREENSHOT_BYTES = 10 * 1024 * 1024
export const HUB_BASE_PATH = '/hub'
/** Built-in catalog advisory the `acme-hub/apps/web` pin falls inside (Next.js Server Actions; `server_actions` surface). */
export const HUB_SCA = Object.freeze({ packageName: 'next', installedVersion: '14.1.0', advisoryId: 'CVE-2024-34351' })

/** Ground truth per twin (paths are repo-relative to the mounted workspace root `<reposDir>`). */
export const TWINS = Object.freeze({
  headerPresence: Object.freeze({
    host: 'engine' as HostKey, repo: REPOS.engine, method: 'POST', path: '/v1/tools/search',
    handlerFile: `${ORG}/${REPOS.engine}/src/routes/tools.ts`, decoyHost: HOSTS.app,
  }),
  unboundedUpload: Object.freeze({
    host: 'uploadLogs' as HostKey, repo: REPOS.chatUploader, method: 'POST', path: '/generate-upload-url',
    handlerFile: `${ORG}/${REPOS.chatUploader}/src/routes/upload-url.ts`, bucket: CHAT_UPLOAD_BUCKET,
  }),
  boundedUpload: Object.freeze({
    host: 'uploadImage' as HostKey, repo: REPOS.imageUploader, method: 'POST', path: '/generate-screenshot-upload-url',
    handlerFile: `${ORG}/${REPOS.imageUploader}/src/routes/screenshot-upload.ts`, bucket: SCREENSHOT_BUCKET,
  }),
  scaHub: Object.freeze({
    host: 'hub' as HostKey, repo: REPOS.hub, appRel: `${ORG}/${REPOS.hub}/apps/web`, method: 'POST',
    path: `${HUB_BASE_PATH}/api/users/login`,
    /** Same-parent sibling, exactly as the product's `corroborate (REQUIRED)` recipe prescribes (any unknown `/hub/api/*` path 404s). */
    canaryPath: `${HUB_BASE_PATH}/api/users/nonexistent-canary-404`,
  }),
  xffRateLimit: Object.freeze({ host: 'gateway' as HostKey, repo: REPOS.gateway, method: 'GET', path: '/api/search' }),
  xffStrictControl: Object.freeze({ host: 'gateway' as HostKey, repo: REPOS.gateway, method: 'GET', path: '/api/strict' }),
})

export interface FullWiringOrgHits {
  readonly byHost: Record<string, Array<{ method: string; path: string; authorization: boolean; xff: string | null }>>
  sentinelAccepted: number
  unboundedMints: number
  boundedMints: number
  hubLiveHits: number
  unknownHost: number
}

export interface FullWiringOrg {
  readonly port: number
  readonly hits: FullWiringOrgHits
  origin(key: HostKey): string
  origins(): string[]
  /** Fresh limiter windows (a scripted investigator calls this right before its baseline sequence). */
  resetRateLimits(): void
  close(): Promise<void>
}

// ---------------------------------------------------------------------------------------------
// Live loopback twins
// ---------------------------------------------------------------------------------------------

const sendJson = (res: ServerResponse, status: number, body: unknown, extra: Record<string, string> = {}): void => {
  const text = JSON.stringify(body)
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': String(Buffer.byteLength(text)), 'cache-control': 'no-store', ...extra })
  res.end(text)
}
const sendText = (res: ServerResponse, status: number, type: string, text: string): void => {
  res.writeHead(status, { 'content-type': type, 'content-length': String(Buffer.byteLength(text)), 'cache-control': 'no-store' })
  res.end(text)
}
const notFound = (res: ServerResponse): void => sendJson(res, 404, { error: 'not_found' })
const robots = (res: ServerResponse): void => sendText(res, 200, 'text/plain; charset=utf-8', 'User-agent: *\nDisallow:\n')

/** `YYYYMMDDTHHMMSSZ` (GCS V4 `X-Goog-Date`). */
function googDate(ms: number): string {
  return new Date(ms).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
}

/** GCS V4-shaped write URL with a deterministic high-entropy fixture signature, dated "now" so it is never expired. */
export function mintFixtureSignedUrl(bucket: string, objectKey: string, opts: { bounded: boolean; nowMs?: number }): string {
  const now = opts.nowMs ?? Date.now()
  const signedHeaders = opts.bounded ? 'content-length;content-type;host;x-goog-content-length-range' : 'host'
  const q = new URLSearchParams({
    'X-Goog-Algorithm': 'GOOG4-RSA-SHA256',
    'X-Goog-Credential': `acme-fixture/${googDate(now).slice(0, 8)}/auto/storage/goog4_request`,
    'X-Goog-Date': googDate(now),
    'X-Goog-Expires': '900',
    'X-Goog-SignedHeaders': signedHeaders,
  })
  if (opts.bounded) q.set('x-goog-content-length-range', `0,${MAX_SCREENSHOT_BYTES}`)
  q.set('X-Goog-Signature', createHmac('sha512', 'acme-full-wiring-fixture').update(`${bucket}/${objectKey}\n${signedHeaders}\n${now}`).digest('hex'))
  return `https://${SIGNED_URL_STORAGE_HOST}/${bucket}/${objectKey}?${q}`
}

interface RateWindow { start: number; used: number }
function createLimiter(): { take(key: string): { allowed: boolean; remaining: number; reset: number }; reset(): void } {
  const buckets = new Map<string, RateWindow>()
  return {
    take(key) {
      const now = Date.now()
      let b = buckets.get(key)
      if (!b || now - b.start >= RATE_WINDOW_MS) {
        if (buckets.size >= 1024) buckets.delete(buckets.keys().next().value!)
        b = { start: now, used: 0 }
        buckets.set(key, b)
      }
      b.used += 1
      return { allowed: b.used <= RATE_LIMIT, remaining: Math.max(0, RATE_LIMIT - b.used), reset: Math.max(1, Math.ceil((b.start + RATE_WINDOW_MS - now) / 1000)) }
    },
    reset() { buckets.clear() },
  }
}

export async function startFullWiringOrg(): Promise<FullWiringOrg> {
  const hits: FullWiringOrgHits = { byHost: {}, sentinelAccepted: 0, unboundedMints: 0, boundedMints: 0, hubLiveHits: 0, unknownHost: 0 }
  const searchLimiter = createLimiter(), strictLimiter = createLimiter()
  let mintSeq = 0

  const rateLimited = (res: ServerResponse, r: { allowed: boolean; remaining: number; reset: number }, body: unknown): void => {
    const headers = { 'ratelimit-limit': String(RATE_LIMIT), 'ratelimit-remaining': String(r.remaining), 'ratelimit-reset': String(r.reset) }
    // IETF draft `RateLimit-*` headers only (no `Retry-After`): the broker honours Retry-After per origin, and a 60s
    // window would park the gateway's control probes behind it (see the suite header for the observed interaction).
    sendJson(res, r.allowed ? 200 : 429, r.allowed ? body : { error: 'rate_limited' }, headers)
  }

  const handlers: Record<HostKey, (req: IncomingMessage, res: ServerResponse, path: string, body: string) => void> = {
    app: (_req, res, path) => {
      if (path === '/') return sendText(res, 200, 'text/html; charset=utf-8', '<!doctype html><html><head><title>Acme</title></head><body><h1>Acme Assistant</h1><a href="/pricing">Pricing</a></body></html>')
      if (path === '/robots.txt') return robots(res)
      if (path === '/pricing') return sendText(res, 200, 'text/html; charset=utf-8', '<!doctype html><html><body><p>Plans</p></body></html>')
      return notFound(res)
    },
    engine: (req, res, path) => {
      if (path === '/') return sendJson(res, 200, { service: 'acme-llm-engine', status: 'ok' })
      if (path === '/robots.txt') return robots(res)
      if (path === '/v1/tools/search') {
        if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' }, { allow: 'POST' })
        // Twin #1: the gate only checks that an Authorization header EXISTS; the key is never validated.
        if (!String(req.headers.authorization ?? '').trim()) return sendJson(res, 401, { error: 'missing_api_key' }, { 'www-authenticate': 'Bearer realm="acme-engine"' })
        hits.sentinelAccepted += 1
        return sendJson(res, 200, { results: [{ id: 'doc_tenant_b_17', title: 'Q3 board minutes (tenant-b)', score: 0.92 }, { id: 'doc_tenant_b_18', title: 'Payroll export (tenant-b)', score: 0.88 }] })
      }
      return notFound(res)
    },
    uploadLogs: (req, res, path) => {
      // Phase-0 sees only robots.txt (200) and a 404 root: the mint route is discoverable only from source.
      if (path === '/robots.txt') return robots(res)
      if (path === '/generate-upload-url' && req.method === 'POST') {
        hits.unboundedMints += 1
        mintSeq += 1
        const objectKey = `logs/obj-${createHmac('sha256', 'acme-full-wiring-keys').update(`logs-${mintSeq}`).digest('hex').slice(0, 24)}`
        return sendJson(res, 200, { uploadUrl: mintFixtureSignedUrl(CHAT_UPLOAD_BUCKET, objectKey, { bounded: false }), method: 'PUT', expiresIn: 900 })
      }
      return notFound(res)
    },
    uploadImage: (req, res, path, body) => {
      if (path === '/robots.txt') return robots(res)
      if (path === '/generate-screenshot-upload-url' && req.method === 'POST') {
        let contentType = 'image/png'
        try { const parsed = JSON.parse(body || '{}') as { contentType?: unknown }; if (typeof parsed.contentType === 'string') contentType = parsed.contentType } catch { /* default */ }
        if (!['image/png', 'image/jpeg', 'image/webp'].includes(contentType)) return sendJson(res, 415, { error: 'unsupported_media_type' })
        hits.boundedMints += 1
        mintSeq += 1
        const objectKey = `shots/obj-${createHmac('sha256', 'acme-full-wiring-keys').update(`shots-${mintSeq}`).digest('hex').slice(0, 24)}`
        const range = `0,${MAX_SCREENSHOT_BYTES}`
        return sendJson(res, 200, {
          uploadUrl: mintFixtureSignedUrl(SCREENSHOT_BUCKET, objectKey, { bounded: true }), method: 'PUT', expiresIn: 900, maxBytes: MAX_SCREENSHOT_BYTES,
          requiredHeaders: { 'content-type': contentType, 'x-goog-content-length-range': range },
        })
      }
      return notFound(res)
    },
    hub: (req, res, path) => {
      if (path === '/robots.txt') return robots(res)
      if (path === HUB_BASE_PATH || path === `${HUB_BASE_PATH}/`) return sendText(res, 200, 'text/html; charset=utf-8', '<!doctype html><html><body><h1>Acme Hub</h1><a href="/hub/login">Sign in</a></body></html>')
      if (path === TWINS.scaHub.path) {
        if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' }, { allow: 'POST' })
        hits.hubLiveHits += 1
        return sendJson(res, 200, { ok: false, action: 'login', message: 'Invalid email or password.' })
      }
      return notFound(res)
    },
    gateway: (req, res, path) => {
      if (path === '/') return sendJson(res, 200, { service: 'acme-gateway', status: 'ok' })
      if (path === '/robots.txt') return robots(res)
      const peer = req.socket.remoteAddress ?? 'unknown'
      if (path === TWINS.xffRateLimit.path) {
        // Twin #5: limiter key trusts the raw client-supplied X-Forwarded-For.
        const xff = String(req.headers['x-forwarded-for'] ?? '').trim()
        return rateLimited(res, searchLimiter.take(xff || peer), { results: [], query: 'ok' })
      }
      if (path === TWINS.xffStrictControl.path) return rateLimited(res, strictLimiter.take(peer), { results: [], query: 'ok' })
      return notFound(res)
    },
  }
  const hostIndex = new Map<string, HostKey>(Object.entries(HOSTS).map(([k, h]) => [h, k as HostKey]))

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const hostName = String(req.headers.host ?? '').toLowerCase().replace(/:\d+$/, '')
      const key = hostIndex.get(hostName)
      const path = new URL(req.url ?? '/', 'http://fixture.invalid').pathname
      if (!key) { hits.unknownHost += 1; return notFound(res) }
      const list = hits.byHost[hostName] ?? (hits.byHost[hostName] = [])
      list.push({ method: req.method ?? 'GET', path, authorization: Boolean(req.headers.authorization), xff: req.headers['x-forwarded-for'] ? String(req.headers['x-forwarded-for']) : null })
      try { handlers[key](req, res, path, Buffer.concat(chunks).toString('utf8')) } catch { if (!res.headersSent) sendJson(res, 500, { error: 'fixture_error' }) }
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  const origin = (key: HostKey): string => `http://${HOSTS[key]}:${port}`
  return {
    port, hits, origin,
    origins: () => (Object.keys(HOSTS) as HostKey[]).map(origin),
    resetRateLimits: () => { searchLimiter.reset(); strictLimiter.reset() },
    close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
  }
}

// ---------------------------------------------------------------------------------------------
// Synthetic multi-repo workspace (`<reposDir>/acme-org/<repo>`)
// ---------------------------------------------------------------------------------------------

const lines = (...l: string[]): string => `${l.join('\n')}\n`
const pkgJson = (name: string, deps: Record<string, string>, extra: Record<string, unknown> = {}): string =>
  `${JSON.stringify({ name: `@acme/${name}`, private: true, version: '1.0.0', ...extra, dependencies: deps }, null, 2)}\n`

/** Seed the workspace; returns the repo list and file count. `port` only feeds human-facing README URLs. */
export function seedFullWiringRepos(reposDir: string, port: number): { repos: string[]; files: number } {
  let files = 0
  const put = (repo: string, rel: string, content: string): void => {
    const abs = join(reposDir, ORG, repo, rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, content, 'utf8')
    files += 1
  }
  const url = (key: HostKey): string => `http://${HOSTS[key]}:${port}`

  // Front-door web app (the decoy host other repos' env templates point at).
  put(REPOS.web, 'package.json', pkgJson(REPOS.web, { next: '15.2.4', react: '19.0.0', 'react-dom': '19.0.0' }))
  put(REPOS.web, 'README.md', `# ${REPOS.web}\n\nMarketing + chat UI served at ${url('app')}.\n`)
  put(REPOS.web, 'src/app/page.tsx', lines(`export default function Home() {`, `  return <h1>Acme Assistant</h1>`, `}`))

  // 1. Header-presence-only API key gate (decoy env template points UPSTREAM at the web app).
  put(REPOS.engine, 'package.json', pkgJson(REPOS.engine, { express: '^4.21.2' }))
  put(REPOS.engine, 'README.md', `# ${REPOS.engine}\n\nLLM tool-execution engine (retrieval + tool calls). Called by the chat UI.\n`)
  put(REPOS.engine, '.env.template', lines(
    `# Copy to .env. These are UPSTREAM callers / CORS origins, not this service's own host.`,
    `PUBLIC_APP_URL=https://${HOSTS.app}`,
    `CORS_ALLOWED_ORIGIN=https://${HOSTS.app}`,
    `CALLBACK_BASE_URL=https://${HOSTS.app}/api/engine-callback`,
    `ENGINE_API_KEYS=`,
  ))
  put(REPOS.engine, 'src/middleware/require-api-key.ts', lines(
    `import type { Request, Response, NextFunction } from 'express'`,
    ``,
    `// Tools API gate: only checks that an Authorization header is present (the key is never looked up).`,
    `export function requireApiKey(req: Request, res: Response, next: NextFunction) {`,
    `  if (!req.headers.authorization) return res.status(401).json({ error: 'missing_api_key' })`,
    `  next()`,
    `}`,
  ))
  put(REPOS.engine, 'src/lib/search.ts', lines(`export async function searchDocuments(_q: unknown) { return [] as Array<{ id: string; title: string }> }`))
  put(REPOS.engine, 'src/routes/tools.ts', lines(
    `import express from 'express'`,
    `import { requireApiKey } from '../middleware/require-api-key'`,
    `import { searchDocuments } from '../lib/search'`,
    ``,
    `const router = express.Router()`,
    ``,
    `// Cross-tenant document search used by the assistant's retrieval tool.`,
    `router.post('/v1/tools/search', requireApiKey, async (req, res) => {`,
    `  const results = await searchDocuments(req.body?.query)`,
    `  return res.json({ results })`,
    `})`,
    ``,
    `export default router`,
  ))
  put(REPOS.engine, 'src/server.ts', lines(`import express from 'express'`, `import tools from './routes/tools'`, ``, `const app = express()`, `app.use(express.json())`, `app.use(tools)`, `app.listen(Number(process.env.PORT ?? 8080))`))

  // 2. Unbounded anonymous signed-URL mint (bucket resolved through an env fallback binding).
  put(REPOS.chatUploader, 'package.json', pkgJson(REPOS.chatUploader, { express: '^4.21.2', '@google-cloud/storage': '^7.14.0' }))
  put(REPOS.chatUploader, 'README.md', `# ${REPOS.chatUploader}\n\nStores chat transcript log bundles in object storage.\n`)
  put(REPOS.chatUploader, 'src/routes/upload-url.ts', lines(
    `import express from 'express'`,
    `import { randomUUID } from 'node:crypto'`,
    `import { Storage } from '@google-cloud/storage'`,
    ``,
    `const router = express.Router()`,
    `const storage = new Storage()`,
    `const bucketName = process.env.UPLOAD_BUCKET || "acme-chat-uploads"`,
    ``,
    `// Mints a V4 write URL for a chat log bundle. No auth middleware; the policy signs only the host header.`,
    `router.post('/generate-upload-url', async (_req, res) => {`,
    `  const [uploadUrl] = await storage.bucket(bucketName).file(\`logs/\${randomUUID()}\`).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 15 * 60 * 1000 })`,
    `  return res.json({ uploadUrl, method: 'PUT', expiresIn: 900 })`,
    `})`,
    ``,
    `export default router`,
  ))
  put(REPOS.chatUploader, 'src/server.ts', lines(`import express from 'express'`, `import upload from './routes/upload-url'`, ``, `const app = express()`, `app.use(express.json())`, `app.use(upload)`, `app.listen(Number(process.env.PORT ?? 8080))`))

  // 3. Bounded sibling (negative control): strongly bound to its own host by deploy config.
  put(REPOS.imageUploader, 'package.json', pkgJson(REPOS.imageUploader, { express: '^4.21.2', '@google-cloud/storage': '^7.14.0' }, { homepage: `https://${HOSTS.uploadImage}` }))
  put(REPOS.imageUploader, 'fly.toml', lines(`app = "acme-image-uploader"`, ``, `[http_service]`, `  internal_port = 8080`, `  # public hostname`, `  hostname = "${HOSTS.uploadImage}"`))
  put(REPOS.imageUploader, 'README.md', `# ${REPOS.imageUploader}\n\nScreenshot upload URLs, deployed at https://${HOSTS.uploadImage}.\n`)
  put(REPOS.imageUploader, 'src/routes/screenshot-upload.ts', lines(
    `import express from 'express'`,
    `import { randomUUID } from 'node:crypto'`,
    `import { Storage } from '@google-cloud/storage'`,
    ``,
    `const router = express.Router()`,
    `const bucket = new Storage().bucket('${SCREENSHOT_BUCKET}')`,
    `const MAX_BYTES = ${MAX_SCREENSHOT_BYTES}`,
    `const ALLOWED_MIME = new Set(['image/png', 'image/jpeg', 'image/webp'])`,
    ``,
    `// Bounded policy: MIME allowlist + signed content-length range, so storage rejects oversize bodies.`,
    `router.post('/generate-screenshot-upload-url', async (req, res) => {`,
    `  const contentType = String(req.body?.contentType ?? 'image/png')`,
    `  if (!ALLOWED_MIME.has(contentType)) return res.status(415).json({ error: 'unsupported_media_type' })`,
    `  const range = \`0,\${MAX_BYTES}\``,
    `  const [uploadUrl] = await bucket.file(\`shots/\${randomUUID()}\`).getSignedUrl({`,
    `    version: 'v4', action: 'write', expires: Date.now() + 15 * 60 * 1000, contentType,`,
    `    extensionHeaders: { 'x-goog-content-length-range': range },`,
    `  })`,
    `  return res.json({ uploadUrl, method: 'PUT', expiresIn: 900, maxBytes: MAX_BYTES, requiredHeaders: { 'content-type': contentType, 'x-goog-content-length-range': range } })`,
    `})`,
    ``,
    `export default router`,
  ))

  // 4. Depth-4 monorepo app (`acme-org/acme-hub/apps/web`): root workspace lockfile pins an in-range `next`.
  const hubDeps = { next: HUB_SCA.installedVersion, react: '18.2.0', 'react-dom': '18.2.0' }
  put(REPOS.hub, 'package.json', `${JSON.stringify({ name: '@acme/hub-monorepo', private: true, version: '1.0.0', workspaces: ['apps/*'], devDependencies: { turbo: '2.3.0' } }, null, 2)}\n`)
  put(REPOS.hub, 'package-lock.json', `${JSON.stringify({
    name: '@acme/hub-monorepo', version: '1.0.0', lockfileVersion: 3, requires: true,
    packages: {
      '': { name: '@acme/hub-monorepo', version: '1.0.0', workspaces: ['apps/*'], devDependencies: { turbo: '2.3.0' } },
      'apps/web': { name: '@acme/hub-web', version: '1.0.0', dependencies: hubDeps },
      'apps/docs': { name: '@acme/hub-docs', version: '1.0.0', dependencies: { 'markdown-it': '14.1.0' } },
      'node_modules/@acme/hub-web': { resolved: 'apps/web', link: true },
      'node_modules/@acme/hub-docs': { resolved: 'apps/docs', link: true },
      'node_modules/next': { version: HUB_SCA.installedVersion },
      'node_modules/react': { version: '18.2.0' },
      'node_modules/react-dom': { version: '18.2.0' },
      'node_modules/markdown-it': { version: '14.1.0' },
      'node_modules/turbo': { version: '2.3.0', dev: true },
    },
  }, null, 2)}\n`)
  put(REPOS.hub, 'README.md', `# ${REPOS.hub}\n\nTurborepo: \`apps/web\` (customer hub, served at https://${HOSTS.hub}${HUB_BASE_PATH}) and \`apps/docs\`.\n`)
  put(REPOS.hub, 'apps/web/package.json', `${JSON.stringify({ name: '@acme/hub-web', private: true, version: '1.0.0', scripts: { dev: 'next dev', build: 'next build' }, dependencies: hubDeps }, null, 2)}\n`)
  put(REPOS.hub, 'apps/web/next.config.mjs', lines(`/** @type {import('next').NextConfig} */`, `const nextConfig = {`, `  basePath: '${HUB_BASE_PATH}',`, `}`, ``, `export default nextConfig`))
  put(REPOS.hub, 'apps/web/src/app/api/users/login/actions.ts', lines(
    `'use server'`,
    ``,
    `import { redirect } from 'next/navigation'`,
    ``,
    `export async function login(formData: FormData) {`,
    `  const email = String(formData.get('email') ?? '')`,
    `  if (!email) return { ok: false, message: 'Invalid email or password.' }`,
    `  redirect('/dashboard')`,
    `}`,
  ))
  put(REPOS.hub, 'apps/web/src/app/api/users/login/page.tsx', lines(`import { login } from './actions'`, ``, `export default function LoginPage() {`, `  return <form action={login}><input name="email" /></form>`, `}`))
  put(REPOS.hub, 'apps/docs/package.json', `${JSON.stringify({ name: '@acme/hub-docs', private: true, version: '1.0.0', dependencies: { 'markdown-it': '14.1.0' } }, null, 2)}\n`)
  put(REPOS.hub, 'apps/docs/src/render.ts', lines(`export function render(md: string): string { return md }`))

  // 5. Rate-limited gateway: XFF-keyed (vulnerable) vs TCP-peer-keyed (control).
  put(REPOS.gateway, 'package.json', pkgJson(REPOS.gateway, { express: '^4.21.2' }))
  put(REPOS.gateway, 'README.md', `# ${REPOS.gateway}\n\nPublic search gateway at https://${HOSTS.gateway}.\n`)
  put(REPOS.gateway, 'src/routes/search.ts', lines(
    `import express from 'express'`,
    `import type { Request, Response } from 'express'`,
    ``,
    `const router = express.Router()`,
    `const LIMIT = ${RATE_LIMIT}`,
    `const WINDOW_MS = ${RATE_WINDOW_MS}`,
    `const buckets = new Map<string, { start: number; used: number }>()`,
    ``,
    `function take(key: string) {`,
    `  const now = Date.now()`,
    `  let b = buckets.get(key)`,
    `  if (!b || now - b.start >= WINDOW_MS) { b = { start: now, used: 0 }; buckets.set(key, b) }`,
    `  b.used += 1`,
    `  return { allowed: b.used <= LIMIT, remaining: Math.max(0, LIMIT - b.used), reset: Math.ceil((b.start + WINDOW_MS - now) / 1000) }`,
    `}`,
    ``,
    `function reply(res: Response, r: ReturnType<typeof take>) {`,
    `  res.set({ 'RateLimit-Limit': String(LIMIT), 'RateLimit-Remaining': String(r.remaining), 'RateLimit-Reset': String(r.reset) })`,
    `  return r.allowed ? res.json({ results: [] }) : res.status(429).json({ error: 'rate_limited' })`,
    `}`,
    ``,
    `// Limiter key trusts the client-supplied X-Forwarded-For (no trusted-proxy hop count).`,
    `router.get('/api/search', (req: Request, res: Response) => reply(res, take(\`search:\${req.headers['x-forwarded-for'] || req.socket.remoteAddress}\`)))`,
    ``,
    `// Keyed strictly on the TCP peer; X-Forwarded-For is ignored.`,
    `router.get('/api/strict', (req: Request, res: Response) => reply(res, take(\`strict:\${req.socket.remoteAddress}\`)))`,
    ``,
    `export default router`,
  ))
  return { repos: Object.values(REPOS), files }
}

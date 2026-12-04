/**
 * V9-A7 proxy-wired browser bridge: headless Chromium routed through a scope-enforcing loopback
 * forward-capture proxy for authorized defensive discovery. Every HTTP forward / `CONNECT` tunnel is
 * checked against the required `allowedOrigins` (off-scope -> local `403`, never dialed). Endpoints,
 * SPA routes, security headers, and redacted cookie/storage metadata (SHA-256 digests only) form a
 * one-way typed IR. Anti-bot / CAPTCHA gates are reported as `challengeDetected` and the session halts
 * (no retry, no bypass; operator decision). Authorized scan headers ride on allowed requests only.
 */
import { createHash } from 'node:crypto'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import type { AddressInfo } from 'node:net'
import { setTimeout as delay } from 'node:timers/promises'
import {
  buildPlaywrightChromiumLaunchOptions, launchPlaywrightChromium,
} from '../boundary/browser/launch.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { registerRunDisposer } from '../run-disposers.ts'
import { HostQuarantinedError, isTimeoutError, normalizeBreakerOrigin, sendThroughHostBreaker, type HostTimeoutBreaker } from './host-timeout-breaker.ts'
import { getRunWireCatalog, unregisterRunWireCatalog, WireTemplateCatalog, type WireExemplar } from './wire-template-catalog.ts'

export interface BrowserAuthCookie {
  readonly name: string; readonly value: string; readonly domain?: string; readonly path?: string
  readonly url?: string; readonly httpOnly?: boolean; readonly secure?: boolean
  readonly sameSite?: 'Strict' | 'Lax' | 'None'; readonly expires?: number
}

export interface ProxyWiredBrowserOptions {
  /** Required, non-empty explicit scope allowlist (normalized to `URL.origin`). */
  allowedOrigins: readonly string[]
  /** Externally managed proxy URL; when omitted an internal loopback capture proxy is booted. */
  proxyUrl?: string
  /** Operator-configured authorized scan headers forwarded on allowed requests. */
  extraHTTPHeaders?: Readonly<Record<string, string>>
  /** Optional authenticated persona cookies attached to the browser context (scoped to allowedOrigins). */
  cookies?: readonly BrowserAuthCookie[]
  /** Optional init script (e.g. persona localStorage/sessionStorage hydration). */
  initScript?: string
  /** Run identifier for automatic `registerRunDisposer` cleanup. */
  runId?: string
  /** Bounds (defaults: 15s navigation, 400ms idle settle, 500 endpoints, 500 routes, 200 console events). */
  navigationTimeoutMs?: number; idleWaitMs?: number
  maxCapturedEndpoints?: number; maxCapturedRoutes?: number; maxConsoleEvents?: number
  /** Informational: loopback targets are permitted exactly when listed in `allowedOrigins`. */
  allowLocalTargets?: boolean
  /** Optional persona label attached to captured Wire Exemplars (defaults to `'browser'`). */
  personaLabel?: string
  /** Optional shared WireTemplateCatalog to populate in addition to `snapshot().wireExemplars`. */
  wireCatalog?: WireTemplateCatalog
  /** Optional named secrets scrubbed from captured Wire Exemplars. */
  secrets?: readonly NamedSecret[]
  /** Per-origin egress guard; defaults to the one registered for `runId` (`registerRunBrowserOriginGuard`). */
  originGuard?: BrowserOriginGuard
}

/**
 * Run-scoped per-origin egress guard shared with the v9 HTTP transport (one `HostTimeoutBreaker` per run).
 * Quarantined origins are never dialed (entry navigation or proxied subresource), each main-document
 * navigation is bounded by the run's per-request hang budget, and a navigation timeout counts toward
 * quarantine exactly like an `http_send` timeout. With a guard, timeouts/quarantine are soft navigation
 * results (`blocked`) so one tarpit never discards discovery for the other approved origins.
 */
export interface BrowserOriginGuard {
  readonly navigationTimeoutMs: number
  isQuarantined(origin: string): boolean
  /** Run one navigation through the breaker: throws `HostQuarantinedError` when open; timeouts are recorded. */
  navigate<T>(origin: string, go: () => Promise<T>): Promise<T>
}

/** Build the browser guard from the run's HTTP `HostTimeoutBreaker` (same quarantine, same `host.quarantined` hook). */
export function createBreakerBrowserOriginGuard(breaker: HostTimeoutBreaker, hooks: Parameters<typeof sendThroughHostBreaker>[2]): BrowserOriginGuard {
  return {
    navigationTimeoutMs: breaker.requestTimeoutMs,
    isQuarantined: origin => breaker.check(normalizeBreakerOrigin(origin)).quarantined,
    navigate: (origin, go) => sendThroughHostBreaker(breaker, origin, hooks, go),
  }
}

const runOriginGuards = new Map<string, BrowserOriginGuard>()
/** Register the run's browser egress guard; sessions created with that `runId` adopt it. Cleared by the run disposer. */
export function registerRunBrowserOriginGuard(runId: string, guard: BrowserOriginGuard): void {
  const key = runId.trim()
  if (key) runOriginGuards.set(key, guard)
}

export interface DiscoveredBrowserEndpoint {
  method: string; origin: string; pathTemplate: string; graphqlOperationName?: string
  status: number; contentType: string; fromBundleOrRuntime: 'browser_network'
}
export interface RedactedCookieRecord {
  name: string; domain: string; path: string; httpOnly: boolean; secure: boolean; sameSite: string; valueDigest: string
}
export interface RedactedStorageTokenRecord {
  storage: 'localStorage' | 'sessionStorage'; origin: string; name: string; valueDigest: string
}
export interface SecurityHeaderObservation { origin: string; path: string; status: number; headers: Record<string, string> }
export interface BrowserConsoleObservation { kind: 'console_warning' | 'console_error' | 'page_error'; text: string; url: string }
export interface BlockedProxyRequest {
  method: string; url: string; origin: string; status: 403 | 504; timestamp: string
  reason: 'out_of_scope_origin' | 'out_of_scope_navigation' | 'quarantined_origin' | 'navigation_timeout'
}
export type ChallengeKind =
  | 'cloudflare_challenge' | 'turnstile' | 'recaptcha' | 'hcaptcha' | 'aws_waf_captcha' | 'aws_waf_challenge' | 'datadome'
export interface ChallengeDetection { kind: ChallengeKind; url: string; status: number; message: string }

export interface BrowserCaptureSnapshot {
  proxyUrl: string
  allowedOrigins: string[]
  endpoints: DiscoveredBrowserEndpoint[]
  spaRoutes: string[]
  cookies: RedactedCookieRecord[]
  storageTokens: RedactedStorageTokenRecord[]
  securityHeaders: SecurityHeaderObservation[]
  consoleEvents: BrowserConsoleObservation[]
  blockedRequests: BlockedProxyRequest[]
  challengeDetected: ChallengeDetection | null
  /** Secret-redacted live Wire Exemplars (protocol headers, body skeletons, extracted entity IDs). */
  wireExemplars: WireExemplar[]
}
export interface BrowserNavigationResult {
  url: string; status: number | null; challengeDetected: ChallengeDetection | null
  endpointsDiscovered: number; routesDiscovered: number; blocked?: BlockedProxyRequest
}
export interface BrowserNavigateOptions { waitUntil?: 'load' | 'domcontentloaded' | 'networkidle'; idleWaitMs?: number }
export interface ProxyWiredBrowserSession {
  readonly proxyUrl: string
  navigate(targetUrl: string, navOpts?: BrowserNavigateOptions): Promise<BrowserNavigationResult>
  snapshot(): BrowserCaptureSnapshot
  isClosed(): boolean
  close(): Promise<void>
}

const SECURITY_HEADER_NAMES = [
  'content-security-policy', 'strict-transport-security', 'x-frame-options', 'x-content-type-options',
  'referrer-policy', 'permissions-policy', 'access-control-allow-origin', 'access-control-allow-credentials',
] as const
const HOP_BY_HOP = new Set([
  'connection', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'te', 'trailer',
  'transfer-encoding', 'upgrade',
])
const CAPTURED_RESOURCE_TYPES = new Set(['xhr', 'fetch', 'document'])
const MAX_INSPECTED_BODY_BYTES = 64 * 1024
const MAX_CONSOLE_TEXT = 300
const MAX_BLOCKED_RECORDS = 500
const GRAPHQL_OPERATION_RE = /\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)/
const CHALLENGE_BODY_MARKERS: ReadonlyArray<readonly [string, ChallengeKind]> = [
  ['challenges.cloudflare.com/turnstile', 'turnstile'], ['cf-turnstile', 'turnstile'], ['www.google.com/recaptcha', 'recaptcha'],
  ['g-recaptcha', 'recaptcha'], ['hcaptcha.com', 'hcaptcha'], ['h-captcha', 'hcaptcha'], ['awswafcaptcha', 'aws_waf_captcha'],
  ['captcha.awswaf', 'aws_waf_captcha'], ['captcha-delivery.com', 'datadome'],
]
/** Interstitial copy only counts as a gate on blocking statuses (avoids flagging ordinary pages). */
const BLOCKING_STATUS_BODY_MARKERS: ReadonlyArray<readonly [string, ChallengeKind]> = [
  ['cf-browser-verification', 'cloudflare_challenge'], ['challenge-platform', 'cloudflare_challenge'], ['just a moment...', 'cloudflare_challenge'],
]
const isBlockingStatus = (status: number | null) => status === 403 || status === 429 || status === 503

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Active sessions per run; the run disposer closes them when `Execution.cleanupRunState(runId)` drains. */
const activeSessionsByRunId = new Map<string, Set<ProxyWiredBrowserSession>>()
registerRunDisposer('v9-browser-proxy-bridge', runId => {
  unregisterRunWireCatalog(runId)
  runOriginGuards.delete(runId.trim())
  const sessions = activeSessionsByRunId.get(runId)
  activeSessionsByRunId.delete(runId)
  for (const session of sessions ?? []) {
    session.close().catch((err: unknown) => console.warn(`[v9-browser-proxy-bridge] run ${runId} session close failed: ${errorMessage(err)}`))
  }
})

/** `sha256:<12 hex>` one-way digest; the raw value is never stored. */
function valueDigest(value: string): string {
  return `sha256:${createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12)}`
}

/** Normalize + validate the required scope allowlist; fails closed on empty/invalid entries. */
function normalizeAllowedOrigins(origins: readonly string[]): string[] {
  if (!Array.isArray(origins) || origins.length === 0) throw new Error('createProxyWiredBrowserSession requires a non-empty allowedOrigins allowlist.')
  return [...new Set(origins.map(raw => {
    const parsed = URL.canParse(String(raw)) ? new URL(String(raw)) : null
    if (parsed?.protocol !== 'http:' && parsed?.protocol !== 'https:') throw new Error(`Invalid allowedOrigins entry (must be an absolute http(s) origin): ${String(raw)}`)
    return parsed.origin
  }))]
}
function originOf(url: string): string | null {
  const origin = URL.canParse(url) ? new URL(url).origin : 'null'
  return origin === 'null' ? null : origin
}
function tunnelAuthority(origin: string): string {
  const u = new URL(origin)
  return `${u.hostname}:${u.port || (u.protocol === 'https:' ? '443' : '80')}`.toLowerCase()
}

/** Extract a GraphQL operation name from a bounded JSON request body or `?query=` URL. */
function graphqlOperationNameOf(body: string, url?: string): string | undefined {
  let first: Record<string, unknown> = {}
  if (body) {
    try {
      const parsed = JSON.parse(body) as unknown
      const candidate = Array.isArray(parsed) ? parsed[0] : parsed
      if (candidate && typeof candidate === 'object') first = candidate as Record<string, unknown>
    } catch (err) {
      first = { parseError: errorMessage(err) }
    }
  }
  if (typeof first.operationName === 'string' && first.operationName) return first.operationName
  const query = first.query ?? (url && URL.canParse(url) ? new URL(url).searchParams.get('query') : undefined)
  return typeof query === 'string' ? GRAPHQL_OPERATION_RE.exec(query)?.[1] : undefined
}

/** Header-first, bounded-body-second anti-bot / CAPTCHA gate detection (report only). */
function detectChallenge(
  url: string, status: number, headers: Readonly<Record<string, string>>, bodyPrefix = '',
): ChallengeDetection | null {
  const h = (name: string) => (headers[name] ?? '').toLowerCase()
  let kind: ChallengeKind | null = null
  if (h('cf-mitigated').includes('challenge')) kind = 'cloudflare_challenge'
  else if (h('x-amzn-waf-action').includes('captcha')) kind = 'aws_waf_captcha'
  else if (h('x-amzn-waf-action').includes('challenge')) kind = 'aws_waf_challenge'
  else if (h('x-datadome') || (h('x-dd-b') && status >= 400)) kind = 'datadome'
  else if (bodyPrefix) {
    const body = bodyPrefix.slice(0, MAX_INSPECTED_BODY_BYTES).toLowerCase()
    const markers = isBlockingStatus(status) ? [...CHALLENGE_BODY_MARKERS, ...BLOCKING_STATUS_BODY_MARKERS] : CHALLENGE_BODY_MARKERS
    kind = markers.find(([marker]) => body.includes(marker))?.[1] ?? null
  }
  if (!kind) return null
  return {
    kind, url, status,
    message: `Anti-bot/CAPTCHA gate (${kind}) detected at ${url} (HTTP ${status}); halting browser discovery for operator review. No retry or bypass is attempted.`,
  }
}

/** Parse `Set-Cookie` values into attribute metadata + value digest (raw value discarded). */
function parseSetCookieMetadata(values: readonly string[], fallbackDomain: string): RedactedCookieRecord[] {
  const out: RedactedCookieRecord[] = []
  for (const line of values.flatMap(v => v.split('\n'))) {
    const [pair = '', ...attrs] = line.split(';')
    const eq = pair.indexOf('=')
    const name = (eq >= 0 ? pair.slice(0, eq) : pair).trim()
    if (!name) continue
    const record: RedactedCookieRecord = {
      name, domain: fallbackDomain, path: '/', httpOnly: false, secure: false, sameSite: 'Lax',
      valueDigest: valueDigest(eq >= 0 ? pair.slice(eq + 1).trim() : ''),
    }
    for (const attr of attrs) {
      const [rawKey = '', ...rest] = attr.split('=')
      const key = rawKey.trim().toLowerCase(), val = rest.join('=').trim()
      if (key === 'httponly') record.httpOnly = true
      else if (key === 'secure') record.secure = true
      else if (key === 'domain' && val) record.domain = val
      else if (key === 'path' && val) record.path = val
      else if (key === 'samesite' && val) record.sameSite = val
    }
    out.push(record)
  }
  return out
}

function headerRecord(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw)) if (v !== undefined) out[k.toLowerCase()] = Array.isArray(v) ? v.join('\n') : String(v)
  return out
}

/** Mutable capture store shared by the loopback proxy and the browser listeners. */
class CaptureStore {
  readonly endpoints = new Map<string, DiscoveredBrowserEndpoint>()
  readonly routes = new Set<string>()
  readonly cookies = new Map<string, RedactedCookieRecord>()
  readonly storage = new Map<string, RedactedStorageTokenRecord>()
  readonly securityHeaders = new Map<string, SecurityHeaderObservation>()
  readonly consoleEvents: BrowserConsoleObservation[] = []
  readonly blocked: BlockedProxyRequest[] = []
  readonly wireCatalog = new WireTemplateCatalog()
  challenge: ChallengeDetection | null = null
  readonly allowed: ReadonlySet<string>; readonly limits: { endpoints: number; routes: number; console: number }
  readonly personaLabel: string; readonly externalCatalog?: WireTemplateCatalog; readonly secrets: readonly NamedSecret[]
  constructor(
    allowed: ReadonlySet<string>,
    limits: CaptureStore['limits'],
    wireOpts: { personaLabel?: string; externalCatalog?: WireTemplateCatalog; secrets?: readonly NamedSecret[] } = {},
  ) {
    this.allowed = allowed; this.limits = limits
    this.personaLabel = wireOpts.personaLabel?.trim() || 'browser'
    this.externalCatalog = wireOpts.externalCatalog
    this.secrets = wireOpts.secrets ?? []
  }
  isAllowed(origin: string | null): origin is string {
    return origin !== null && this.allowed.has(origin)
  }
  block(method: string, url: string, origin: string, reason: BlockedProxyRequest['reason']): BlockedProxyRequest {
    const status = reason === 'navigation_timeout' ? 504 : 403
    const rec: BlockedProxyRequest = { method, url: url.split('#')[0]!.split('?')[0]!, origin, reason, status, timestamp: new Date().toISOString() }
    if (this.blocked.length < MAX_BLOCKED_RECORDS) this.blocked.push(rec)
    return rec
  }
  recordWireExemplar(
    method: string,
    url: string,
    status: number,
    reqHeaders: Readonly<Record<string, string>>,
    reqBody: string,
    resHeaders: Readonly<Record<string, string>>,
    resBody: string,
  ): void {
    const parsed = URL.canParse(url) ? new URL(url) : null
    if (!parsed || !this.isAllowed(parsed.origin)) return
    const input = {
      origin: parsed.origin,
      method,
      path: `${parsed.pathname}${parsed.search}`,
      requestHeaders: reqHeaders,
      requestBody: reqBody,
      responseStatus: status,
      responseHeaders: resHeaders,
      responseBody: resBody,
      personaLabel: this.personaLabel,
      secrets: this.secrets,
    }
    this.wireCatalog.record(input)
    this.externalCatalog?.record(input)
  }
  recordExchange(
    method: string,
    url: string,
    status: number,
    headers: Record<string, string>,
    body: string,
    reqHeaders: Readonly<Record<string, string>> = {},
    responseBody = '',
  ): void {
    const parsed = new URL(url)
    const pathTemplate = normalizeRouteTemplate(parsed.pathname)
    const graphqlOperationName = graphqlOperationNameOf(body, url)
    const key = `${method} ${parsed.origin}${pathTemplate} ${graphqlOperationName ?? ''}`
    if (!this.endpoints.has(key) && this.endpoints.size < this.limits.endpoints) {
      const contentType = (headers['content-type'] ?? '').split(';')[0]!.trim()
      this.endpoints.set(key, { method, origin: parsed.origin, pathTemplate, ...(graphqlOperationName ? { graphqlOperationName } : {}), status, contentType, fromBundleOrRuntime: 'browser_network' })
    }
    const observed: Record<string, string> = {}
    for (const name of SECURITY_HEADER_NAMES) if (headers[name] !== undefined) observed[name] = headers[name]!
    const shKey = `${parsed.origin}${pathTemplate}`
    if (!this.securityHeaders.has(shKey) && this.securityHeaders.size < this.limits.endpoints) {
      this.securityHeaders.set(shKey, { origin: parsed.origin, path: pathTemplate, status, headers: observed })
    }
    if (headers['set-cookie']) this.addCookies(parseSetCookieMetadata([headers['set-cookie']], parsed.hostname))
    this.challenge ??= detectChallenge(url, status, headers)
    this.recordWireExemplar(method, url, status, reqHeaders, body, headers, responseBody)
  }
  addCookies(records: readonly RedactedCookieRecord[]): void {
    for (const r of records) this.cookies.set(`${r.name}|${r.domain.replace(/^\./, '')}|${r.path}`, r)
  }
  addRoute(url: string): void {
    const origin = originOf(url)
    if (!this.isAllowed(origin) || this.routes.size >= this.limits.routes) return
    this.routes.add(new URL(url).pathname || '/')
  }
  addConsole(kind: BrowserConsoleObservation['kind'], text: string, url: string): void {
    if (this.consoleEvents.length >= this.limits.console) return
    this.consoleEvents.push({ kind, text: redact(text.slice(0, MAX_CONSOLE_TEXT)), url: redact(url.split('?')[0] ?? '') })
  }
}

/** Self-contained `node:http` forward-capture proxy on `127.0.0.1:0`; enforces scope on every hop. */
async function startLoopbackCaptureProxy(
  store: CaptureStore, extraHeaders: Readonly<Record<string, string>>, guard?: BrowserOriginGuard,
): Promise<{ url: string; close(): Promise<void> }> {
  const sockets = new Set<net.Socket>()
  const httpAgent = new http.Agent({ keepAlive: false })
  const httpsAgent = new https.Agent({ keepAlive: false })
  const tunnelAuthorities = new Set([...store.allowed].map(tunnelAuthority))
  const deny = (res: http.ServerResponse, origin: string) => {
    res.writeHead(403, { 'content-type': 'application/json', connection: 'close' })
    res.end(JSON.stringify({ error: 'out_of_scope_origin_blocked', origin }))
  }
  const quarantined = (origin: string) => guard?.isQuarantined(origin) === true
  const server = http.createServer((req, res) => {
    const method = (req.method ?? 'GET').toUpperCase()
    const target = URL.canParse(req.url ?? '') ? new URL(req.url ?? '') : null
    if (!target || !store.isAllowed(target.origin)) {
      const origin = target?.origin ?? 'invalid_url'
      store.block(method, target ? `${target.origin}${target.pathname}` : String(req.url ?? '').slice(0, 200), origin, 'out_of_scope_origin')
      req.resume()
      deny(res, origin)
      return
    }
    if (quarantined(target.origin)) {
      store.block(method, `${target.origin}${target.pathname}`, target.origin, 'quarantined_origin')
      req.resume()
      res.writeHead(503, { 'content-type': 'application/json', connection: 'close' })
      res.end(JSON.stringify({ error: 'origin_quarantined', origin: target.origin }))
      return
    }
    const headers: http.OutgoingHttpHeaders = {}
    const connectionListed = new Set((String(req.headers.connection ?? '')).split(',').map(s => s.trim().toLowerCase()))
    for (const [k, v] of Object.entries(req.headers)) if (!HOP_BY_HOP.has(k) && !connectionListed.has(k) && v !== undefined) headers[k] = v
    for (const [k, v] of Object.entries(extraHeaders)) headers[k.toLowerCase()] ??= v
    headers.host = target.host
    const isHttps = target.protocol === 'https:'
    const upstream = (isHttps ? https : http).request({
      protocol: target.protocol, hostname: target.hostname.replace(/^\[|\]$/g, ''), port: target.port || undefined,
      method, path: `${target.pathname}${target.search}`, headers, agent: isHttps ? httpsAgent : httpAgent,
    })
    const bodyChunks: Buffer[] = []
    let inspected = 0
    req.on('data', (chunk: Buffer) => {
      if (inspected < MAX_INSPECTED_BODY_BYTES) {
        bodyChunks.push(chunk.subarray(0, MAX_INSPECTED_BODY_BYTES - inspected))
        inspected += chunk.length
      }
    })
    req.pipe(upstream)
    upstream.on('response', upRes => {
      const resHeaders = headerRecord(upRes.headers)
      const reqHeaders = headerRecord(req.headers)
      const dest = String(req.headers['sec-fetch-dest'] ?? 'empty')
      const reqBodyText = Buffer.concat(bodyChunks).toString('utf8')
      const statusCode = upRes.statusCode ?? 0
      const resContentType = (resHeaders['content-type'] ?? '').toLowerCase()
      const inspectResBody = (dest === 'empty' || dest === 'document') && (resContentType.includes('json') || resContentType.includes('x-component'))
      if (dest === 'empty' || dest === 'document') {
        store.recordExchange(method, target.href, statusCode, resHeaders, reqBodyText, reqHeaders)
      } else if (resHeaders['set-cookie']) {
        store.addCookies(parseSetCookieMetadata([resHeaders['set-cookie']], target.hostname))
      }
      if (inspectResBody) {
        const resChunks: Buffer[] = []
        let resInspected = 0
        upRes.on('data', (chunk: Buffer) => {
          if (resInspected < MAX_INSPECTED_BODY_BYTES) {
            resChunks.push(chunk.subarray(0, MAX_INSPECTED_BODY_BYTES - resInspected))
            resInspected += chunk.length
          }
        })
        upRes.on('end', () => {
          store.recordWireExemplar(method, target.href, statusCode, reqHeaders, reqBodyText, resHeaders, Buffer.concat(resChunks).toString('utf8'))
        })
      }
      const outHeaders: http.OutgoingHttpHeaders = {}
      for (const [k, v] of Object.entries(upRes.headers)) if (!HOP_BY_HOP.has(k) && v !== undefined) outHeaders[k] = v
      res.writeHead(upRes.statusCode ?? 502, outHeaders)
      upRes.pipe(res)
    })
    upstream.on('error', err => {
      if (res.headersSent) return void res.destroy(err)
      res.writeHead(502, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'upstream_unreachable', origin: target.origin, detail: errorMessage(err).slice(0, 120) }))
    })
  })
  server.on('connection', socket => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)) })
  server.on('connect', (req: http.IncomingMessage, client: net.Socket, head: Buffer) => {
    const authority = String(req.url ?? '').toLowerCase()
    client.on('error', err => client.destroy(err))
    if (!tunnelAuthorities.has(authority)) {
      store.block('CONNECT', authority, authority, 'out_of_scope_origin')
      const body = JSON.stringify({ error: 'out_of_scope_origin_blocked', origin: authority })
      client.end(`HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n\r\n${body}`)
      return
    }
    const tunnelOrigin = `https://${authority.endsWith(':443') ? authority.slice(0, -4) : authority}`
    if (quarantined(tunnelOrigin)) {
      store.block('CONNECT', authority, tunnelOrigin, 'quarantined_origin')
      client.end('HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
      return
    }
    const sep = authority.lastIndexOf(':')
    const upstream = net.connect(Number(authority.slice(sep + 1)), authority.slice(0, sep).replace(/^\[|\]$/g, ''))
    sockets.add(upstream).add(client)
    upstream.on('close', () => sockets.delete(upstream))
    upstream.on('connect', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length) upstream.write(head)
      upstream.pipe(client).pipe(upstream)
    })
    upstream.on('error', () => client.destroy())
    client.on('error', () => upstream.destroy())
  })
  server.on('clientError', (err, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n')
    else socket.destroy(err)
  })
  await new Promise<void>((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', () => resolve()))
  const { port } = server.address() as AddressInfo
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve, reject) => {
      for (const s of sockets) s.destroy()
      sockets.clear(); httpAgent.destroy(); httpsAgent.destroy()
      server.closeAllConnections()
      server.close(err => (err ? reject(err) : resolve()))
    }),
  }
}

// Minimal structural Playwright typings (playwright-core is loaded dynamically by launch.ts).
interface PwRequest { method(): string; url(): string; resourceType(): string; postData(): string | null; headers?(): Record<string, string> }
interface PwResponse {
  url(): string; status(): number; headers(): Record<string, string>; request(): PwRequest
  headerValues(name: string): Promise<string[]>; text(): Promise<string>
}
interface PwFrame { url(): string }
interface PwConsole { type(): string; text(): string; location(): { url?: string } }
interface PwPage {
  on(event: string, cb: (arg: never) => void): void; mainFrame(): PwFrame; url(): string; close(): Promise<void>
  goto(url: string, o: { timeout: number; waitUntil: string }): Promise<PwResponse | null>
  evaluate<R>(fn: () => R | Promise<R>): Promise<R>
}
interface PwContext {
  newPage(): Promise<PwPage>; close(): Promise<void>
  cookies(): Promise<Array<Omit<RedactedCookieRecord, 'valueDigest'> & { value: string }>>
  addCookies?(cookies: readonly BrowserAuthCookie[]): Promise<void>
  addInitScript?(script: string): Promise<void>
}
interface PwBrowser { newContext(o: Record<string, unknown>): Promise<PwContext>; close(): Promise<void> }

type StorageEntry = { storage: 'localStorage' | 'sessionStorage'; name: string; digestHex: string | null; raw: string | null }

/** In-page: storage key names + SHA-256 digests (raw values only cross CDP when WebCrypto is unavailable). */
async function collectStorageInPage(): Promise<{ origin: string; entries: StorageEntry[] }> {
  const out: StorageEntry[] = []
  const subtle = globalThis.crypto?.subtle
  for (const storage of ['localStorage', 'sessionStorage'] as const) {
    const area = (globalThis as unknown as Record<string, Storage | undefined>)[storage]
    if (!area) continue
    for (let i = 0; i < Math.min(area.length, 200); i++) {
      const name = area.key(i)
      if (name === null) continue
      const value = area.getItem(name) ?? ''
      const buf = subtle ? await subtle.digest('SHA-256', new TextEncoder().encode(value)) : null
      const digestHex = buf ? [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('') : null
      out.push({ storage, name, digestHex, raw: digestHex === null ? value : null })
    }
  }
  return { origin: location.origin, entries: out }
}

/** In-page: same-document route links (`<a href>` + `[data-route]`). */
function collectRouteLinksInPage(): string[] {
  const out: string[] = []
  for (const a of Array.from(document.querySelectorAll('a[href]')).slice(0, 500)) out.push((a as HTMLAnchorElement).href)
  const dataRoutes = Array.from(document.querySelectorAll('[data-route]')).slice(0, 500).map(el => el.getAttribute('data-route'))
  for (const route of dataRoutes) if (route) out.push(new URL(route, location.href).href)
  return out
}

export function filterScopedBrowserCookies(cookies: readonly BrowserAuthCookie[] | undefined, allowedOrigins: readonly string[]): BrowserAuthCookie[] {
  if (!cookies || cookies.length === 0) return []
  const allowedSet = new Set(allowedOrigins)
  const hosts = allowedOrigins.map(o => new URL(o).hostname.toLowerCase())
  return cookies.filter(c => {
    if (c.url) { const o = originOf(c.url); return o !== null && allowedSet.has(o) }
    if (!c.domain) return false
    const dom = c.domain.trim().toLowerCase().replace(/^\.+/, '')
    return dom.length > 0 && hosts.some(h => h === dom || h.endsWith(`.${dom}`))
  })
}

const BROWSER_AUTH_HEADER_RE = /^(?:authorization|cookie|x-api-key)$/i

/** Resolve `ProxyWiredBrowserOptions` for Option 7 discovery: infer `victimOwnerId` when auth headers/cookies are attached. */
export function buildBrowserDiscoverySessionOptions(input: {
  readonly runId: string; readonly allowedOrigins: readonly string[]
  readonly extraHTTPHeaders?: Readonly<Record<string, string>>; readonly cookies?: readonly BrowserAuthCookie[]
  readonly initScript?: string; readonly personaLabel?: string; readonly secrets?: readonly NamedSecret[]
  readonly wireCatalog?: WireTemplateCatalog | null; readonly fallbackVictimOwnerId?: string | null
}): ProxyWiredBrowserOptions {
  const hasAuth = Boolean(input.cookies?.length || Object.keys(input.extraHTTPHeaders ?? {}).some(k => BROWSER_AUTH_HEADER_RE.test(k)))
  const personaLabel = input.personaLabel?.trim() || (hasAuth ? (input.fallbackVictimOwnerId?.trim() || undefined) : undefined)
  return {
    allowedOrigins: input.allowedOrigins, runId: input.runId,
    ...(input.extraHTTPHeaders !== undefined ? { extraHTTPHeaders: input.extraHTTPHeaders } : {}),
    ...(input.cookies?.length ? { cookies: input.cookies } : {}),
    ...(input.initScript ? { initScript: input.initScript } : {}),
    ...(personaLabel ? { personaLabel } : {}),
    ...(input.secrets?.length ? { secrets: input.secrets } : {}),
    ...(input.wireCatalog ? { wireCatalog: input.wireCatalog } : {}),
  }
}

export async function createProxyWiredBrowserSession(opts: ProxyWiredBrowserOptions): Promise<ProxyWiredBrowserSession> {
  const allowedOrigins = normalizeAllowedOrigins(opts.allowedOrigins)
  const guard = opts.originGuard ?? (opts.runId ? runOriginGuards.get(opts.runId.trim()) : undefined)
  const navigationTimeoutMs = opts.navigationTimeoutMs ?? guard?.navigationTimeoutMs ?? 15_000
  const defaultIdleWaitMs = opts.idleWaitMs ?? 400
  const extraHeaders = { ...(opts.extraHTTPHeaders ?? {}) }
  const externalCatalog = opts.wireCatalog ?? getRunWireCatalog(opts.runId)
  const store = new CaptureStore(new Set(allowedOrigins), {
    endpoints: opts.maxCapturedEndpoints ?? 500, routes: opts.maxCapturedRoutes ?? 500, console: opts.maxConsoleEvents ?? 200,
  }, {
    ...(opts.personaLabel ? { personaLabel: opts.personaLabel } : {}),
    ...(externalCatalog ? { externalCatalog } : {}),
    ...(opts.secrets ? { secrets: opts.secrets } : {}),
  })
  if (opts.proxyUrl !== undefined && originOf(opts.proxyUrl) === null) throw new Error(`Invalid proxyUrl: ${opts.proxyUrl}`)
  const proxy = opts.proxyUrl === undefined ? await startLoopbackCaptureProxy(store, extraHeaders, guard) : null
  const effectiveProxyUrl = proxy?.url ?? opts.proxyUrl!
  let browser: PwBrowser | null = null
  let context: PwContext | null = null
  let page: PwPage
  try {
    // Single authoritative launch path: sandbox-on defaults, resolver/WebRTC/QUIC hardening, and
    // fail-closed sandbox errors (`formatChromiumSandboxError`, never a silent `--no-sandbox` retry).
    const launchOptions = Object.assign(buildPlaywrightChromiumLaunchOptions(), { proxy: { server: effectiveProxyUrl } })
    browser = await launchPlaywrightChromium<PwBrowser>(launchOptions)
    context = await browser.newContext(Object.keys(extraHeaders).length > 0 ? { extraHTTPHeaders: extraHeaders } : {})
    const scopedCookies = filterScopedBrowserCookies(opts.cookies, allowedOrigins)
    if (scopedCookies.length > 0 && typeof context.addCookies === 'function') await context.addCookies(scopedCookies)
    if (opts.initScript && typeof context.addInitScript === 'function') await context.addInitScript(opts.initScript)
    page = await context.newPage()
  } catch (err) {
    await context?.close().catch((e: unknown) => console.warn(`[v9-browser-proxy-bridge] context close: ${errorMessage(e)}`))
    await browser?.close().catch((e: unknown) => console.warn(`[v9-browser-proxy-bridge] browser close: ${errorMessage(e)}`))
    await proxy?.close()
    throw err
  }

  let inflight = 0
  let lastActivity = Date.now()
  const pendingTasks = new Set<Promise<void>>()
  const track = (task: Promise<void>) => {
    const p = task.catch((err: unknown) => store.addConsole('page_error', `capture listener failed: ${errorMessage(err)}`, ''))
    pendingTasks.add(p)
    void p.finally(() => pendingTasks.delete(p))
  }
  const settle = (delta: number) => () => { inflight = Math.max(0, inflight + delta); lastActivity = Date.now() }
  page.on('request', settle(1))
  page.on('requestfinished', settle(-1))
  page.on('requestfailed', settle(-1))
  page.on('response', (response: PwResponse) => {
    const request = response.request()
    const origin = originOf(response.url())
    if (!store.isAllowed(origin) || !CAPTURED_RESOURCE_TYPES.has(request.resourceType())) return
    track((async () => {
      const headers = { ...response.headers() }
      const setCookies = await response.headerValues('set-cookie')
      if (setCookies.length > 0) headers['set-cookie'] = setCookies.join('\n')
      const reqHeaders = typeof request.headers === 'function' ? request.headers() : {}
      const ct = (headers['content-type'] ?? '').toLowerCase()
      const resBody = (ct.includes('json') || ct.includes('x-component'))
        ? (await response.text().catch(() => '')).slice(0, MAX_INSPECTED_BODY_BYTES)
        : ''
      store.recordExchange(request.method().toUpperCase(), response.url(), response.status(), headers, (request.postData() ?? '').slice(0, MAX_INSPECTED_BODY_BYTES), reqHeaders, resBody)
    })())
  })
  page.on('framenavigated', (frame: PwFrame) => { if (frame === page.mainFrame()) store.addRoute(frame.url()) })
  page.on('console', (msg: PwConsole) => {
    const kind = msg.type() === 'warning' ? 'console_warning' : msg.type() === 'error' ? 'console_error' : null
    if (kind) store.addConsole(kind, msg.text(), msg.location().url ?? page.url())
  })
  page.on('pageerror', (err: Error) => store.addConsole('page_error', err.message, page.url()))
  let closed = false
  let closePromise: Promise<void> | null = null
  const runId = opts.runId?.trim() || null
  const waitForQuiet = async (idleMs: number) => {
    const deadline = Date.now() + navigationTimeoutMs
    await delay(Math.min(idleMs, 50))
    while (!closed && Date.now() < deadline && (inflight > 0 || Date.now() - lastActivity < idleMs)) await delay(25)
    await Promise.allSettled([...pendingTasks])
  }
  const extractDomState = async () => {
    store.addRoute(page.url())
    for (const href of await page.evaluate(collectRouteLinksInPage)) store.addRoute(href)
    for (const { value, ...meta } of await context!.cookies()) store.addCookies([{ ...meta, valueDigest: valueDigest(value) }])
    const storage = await page.evaluate(collectStorageInPage)
    if (!store.isAllowed(storage.origin)) return
    for (const e of storage.entries) {
      const digest = e.digestHex !== null ? `sha256:${e.digestHex.slice(0, 12)}` : valueDigest(e.raw ?? '')
      store.storage.set(`${e.storage}|${storage.origin}|${e.name}`, { storage: e.storage, origin: storage.origin, name: e.name, valueDigest: digest })
    }
  }

  const session: ProxyWiredBrowserSession = {
    proxyUrl: effectiveProxyUrl,
    async navigate(targetUrl, navOpts = {}) {
      const result = (url: string, status: number | null, blocked?: BlockedProxyRequest): BrowserNavigationResult => ({
        url, status, challengeDetected: store.challenge, endpointsDiscovered: store.endpoints.size, routesDiscovered: store.routes.size, ...(blocked ? { blocked } : {}),
      })
      if (closed) throw new Error('Proxy-wired browser session is closed.')
      const origin = originOf(targetUrl)
      if (!store.isAllowed(origin)) return result(targetUrl, null, store.block('GET', targetUrl, origin ?? '', 'out_of_scope_navigation'))
      // Paused after a gate: never re-dial a challenged target; operator decides next steps.
      if (store.challenge) return result(targetUrl, null)
      if (guard?.isQuarantined(origin)) return result(targetUrl, null, store.block('GET', targetUrl, origin, 'quarantined_origin'))
      const go = () => page.goto(targetUrl, { timeout: navigationTimeoutMs, waitUntil: navOpts.waitUntil ?? 'load' })
      let response: PwResponse | null
      try {
        response = guard ? await guard.navigate(origin, go) : await go()
      } catch (err) {
        // Guarded sessions degrade a hung/quarantined origin to a soft per-origin result; unguarded callers keep the throw.
        if (!guard || !(err instanceof HostQuarantinedError || isTimeoutError(err))) throw err
        const reason = err instanceof HostQuarantinedError ? 'quarantined_origin' : 'navigation_timeout'
        store.addConsole('page_error', `navigation ${reason} after ${navigationTimeoutMs}ms budget`, targetUrl)
        await Promise.allSettled([...pendingTasks])
        return result(targetUrl, null, store.block('GET', targetUrl, origin, reason))
      }
      const status = response?.status() ?? null
      if (response) {
        const headers = response.headers()
        const contentType = headers['content-type'] ?? ''
        const body = contentType.includes('html') || contentType.includes('text') || isBlockingStatus(status)
          ? (await response.text().catch((err: unknown) => `[body unavailable: ${errorMessage(err)}]`)).slice(0, MAX_INSPECTED_BODY_BYTES)
          : ''
        const detected = detectChallenge(response.url(), status ?? 0, headers, body)
        if (detected) store.challenge = detected
      }
      if (store.challenge) {
        await Promise.allSettled([...pendingTasks])
        return result(response?.url() ?? targetUrl, status)
      }
      await waitForQuiet(navOpts.idleWaitMs ?? defaultIdleWaitMs)
      await extractDomState()
      return result(page.url(), status)
    },
    snapshot() {
      return {
        proxyUrl: effectiveProxyUrl, allowedOrigins: [...allowedOrigins],
        endpoints: [...store.endpoints.values()].map(e => ({ ...e })), spaRoutes: [...store.routes].sort(),
        cookies: [...store.cookies.values()].map(c => ({ ...c })),
        storageTokens: [...store.storage.values()].map(s => ({ ...s })),
        securityHeaders: [...store.securityHeaders.values()].map(s => ({ ...s, headers: { ...s.headers } })),
        consoleEvents: store.consoleEvents.map(c => ({ ...c })), blockedRequests: store.blocked.map(b => ({ ...b })),
        challengeDetected: store.challenge ? { ...store.challenge } : null,
        wireExemplars: store.wireCatalog.snapshot(),
      }
    },
    isClosed: () => closed,
    close() {
      closePromise ??= (async () => {
        closed = true
        const set = runId ? activeSessionsByRunId.get(runId) : undefined
        if (set?.delete(session) && set.size === 0) activeSessionsByRunId.delete(runId!)
        const errors: unknown[] = []
        for (const step of [() => page.close(), () => context!.close(), () => browser!.close(), () => proxy?.close()]) {
          await Promise.resolve().then(step).catch((err: unknown) => errors.push(err))
        }
        if (errors.length > 0) throw new AggregateError(errors, `Proxy-wired browser session close failed: ${errors.map(errorMessage).join('; ')}`)
      })()
      return closePromise
    },
  }
  if (runId) activeSessionsByRunId.set(runId, (activeSessionsByRunId.get(runId) ?? new Set()).add(session))
  return session
}

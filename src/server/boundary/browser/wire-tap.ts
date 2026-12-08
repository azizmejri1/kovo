/**
 * C14 Wave 2A: the ONE scoped-browser WireTap.
 *
 * Every Playwright context the scoped browser creates (pooled visits, one-shot inspections, multi-step
 * sessions) installs exactly one `context.route('**\/*')` handler through {@link installWireTap}. Each
 * intercepted request is:
 *   1. decoded into its canonical Operation IR intent (`decodeOperationIntent`, read-only over
 *      `decodeProtocolRequest` + `mintOperationKey`) BEFORE any policy evaluation;
 *   2. answered locally when it is a hash-only Apollo APQ request at Tier 1 (`PersistedQueryNotFound`
 *      negotiation, so Apollo re-sends the full document for the strict read-only parser);
 *   3. classified by the site's canonical browser classifier, then by the `readOnlyPrivileged` guard for
 *      persona-backed read-only exploration;
 *   4. sent strictly through `RequestBroker` (zero direct egress) or aborted with `blockedbyclient`;
 * and recorded as ONE shape-only Operation Ledger row keyed on its TRUE origin (`parsedUrl.origin`) for sent,
 * negotiated, denied, and broker-failed outcomes alike.
 *
 * The module also owns the router-history init script (`pushState` / `replaceState` / `hashchange` /
 * `popstate` capture) and the 64-bit {@link affordanceFingerprint} used as the ledger `stateId`.
 */
import { createHash } from 'node:crypto'
import type { CsrfBind } from '../../../replay-spec.ts'
import { classifyApqTier1Negotiation, evaluateReadOnlyPrivilegedGuard } from '../../core/scope/policy.ts'
import type { OperationDisposition } from '../../core/discovery/operation-ledger-types.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { decodeOperationIntent, operationLedgerForRun } from '../ledger/operation-ledger.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../transport/broker.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../transport/broker.ts'
import type {
  AssetOriginScope, BrowserSeedCookie, classifyBrowserHttpRequest, resolvePersonaForBrowserRequest,
} from './scoped-browser.ts'
import type { BrowserHarvestMode } from './scoped-browser-types.ts'
import { isFrameworkRpcPost } from './scoped-browser-request-policy.ts'
import { BROWSER_PLACEHOLDER_MARKER } from './scoped-browser-wire-vault.ts'
import { alignSeedCookieDomain, toPlaywrightSeedCookie } from './session-seed.ts'

/** Per-visit ceiling for captured XHR/fetch JSON bodies used by route-map/navigation discovery. */
const maxXhrBodyCharsPerVisit = 262_144
/** Per-response ceiling; route maps and config tables are small, listings can be large. */
const maxXhrBodyCharsPerRecord = 65_536
const forbiddenBrowserForwardHeaders = /^(?:authorization|proxy-authorization|cookie|host|content-length|transfer-encoding|connection|accept-encoding|sec-fetch-.*|sec-ch-.*)$/i
/** Passive sub-resources never carry an operation; the ledger records operation-bearing requests only. */
const STATIC_RESOURCE_TYPES = new Set(['image', 'stylesheet', 'font', 'media', 'script', 'manifest', 'texttrack'])
/** Read-only-gate denials a bundle-verified APQ hash may clear (never scope / origin / protocol denials). */
const APQ_PASS_OVERRIDABLE_REASONS = new Set(['tier_too_low', 'readonly_environment'])
/** Captured-frame ceilings (structural sink): per-frame request / response body chars and per-visit total. */
const frameRequestBodyChars = 16_384
const frameResponseBodyChars = 65_536
const frameCharsPerVisit = 1_048_576
/** Per-chunk ceiling for same-grant script bodies forwarded to the chunk sink. */
const jsChunkChars = 524_288
// kovo-cap: physical:BROWSER_STATIC_CHUNK_CACHE — per-run immutable same-origin script entries / total body chars.
const STATIC_CHUNK_CACHE_ENTRIES = 512
// kovo-cap: physical:BROWSER_STATIC_CHUNK_CACHE
const STATIC_CHUNK_CACHE_CHARS = 33_554_432
/** Textual response media types worth forwarding (JSON, RSC Flight `text/x-component`, HTML, plain text). */
const capturableResponseMediaRe = /json|x-component|text\/|javascript|graphql/i
const APQ_NOT_FOUND_BODY = JSON.stringify({ errors: [{ message: 'PersistedQueryNotFound', extensions: { code: 'PERSISTED_QUERY_NOT_FOUND' } }] })

export interface WireTapRoute {
  request(): { url(): string; method(): string; headers(): Record<string, string>; postData(): string | null; resourceType(): string }
  abort(errorCode?: string): Promise<void>
  fulfill(response: { status?: number; headers?: Record<string, string>; contentType?: string; body?: string | Buffer }): Promise<void>
}

export interface WireTapContext {
  addInitScript(script: string): Promise<void>
  route(url: string, handler: (route: WireTapRoute) => Promise<void> | void): Promise<void>
  addCookies?(cookies: BrowserSeedCookie[]): Promise<void>
}

/** Canonical classifier + persona resolver, injected by `scoped-browser.ts` (keeps the import graph acyclic). */
export interface WireTapDeps {
  readonly classify: typeof classifyBrowserHttpRequest
  readonly resolvePersona: typeof resolvePersonaForBrowserRequest
}

/** Shape-only browser request record (structurally a `BrowserXhrRecord`). */
export interface WireTapRecord {
  method: string
  url: string
  origin: string
  resourceType: string
  status: number | null
  mediaType?: string
  bodyPreview?: string
}

/** Operation-bearing wire frame with request body + non-credential headers + bounded response body (redacted). */
export interface WireTapCapturedFrame {
  readonly method: string
  readonly url: string
  readonly origin: string
  readonly resourceType: string
  readonly persona: string | null
  /** Non-credential request headers (lower-cased names), e.g. `next-action`, `x-trpc-source`, `rsc`, tenant ids. */
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
  readonly requestBodyTruncated: boolean
  readonly status: number
  readonly mediaType: string
  readonly responseBody: string | null
  readonly responseBodyTruncated: boolean
  /** Server action / tRPC / GraphQL POST shape. */
  readonly frameworkRpc: boolean
}

/** Same-grant script chunk body (redacted, bounded) for route / action-id discovery. */
export interface WireTapJsChunk {
  readonly url: string
  readonly origin: string
  readonly status: number
  readonly body: string
  readonly truncated: boolean
  /** Document that loaded the chunk (request `Referer`, else the visit's page origin root); redacted. */
  readonly pageUrl: string
}

export interface WireTapEvent {
  /** Present when the site installed a capture sink and the request was operation-bearing. */
  readonly frame?: WireTapCapturedFrame
  readonly url: URL
  /** Broker exchange; `null` when the broker failed / denied the request. */
  readonly exchange: BrokerExchangeResult | null
  readonly assetHydration: boolean
  readonly error?: unknown
}

/** Call sites forward step fields verbatim; `undefined` means "absent" and is stripped before the broker call. */
export interface WireTapBrokerScope {
  readonly session?: string | undefined
  readonly sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup' | undefined
  readonly csrfBind?: CsrfBind | undefined
  readonly runId?: string | undefined
  readonly assignmentId?: string | undefined
  readonly traceId?: string | undefined
  /** `run_scoped`: baseline persona jar shared across assignments of the run (safe-interactive harvesting). */
  readonly jarIsolation?: 'isolated' | 'run_scoped'
}

/** {@link WireTapBrokerScope} after its `undefined` entries are stripped (the broker request shape). */
type DefinedBrokerScope = { readonly [K in keyof WireTapBrokerScope]?: Exclude<WireTapBrokerScope[K], undefined> }

/** Everything one intercepted request needs from its call site, resolved at interception time. */
export interface WireTapSite {
  readonly broker: RequestBroker
  readonly grant: Grant
  readonly tier: number
  readonly allowLocalLab: boolean
  readonly assetScope: AssetOriginScope | undefined
  readonly pageOrigin: string
  readonly persona: string | undefined
  readonly validatedFetch?: { origin: string; credentials: 'include' | 'same-origin' | 'omit' } | null
  readonly brokerScope: WireTapBrokerScope
  /** Redaction set for records, ledger rows, and the broker request. */
  readonly secrets: NamedSecret[]
  /** Collector for mirrored jar-cookie values (defaults to `secrets`). */
  readonly jarSecrets?: NamedSecret[]
  readonly timeoutMs: number
  readonly signal: AbortSignal
  readonly xhrBodyBudget: { chars: number }
  /** `readOnlyPrivileged` guard for persona-backed read-only exploration; the explicitly requested navigation is exempt. */
  readonly readOnlyPrivileged?: { readonly primaryHref: string } | null
  /** Host bundle-verified read-only APQ hashes (`classifyApqTier1Negotiation` `pass`). */
  readonly apqVerifiedReadOnlyHashes?: ReadonlySet<string>
  /** Harvest mode; `safe_interactive` admits benign writes (Tier >= 2) and hard-aborts destructive ones. */
  readonly harvestMode?: BrowserHarvestMode
  /** Structural capture sink for operation-bearing frames (request + response bodies). */
  readonly onCapturedFrame?: (frame: WireTapCapturedFrame) => void
  /** Structural sink for same-grant script chunks. */
  readonly onJsChunk?: (chunk: WireTapJsChunk) => void
  /** Shared per-visit capture budget for {@link WireTapSite.onCapturedFrame} bodies. */
  readonly frameBudget?: { chars: number }
  readonly onDenied: (origin: string) => void
  readonly onRecord: (record: WireTapRecord, event: WireTapEvent) => void
}

/** 64-bit (16 hex) fingerprint of an affordance / UI-state tuple (route, persona, visible affordances). */
export function affordanceFingerprint(parts: readonly string[]): string {
  const hex = createHash('sha256').update(parts.join('\u0000')).digest('hex')
  return hex.substring(0, 16)
}

/**
 * Router-history capture: SPA client-side navigations (`pushState`, `replaceState`, `hashchange`, `popstate`)
 * append a bounded, value-free trail (pathname + hash route, never query strings) to a hidden window slot.
 */
export const routerTrailInitScript = `
(() => {
  if (Object.prototype.hasOwnProperty.call(window, '__kovoRouterTrail')) return;
  const trail = [];
  Object.defineProperty(window, '__kovoRouterTrail', { value: trail, writable: false, configurable: false, enumerable: false });
  const note = (kind) => {
    try {
      if (trail.length >= 256) trail.shift();
      trail.push({ kind, path: location.pathname, hashRoute: String(location.hash || '').split('?')[0], at: Date.now() });
    } catch (_err) { /* never break the page */ }
  };
  for (const name of ['pushState', 'replaceState']) {
    const original = history[name];
    if (typeof original !== 'function') continue;
    history[name] = function (...args) { const out = original.apply(this, args); note(name); return out; };
  }
  window.addEventListener('hashchange', () => note('hashchange'), true);
  window.addEventListener('popstate', () => note('popstate'), true);
})();
`

export function isXhrRecord(record: Pick<WireTapRecord, 'resourceType'>): boolean {
  return record.resourceType === 'xhr' || record.resourceType === 'fetch'
}

/**
 * Bounded, redacted JSON-ish response preview for XHR/fetch from the page origin or any other in-grant origin
 * (cross-origin API hosts such as `api.app.example` stay visible to discovery). Headers never enter the record.
 */
function captureXhrJsonBody(exchange: BrokerExchangeResult, eligible: boolean, secrets: readonly NamedSecret[], budget: { chars: number }): { mediaType?: string; bodyPreview?: string } {
  if (!eligible || exchange.status < 200 || exchange.status >= 400 || !exchange.body) return {}
  const looksStructured = /json/i.test(exchange.mediaType) || /^\s*[{[]/.test(exchange.body.substring(0, 64))
  if (!looksStructured || budget.chars >= maxXhrBodyCharsPerVisit) return {}
  const limit = Math.max(0, Math.min(maxXhrBodyCharsPerRecord, maxXhrBodyCharsPerVisit - budget.chars))
  if (limit === 0) return {}
  const bodyPreview = redact(exchange.body, secrets).substring(0, limit)
  budget.chars += bodyPreview.length
  return { mediaType: exchange.mediaType, bodyPreview }
}

/**
 * Fulfill headers: hop-by-hop / jar headers dropped. For a document 3xx passthrough (`redirect` given) `location` is
 * replaced by the scope-validated absolute target, or dropped (`null`); other responses keep theirs (e.g. 201).
 */
function safeFulfillHeaders(respHeaders: Record<string, string>, redirect?: URL | null): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(respHeaders)) {
    if (/^(?:transfer-encoding|content-encoding|content-length|connection|set-cookie)$/i.test(k)) continue
    if (redirect !== undefined && k.toLowerCase() === 'location') continue
    out[k] = v
  }
  if (redirect) out.location = redirect.href
  return out
}

function headerValue(headers: Record<string, string>, name: string): string | undefined {
  return Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1]
}

function rotatesJar(exchange: BrokerExchangeResult): boolean {
  return Boolean(headerValue(exchange.respHeaders, 'set-cookie')) || (exchange.setCookies?.length ?? 0) > 0
    || (exchange.redirectPaths?.length ?? 0) > 0
}

/**
 * Document 3xx passthrough: the redirect target Chromium should follow natively (so `window.location` and the SPA
 * router hydrate at the real post-redirect URL). Out-of-grant targets are reported as blocked and never passed on
 * (`null`); `undefined` when the response is not a document redirect.
 */
function documentRedirectTarget(site: WireTapSite, req: TappedRequest, exchange: BrokerExchangeResult): URL | null | undefined {
  if (req.resourceType !== 'document' || exchange.status < 300 || exchange.status >= 400) return undefined
  const raw = headerValue(exchange.respHeaders, 'location')
  if (!raw) return null
  let target: URL
  try { target = new URL(raw, req.url) } catch { return null }
  if ((target.protocol !== 'http:' && target.protocol !== 'https:') || !site.grant.canRead(target.origin)) {
    site.onDenied(target.origin)
    return null
  }
  return target
}

/** Asset-scoped grant: broker transport still enforces DNS/SSRF/rate limits and audit. Never widens the primary grant. */
function assetScopedGrant(grant: Grant, assetOrigin: string): Grant {
  return { ...grant, canRead: origin => origin === assetOrigin || grant.canRead(origin) }
}

/**
 * Mirror non-HttpOnly session-jar cookies into the Playwright context so SPA JS (`document.cookie`, Axios XSRF
 * double-submit) observes the same values the broker sends on the wire. Values never leave the browser process.
 */
async function mirrorJarCookies(context: WireTapContext, site: WireTapSite, persona: string | undefined, origin: string): Promise<void> {
  if (!context.addCookies) return
  const { session, runId, assignmentId, sessionGroupRole } = site.brokerScope
  try {
    const cookies = site.broker.sessionCookiesForBrowser({ ...(persona ? { persona } : {}), session, runId, assignmentId, sessionGroupRole }, origin)
    if (cookies.length === 0) return
    const collector = site.jarSecrets ?? site.secrets
    for (const cookie of cookies) {
      if (cookie.value && cookie.value.length >= 6) collector.push({ value: cookie.value, placeholder: `[redacted:cookie:${cookie.name}]` })
    }
    const seeded = cookies.flatMap(cookie => toPlaywrightSeedCookie({ ...alignSeedCookieDomain(cookie, origin), httpOnly: false }, origin) ?? [])
    if (seeded.length) await context.addCookies(seeded)
  } catch {
    // Best-effort mirroring: a cookie that Playwright rejects must never fail a visit.
  }
}

function boundedRedacted(
  raw: string, secrets: readonly NamedSecret[], limit: number, budget: { chars: number },
): { text: string; truncated: boolean } {
  const room = Math.max(0, Math.min(limit, frameCharsPerVisit - budget.chars))
  const redacted = redact(raw, secrets)
  const text = redacted.substring(0, room)
  budget.chars += text.length
  return { text, truncated: text.length < redacted.length }
}

/** Build the structural frame for an operation-bearing exchange (headers already credential-filtered). */
function buildCapturedFrame(
  site: WireTapSite, req: TappedRequest, forwardedHeaders: Record<string, string>, exchange: BrokerExchangeResult,
  persona: string | undefined,
): WireTapCapturedFrame {
  const budget = site.frameBudget ?? { chars: 0 }
  const requestHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(forwardedHeaders)) requestHeaders[k.toLowerCase()] = redact(v, site.secrets)
  const reqBody = req.body ? boundedRedacted(req.body, site.secrets, frameRequestBodyChars, budget) : null
  const capturable = Boolean(exchange.body)
    && (capturableResponseMediaRe.test(exchange.mediaType) || /^\s*[{[]/.test(exchange.body.substring(0, 64)))
  const respBody = capturable ? boundedRedacted(exchange.body, site.secrets, frameResponseBodyChars, budget) : null
  return {
    method: req.method,
    url: redact(req.url.href, site.secrets),
    origin: req.url.origin,
    resourceType: req.resourceType,
    persona: persona ?? null,
    requestHeaders,
    requestBody: reqBody ? reqBody.text : null,
    requestBodyTruncated: reqBody?.truncated ?? false,
    status: exchange.status,
    mediaType: exchange.mediaType,
    responseBody: respBody ? respBody.text : null,
    responseBodyTruncated: respBody?.truncated ?? false,
    frameworkRpc: isFrameworkRpcPost({ method: req.method, url: req.url, headers: req.headers }),
  }
}

/** The document that issued a sub-resource request: its `Referer` when in-grant, else the visit's page origin root. */
function requestPageUrl(site: WireTapSite, req: TappedRequest): string {
  const referer = headerValue(req.headers, 'referer')
  if (referer) {
    try {
      const page = new URL(referer)
      if (site.grant.canRead(page.origin)) return redact(page.href, site.secrets)
    } catch { /* fall back to the page origin */ }
  }
  return `${site.pageOrigin}/`
}

/** Forward an in-grant script chunk to the chunk sink (never passive asset-origin hydration). */
function emitJsChunk(site: WireTapSite, req: TappedRequest, exchange: Pick<BrokerExchangeResult, 'status' | 'body'>): void {
  if (!site.onJsChunk || !exchange.body || exchange.status < 200 || exchange.status >= 400) return
  if (req.resourceType !== 'script' && !/\.m?js$/i.test(req.url.pathname)) return
  const redacted = redact(exchange.body, site.secrets)
  const body = redacted.substring(0, jsChunkChars)
  try {
    const url = redact(req.url.href, site.secrets)
    site.onJsChunk({
      url, origin: req.url.origin, status: exchange.status, body, truncated: body.length < redacted.length,
      pageUrl: requestPageUrl(site, req),
    })
  } catch {
    // Sink failures never break the page.
  }
}

/** One immutable same-origin script response, replayed to later visits of the same run without a broker round trip. */
interface CachedStaticChunk {
  readonly status: number
  readonly mediaType: string
  readonly headers: Record<string, string>
  readonly body: string
}

interface StaticChunkCache {
  readonly entries: Map<string, CachedStaticChunk>
  chars: number
}

/** Keyed by the run's grant object (one per run / assignment), so a cache is collected with its run. */
const staticChunkCaches = new WeakMap<Grant, Map<string, StaticChunkCache>>()

function staticChunkCacheFor(grant: Grant, runId: string, create: boolean): StaticChunkCache | undefined {
  let byRun = staticChunkCaches.get(grant)
  if (!byRun && create) staticChunkCaches.set(grant, (byRun = new Map()))
  let cache = byRun?.get(runId)
  if (!cache && byRun && create) byRun.set(runId, (cache = { entries: new Map(), chars: 0 }))
  return cache
}

/** `Cache-Control` admits cross-visit reuse: `immutable`, or `public` + positive `max-age`, never private / no-store. */
function isImmutableCacheControl(value: string | undefined): boolean {
  if (!value) return false
  const directives = new Set(value.toLowerCase().split(',').map(d => d.trim().split('=')[0] ?? ''))
  if (directives.has('private') || directives.has('no-store') || directives.has('no-cache')) return false
  if (directives.has('immutable')) return true
  const maxAge = /max-age=(\d+)/i.exec(value)
  return directives.has('public') && Number(maxAge?.[1] ?? 0) > 0
}

/** Cache key for a same-origin, credential-free script GET (null when the request is not cache-eligible). */
function staticChunkKey(site: WireTapSite, req: TappedRequest, assetHydration: boolean): { runId: string; url: string } | null {
  const runId = site.brokerScope.runId
  if (!runId || assetHydration || req.method !== 'GET' || req.resourceType !== 'script') return null
  return req.url.origin === site.pageOrigin ? { runId, url: req.url.href } : null
}

function rememberStaticChunk(grant: Grant, key: { runId: string; url: string }, exchange: BrokerExchangeResult): void {
  if (exchange.status < 200 || exchange.status >= 300 || !exchange.body || rotatesJar(exchange)) return
  if (!isImmutableCacheControl(headerValue(exchange.respHeaders, 'cache-control'))) return
  const cache = staticChunkCacheFor(grant, key.runId, true)!
  if (cache.entries.has(key.url) || cache.entries.size >= STATIC_CHUNK_CACHE_ENTRIES) return
  if (cache.chars + exchange.body.length > STATIC_CHUNK_CACHE_CHARS) return
  cache.chars += exchange.body.length
  const headers = safeFulfillHeaders(exchange.respHeaders)
  cache.entries.set(key.url, { status: exchange.status, mediaType: exchange.mediaType, headers, body: exchange.body })
}

/** Serve a cached immutable chunk locally (chunk sink still sees it, stamped with this visit's page URL). */
async function serveCachedStaticChunk(
  route: WireTapRoute, site: WireTapSite, req: TappedRequest, assetHydration: boolean,
): Promise<boolean> {
  const key = staticChunkKey(site, req, assetHydration)
  const hit = key ? staticChunkCacheFor(site.grant, key.runId, false)?.entries.get(key.url) : undefined
  if (!hit) return false
  emitJsChunk(site, req, hit)
  await route.fulfill({ status: hit.status, headers: hit.headers, contentType: hit.mediaType, body: hit.body }).catch(() => undefined)
  return true
}

function failureDisposition(err: unknown): { disposition: OperationDisposition; reason: string } {
  if (err instanceof BrokerCircuitOpen) return { disposition: 'quarantined', reason: 'circuit_open' }
  if (err instanceof BrokerDenied) {
    return /budget|rate.?limit|quota/i.test(err.message)
      ? { disposition: 'budget_exhausted', reason: 'broker_budget' }
      : { disposition: 'denied_policy', reason: 'broker_denied' }
  }
  return { disposition: 'failed_network', reason: 'network_error' }
}

interface TappedRequest {
  readonly url: URL
  readonly method: string
  readonly headers: Record<string, string>
  readonly body: string | null
  readonly resourceType: string
}

type LedgerTap = (disposition: OperationDisposition, persona: string | undefined, denyReason?: string | null) => void

/** UI state that issued the request: the referring page route (SPA `pushState` updates it), else the request's own. */
function requestStateParts(req: TappedRequest, persona: string | undefined): string[] {
  let state = req.url
  const referer = Object.entries(req.headers).find(([k]) => k.toLowerCase() === 'referer')?.[1]
  if (referer) { try { state = new URL(referer) } catch { /* keep request URL */ } }
  return [persona ?? '', state.origin, state.pathname, state.hash.split('?')[0] ?? '']
}

/** Decode the intent BEFORE policy evaluation; returns the row recorder (null when unscoped to a run / passive). */
function openLedgerTap(site: WireTapSite, req: TappedRequest): LedgerTap | null {
  const runId = site.brokerScope.runId
  if (!runId || STATIC_RESOURCE_TYPES.has(req.resourceType)) return null
  const intent = decodeOperationIntent({ url: req.url, method: req.method, headers: req.headers, body: req.body, secrets: site.secrets })
  const ledger = operationLedgerForRun(runId)
  return (disposition, persona, denyReason) => {
    ledger.record(intent, {
      persona: persona ?? null,
      stateId: affordanceFingerprint(requestStateParts(req, persona)),
      disposition,
      ...(denyReason ? { denyReason } : {}),
      source: disposition === 'denied_policy' ? 'denied_intent' : 'wire',
    })
  }
}

async function sendThroughBroker(route: WireTapRoute, context: WireTapContext, site: WireTapSite, req: TappedRequest, assetHydration: boolean, persona: string | undefined, tap: LedgerTap | null): Promise<void> {
  const { url, method, resourceType } = req
  const forwardedHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(req.headers)) {
    // Host placeholders (wire-vault) never travel to the broker: it injects the persona's real credentials itself.
    if (forbiddenBrowserForwardHeaders.test(k) || v.includes(BROWSER_PLACEHOLDER_MARKER)) continue
    // Passive asset hydration never carries persona/tenant context (`x-*`) headers to a CDN origin.
    if (assetHydration && /^x-/i.test(k)) continue
    forwardedHeaders[k] = v
  }
  const scope = Object.fromEntries(Object.entries(site.brokerScope).filter(([, v]) => v !== undefined)) as DefinedBrokerScope
  const base = { method, url: '', origin: url.origin, resourceType }
  if (await serveCachedStaticChunk(route, site, req, assetHydration)) return
  try {
    const exchange = await site.broker.executeHttp({
      origin: url.origin,
      method: method as 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      pathAndQuery: url.pathname + url.search,
      headers: forwardedHeaders,
      ...(req.body !== null ? { body: req.body } : {}),
      ...(persona ? { persona } : {}),
      ...scope,
      // Documents keep their 3xx so Chromium follows natively and SPA routers hydrate at the real URL.
      followRedirects: resourceType !== 'document',
      secrets: site.secrets,
      timeoutMs: site.timeoutMs,
    }, assetHydration ? assetScopedGrant(site.grant, url.origin) : site.grant, site.signal)
    // Only responses that rotate the jar (`Set-Cookie`, incl. on followed hops) need a Playwright cookie mirror.
    if (!assetHydration && rotatesJar(exchange)) await mirrorJarCookies(context, site, persona, url.origin)
    tap?.('sent', persona)
    const cacheKey = staticChunkKey(site, req, assetHydration)
    if (cacheKey) rememberStaticChunk(site.grant, cacheKey, exchange)
    const redirectTarget = documentRedirectTarget(site, req, exchange)
    const previewEligible = url.origin === site.pageOrigin || (!assetHydration && site.grant.canRead(url.origin))
    let frame: WireTapCapturedFrame | undefined
    if (!assetHydration && previewEligible) {
      if (STATIC_RESOURCE_TYPES.has(resourceType)) emitJsChunk(site, req, exchange)
      else if (site.onCapturedFrame) {
        frame = buildCapturedFrame(site, req, forwardedHeaders, exchange, persona)
        try { site.onCapturedFrame(frame) } catch { /* sink failures never break the page */ }
      }
    }
    site.onRecord({
      ...base,
      url: redact(url.href, site.secrets),
      status: exchange.status,
      ...(isXhrRecord(req) ? captureXhrJsonBody(exchange, previewEligible, site.secrets, site.xhrBodyBudget) : {}),
    }, { url, exchange, assetHydration, ...(frame ? { frame } : {}) })
    await route.fulfill({
      status: exchange.status,
      headers: safeFulfillHeaders(exchange.respHeaders, redirectTarget),
      contentType: exchange.mediaType === 'unknown' ? 'application/octet-stream' : exchange.mediaType,
      body: exchange.body,
    }).catch(() => undefined)
  } catch (err) {
    const failure = failureDisposition(err)
    tap?.(failure.disposition, persona, failure.reason)
    site.onRecord({ ...base, url: redact(url.href, site.secrets), status: null }, { url, exchange: null, assetHydration, error: err })
    await route.abort('blockedbyclient').catch(() => undefined)
  }
}

/** The single interception pipeline shared by every scoped-browser context (see module doc). */
export async function interceptBrowserRequest(route: WireTapRoute, context: WireTapContext, deps: WireTapDeps, site: WireTapSite | null): Promise<void> {
  if (!site) { await route.abort('blockedbyclient').catch(() => undefined); return }
  const request = route.request()
  const rawUrl = request.url()
  if (rawUrl.startsWith('about:') || rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) {
    await route.fulfill({ status: 200, contentType: 'text/plain', body: '' }).catch(() => undefined)
    return
  }
  let url: URL
  try { url = new URL(rawUrl) } catch { await route.abort('blockedbyclient').catch(() => undefined); return }
  const req: TappedRequest = { url, method: request.method().toUpperCase(), headers: request.headers(), body: request.postData(), resourceType: request.resourceType() }
  const tap = openLedgerTap(site, req)
  const { grant } = site

  const apq = classifyApqTier1Negotiation({
    method: req.method, pathAndQuery: url.pathname + url.search, body: req.body, tier: site.tier,
    ...(site.apqVerifiedReadOnlyHashes ? { verifiedReadOnlyHashes: site.apqVerifiedReadOnlyHashes } : {}),
  })
  if (apq.kind === 'negotiate' && grant.canRead(url.origin)) {
    tap?.('negotiated', site.persona, 'apq_persisted_query_not_found')
    await route.fulfill({ status: 200, contentType: 'application/json', body: APQ_NOT_FOUND_BODY }).catch(() => undefined)
    return
  }

  const decision = deps.classify({
    method: req.method, url: rawUrl, body: req.body, tier: site.tier, canRead: origin => grant.canRead(origin),
    allowLocalLab: site.allowLocalLab, assetScope: site.assetScope, scopePolicy: grant.scopePolicy,
    headers: req.headers, ...(site.harvestMode ? { harvestMode: site.harvestMode } : {}),
  })
  const allowed = decision.allowed || (apq.kind === 'pass' && APQ_PASS_OVERRIDABLE_REASONS.has(decision.reason ?? ''))
  const assetHydration = allowed && decision.assetHydration
  const persona = allowed ? deps.resolvePersona({
    persona: site.persona, pageOrigin: site.pageOrigin, targetOrigin: url.origin, grant, assetHydration,
    resourceType: req.resourceType, requestHeaders: req.headers, validatedFetch: site.validatedFetch ?? null,
  }) : undefined
  let denyReason = allowed ? null : (decision.reason ?? 'denied')
  if (!denyReason && persona && site.readOnlyPrivileged && url.href !== site.readOnlyPrivileged.primaryHref) {
    denyReason = evaluateReadOnlyPrivilegedGuard({
      method: req.method, pathAndQuery: url.pathname + url.search, body: req.body, headers: req.headers,
      readOperation: decision.readOnlyGraphql || (req.method === 'POST' && isReadOnlyIntent(req)),
    }).reason
  }
  if (denyReason) {
    site.onDenied(url.origin)
    grant.audit('denied', url.origin)
    tap?.('denied_policy', persona ?? site.persona, denyReason)
    await route.abort('blockedbyclient').catch(() => undefined)
    return
  }
  await sendThroughBroker(route, context, site, req, assetHydration, persona, assetHydration ? null : tap)
}

/** Operation IR read-only verdict for a body-carrying request (GraphQL query, read-only tRPC/JSON-RPC). */
function isReadOnlyIntent(req: TappedRequest): boolean {
  return decodeOperationIntent({ url: req.url, method: req.method, headers: req.headers, body: req.body, secrets: [] }).isReadOperation
}

/** Install the router-history capture script and the ONE `context.route('**\/*')` handler for this context. */
export async function installWireTap(context: WireTapContext, deps: WireTapDeps, resolveSite: () => WireTapSite | null): Promise<void> {
  await context.addInitScript(routerTrailInitScript)
  await context.route('**/*', route => interceptBrowserRequest(route, context, deps, resolveSite()))
}

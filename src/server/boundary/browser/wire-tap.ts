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

export interface WireTapEvent {
  readonly url: URL
  /** Broker exchange; `null` when the broker failed / denied the request. */
  readonly exchange: BrokerExchangeResult | null
  readonly assetHydration: boolean
  readonly error?: unknown
}

export interface WireTapBrokerScope {
  readonly session?: string
  readonly sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup'
  readonly csrfBind?: CsrfBind
  readonly runId?: string
  readonly assignmentId?: string
  readonly traceId?: string
}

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

function safeFulfillHeaders(respHeaders: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(respHeaders)) {
    if (/^(?:transfer-encoding|content-encoding|content-length|connection|set-cookie)$/i.test(k)) continue
    out[k] = v
  }
  return out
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
  for (const [k, v] of Object.entries(req.headers)) if (!forbiddenBrowserForwardHeaders.test(k)) forwardedHeaders[k] = v
  const scope = Object.fromEntries(Object.entries(site.brokerScope).filter(([, v]) => v !== undefined)) as WireTapBrokerScope
  const base = { method, url: '', origin: url.origin, resourceType }
  try {
    const exchange = await site.broker.executeHttp({
      origin: url.origin,
      method: method as 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
      pathAndQuery: url.pathname + url.search,
      headers: forwardedHeaders,
      body: req.body ?? undefined,
      ...(persona ? { persona } : {}),
      ...scope,
      followRedirects: true,
      secrets: site.secrets,
      timeoutMs: site.timeoutMs,
    }, assetHydration ? assetScopedGrant(site.grant, url.origin) : site.grant, site.signal)
    if (!assetHydration) await mirrorJarCookies(context, site, persona, url.origin)
    tap?.('sent', persona)
    const previewEligible = url.origin === site.pageOrigin || (!assetHydration && site.grant.canRead(url.origin))
    site.onRecord({
      ...base,
      url: redact(url.href, site.secrets),
      status: exchange.status,
      ...(isXhrRecord(req) ? captureXhrJsonBody(exchange, previewEligible, site.secrets, site.xhrBodyBudget) : {}),
    }, { url, exchange, assetHydration })
    await route.fulfill({
      status: exchange.status,
      headers: safeFulfillHeaders(exchange.respHeaders),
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

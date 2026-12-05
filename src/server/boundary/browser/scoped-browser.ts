import { randomBytes } from 'node:crypto'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import type { BrowserBuiltinCheck } from '../../../replay-spec.ts'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import { BrokerDenied, RequestBroker } from '../transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../transport/broker.ts'
import { scanSecondOrderMarkers } from '../transport/canary-broker.ts'
import {
  formatChromiumSandboxError,
  isChromiumSandboxFailure,
  isInsecureNoSandboxEnabled,
  type PlaywrightChromiumLaunchOptions,
} from './launch.ts'
import { cookieRecordsFromHeader } from '../auth/persona-auth.ts'
import { buildPersonaBrowserAttachment, personaSecrets } from '../custody/vault.ts'
import { EgressGateway } from '../egress/gateway.ts'
import type { EgressLoopbackProxy, LoopbackProxyContextBinding } from '../egress/gateway.ts'
import { createEgressSanitizer } from '../egress/sanitizer.ts'
import {
  alignSeedCookieDomain,
  filterCookiesForOrigin,
  originLockInitScript,
  seededPoolKey,
  seedStorageInitScript,
} from './session-seed.ts'
import { installWireTap, isXhrRecord } from './wire-tap.ts'
import type { WireTapBrokerScope } from './wire-tap.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import type {
  HostExecutionAttestor,
  PlaywrightBindingSource,
  BrowserExecutionAttestation,
  PlaywrightPage,
  BrowserDomSinkTrace,
  BrowserVisitRequest,
  BrowserSessionBundle,
  BrowserInteractiveTraversalSummary,
  AssetOriginScope,
  PlaywrightBrowserLike,
  PlaywrightContext,
  BrowserVisitResult,
  BrowserXhrRecord,
  BrowserActionOutcome,
  BrowserFetchResult,
  BrowserSelectorResult,
  BrowserRedirectSummary,
  BrowserSessionStep,
  BrowserInteractiveAction,
  ScopedBrowserOptions,
} from './scoped-browser-types.ts'
import {
  isBrowserConnectPortAllowed,
  postMessageInstrumentationScript,
  installWebSocketGuard,
  launchChromium,
  buildDomSinkHookScript,
} from './scoped-browser-launch-guards.ts'
import { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import {
  classifyBrowserHttpRequest,
  wireTapDeps,
  validateSafeSelector,
  collectBundleSecrets,
  resolveBundleAllowedOrigins,
} from './scoped-browser-request-policy.ts'
import { isBrowserConnected, ScopedBrowserPool } from './scoped-browser-pool.ts'
import type { PooledRuntime, PooledVisitState } from './scoped-browser-pool.ts'
import {
  waitForBrowserSettle,
  recordPooledRequest,
  attachWebSocketCapture,
  hydrateContextSession,
} from './scoped-browser-context-capture.ts'
export type {
  BrowserSameSiteFetchRequest,
  BrowserSessionBundle,
  AssetOriginScope,
  BrowserInteractiveTraversalSummary,
  BrowserInteractiveAction,
  BrowserDomSinkTrace,
  BrowserActionOutcome,
  BrowserVisitRequest,
  BrowserSessionStep,
  BrowserFormSummary,
  BrowserXhrRecord,
  BrowserPostMessageSummary,
  BrowserSelectorResult,
  BrowserFetchResult,
  BrowserRedirectSummary,
  BrowserExecutionAttestation,
  BrowserVisitResult,
  PlaywrightBindingSource,
  PlaywrightCdpSession,
  PlaywrightBrowserLike,
  ScopedBrowserOptions,
  ChromiumLaunchOptions,
  PlaywrightWebSocketRoute,
  HostExecutionAttestor,
  BrowserRequestClassification,
  BrowserPoolStats,
} from './scoped-browser-types.ts'
export {
  chromiumLaunchArgs,
  buildChromiumLaunchOptions,
  browserSocketDenyScript,
  isBrowserConnectPortAllowed,
  installWebSocketGuard,
  launchChromium,
  buildDomSinkHookScript,
} from './scoped-browser-launch-guards.ts'
export {
  BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX,
  BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX,
  BrowserWirePlaceholderVault,
} from './scoped-browser-wire-vault.ts'
export {
  resolvePersonaForBrowserRequest,
  isAssetOriginAllowed,
  isReadOnlyGraphqlOperation,
  isReadOnlyRpcOperation,
  classifyBrowserHttpRequest,
  buildSoft404ProbePaths,
} from './scoped-browser-request-policy.ts'
export { waitForBrowserSettle } from './scoped-browser-context-capture.ts'
export type { BrowserWebSocketFrame, BrowserWebSocketRecord } from './scoped-browser-context-capture.ts'
export { formatChromiumSandboxError, isChromiumSandboxFailure, isInsecureNoSandboxEnabled }
export type { PlaywrightChromiumLaunchOptions }
export { filterCookiesForOrigin, originLockInitScript }

/** A cookie lifted from a persona session bundle; `httpOnly` is preserved for real hydration. */
export interface BrowserSeedCookie {
  name: string
  value: string
  domain: string
  path: string
  secure?: boolean
  httpOnly?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None'
  expires?: number
}

const maxBrowserTimeoutMs = 30_000
const maxDomSnippetChars = 16_384
const maxInteractiveActions = 20
const safeReadOnlyFetchMethods = new Set(['GET', 'HEAD', 'OPTIONS'])

/** Neutralise WebRTC constructors for target JS even if a platform ignores the launch flags. */
export const browserWebRtcGuardScript = `(() => {
  const deny = function () { throw new Error('WebRTC is disabled inside Kovo browser sessions.'); };
  for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'WebTransport']) {
    try { Object.defineProperty(window, name, { configurable: false, writable: false, value: deny }); } catch {}
  }
})();`

// ---------------------------------------------------------------------------------------------
// C-8: Host-minted isolated-world callback attestation (`page.exposeBinding`)
// ---------------------------------------------------------------------------------------------

/** Host-registered Playwright `page.exposeBinding` callback name for isolated execution attestation. */
export const KOVO_EXECUTION_ATTESTATION_BINDING = '__kovoAttestExecution'

const ATTESTATION_SINK_TAG_RE = /^[A-Za-z0-9_.:-]{1,64}$/

/** Mint a cryptographically random per-probe nonce on the host (never deterministic). */
export function mintExecutionAttestationNonce(): string {
  return `kovo_att_${randomBytes(16).toString('hex')}`
}

/**
 * Create a per-probe host-owned execution attestor. Client-side `console`, `document.title`,
 * DOM markers, and main-world global flags (`window.__kovoDomCanary`, `Object.prototype.*`)
 * can never flip `verified` without presenting the exact host-minted nonce through `exposeBinding`.
 */
export function createHostExecutionAttestor(options: {
  nonce?: string
  bindingName?: string
  expectedOrigin?: string | null
} = {}): HostExecutionAttestor {
  const providedNonce = typeof options.nonce === 'string' && options.nonce.trim().length >= 16
    ? options.nonce.trim()
    : null
  const nonce = providedNonce ?? mintExecutionAttestationNonce()
  const bindingName = options.bindingName && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(options.bindingName)
    ? options.bindingName
    : KOVO_EXECUTION_ATTESTATION_BINDING
  let expectedOrigin: string | null = null
  if (options.expectedOrigin) {
    try {
      expectedOrigin = new URL(options.expectedOrigin).origin
    } catch {
      expectedOrigin = null
    }
  }

  let verified = false
  let callbackCount = 0
  let rejectedAttempts = 0
  let frameOrigin: string | null = null
  let attestedAt: number | null = null
  const attestedSinks: string[] = []

  const handleBindingCall = (
    source: PlaywrightBindingSource | undefined,
    rawNonce: unknown,
    rawSink?: unknown,
  ): { attested: boolean } => {
    if (typeof rawNonce !== 'string' || !rawNonce || !constantTimeStringEqual(rawNonce, nonce)) {
      rejectedAttempts += 1
      return { attested: false }
    }
    let observedOrigin: string | null = null
    const rawFrameUrl = typeof source?.frame?.url === 'function' ? source.frame.url() : ''
    if (rawFrameUrl && /^https?:\/\//i.test(rawFrameUrl)) {
      try {
        observedOrigin = new URL(rawFrameUrl).origin
      } catch {
        rejectedAttempts += 1
        return { attested: false }
      }
      if (expectedOrigin && observedOrigin !== expectedOrigin) {
        rejectedAttempts += 1
        return { attested: false }
      }
    }
    verified = true
    callbackCount += 1
    attestedAt ??= Date.now()
    if (observedOrigin) frameOrigin = observedOrigin
    const sinkTag = typeof rawSink === 'string' && ATTESTATION_SINK_TAG_RE.test(rawSink)
      ? rawSink
      : 'binding:attested'
    if (attestedSinks.length < 32 && !attestedSinks.includes(sinkTag)) {
      attestedSinks.push(sinkTag)
    }
    return { attested: true }
  }

  const snapshot = (): BrowserExecutionAttestation => ({
    nonce,
    bindingName,
    verified,
    callbackCount,
    rejectedAttempts,
    attestedSinks: [...attestedSinks],
    frameOrigin,
    attestedAt,
  })

  return {
    nonce,
    bindingName,
    handleBindingCall,
    async attachToPage(page: PlaywrightPage): Promise<boolean> {
      if (typeof page.exposeBinding !== 'function') return false
      await page.exposeBinding(bindingName, (source, rawNonce, rawSink) =>
        handleBindingCall(source, rawNonce, rawSink))
      return true
    },
    snapshot,
    verifySinks(input = {}): string[] {
      return buildVerifiedTraceSinks({
        attestation: snapshot(),
        executedSentinels: input.executedSentinels,
        title: input.title,
        domSinkTraces: input.domSinkTraces,
      })
    },
  }
}

/**
 * C-8: Build verified `trace.sinks` strictly from host-attested `exposeBinding` callbacks.
 * Never maps unverified `executedSentinels`, `document.title`, `console` messages, or
 * main-world global flags into `trace.sinks` without a matching host-minted binding callback nonce.
 */
export function buildVerifiedTraceSinks(input: {
  attestation: BrowserExecutionAttestation | null | undefined
  executedSentinels?: readonly string[]
  title?: string | null
  domSinkTraces?: readonly BrowserDomSinkTrace[]
}): string[] {
  const att = input.attestation
  if (!att || att.verified !== true || att.callbackCount < 1 || !att.nonce || att.nonce.length < 16) {
    return []
  }
  const sinks = new Set<string>()
  for (const tag of att.attestedSinks) {
    if (typeof tag === 'string' && ATTESTATION_SINK_TAG_RE.test(tag)) sinks.add(tag)
  }
  if (sinks.size === 0) sinks.add('binding:attested')

  // Only include executedSentinels that explicitly match the host-minted binding nonce
  // AND only after the host binding callback itself has already verified the nonce.
  for (const sentinel of input.executedSentinels ?? []) {
    if (typeof sentinel !== 'string' || !sentinel) continue
    if (constantTimeStringEqual(sentinel, att.nonce)) {
      sinks.add('sentinel:attested')
      continue
    }
    const colonIdx = sentinel.lastIndexOf(':')
    if (colonIdx > 0) {
      const prefix = sentinel.slice(0, colonIdx)
      const suffix = sentinel.slice(colonIdx + 1)
      if (constantTimeStringEqual(suffix, att.nonce) && ATTESTATION_SINK_TAG_RE.test(prefix)) {
        sinks.add(`sentinel:${prefix}`)
      }
    }
  }
  return [...sinks]
}

function collectSecrets(req: BrowserVisitRequest, grant: Grant): NamedSecret[] {
  const out: NamedSecret[] = []
  if (grant.personas) out.push(...personaSecrets(grant.personas))
  if (grant.secrets) out.push(...grant.secrets)
  if (req.secrets) out.push(...req.secrets)
  return out
}

function hasDestructiveInput(text: string): boolean {
  if (containsDestructivePayload(text)) return true
  try {
    const decoded = decodeURIComponent(text.replaceAll('+', ' '))
    if (decoded !== text && containsDestructivePayload(decoded)) return true
  } catch {
    const plusDecoded = text.replaceAll('+', ' ')
    if (plusDecoded !== text && containsDestructivePayload(plusDecoded)) return true
  }
  return false
}

function normalizeSeedBundle(raw: unknown): BrowserSessionBundle | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const record = raw as Record<string, unknown>
  const hasShape = 'cookies' in record || 'localStorage' in record || 'sessionStorage' in record || 'initScript' in record
  if (!hasShape) return null
  const bundle: BrowserSessionBundle = {}
  if (Array.isArray(record.cookies)) {
    const cookies: BrowserSeedCookie[] = []
    for (const candidate of record.cookies.slice(0, 64)) {
      if (!candidate || typeof candidate !== 'object') continue
      const c = candidate as Record<string, unknown>
      if (typeof c.name !== 'string' || typeof c.value !== 'string' || typeof c.domain !== 'string') continue
      const expiresRaw = typeof c.expires === 'number' && Number.isFinite(c.expires) ? c.expires : undefined
      const sameSiteRaw = typeof c.sameSite === 'string' ? c.sameSite : undefined
      cookies.push({
        name: c.name.slice(0, 256),
        value: c.value.slice(0, 8192),
        domain: c.domain.slice(0, 255),
        path: typeof c.path === 'string' && c.path ? c.path.slice(0, 512) : '/',
        secure: c.secure === true,
        httpOnly: c.httpOnly === true,
        ...(sameSiteRaw === 'Strict' || sameSiteRaw === 'Lax' || sameSiteRaw === 'None' ? { sameSite: sameSiteRaw } : {}),
        // Playwright expects epoch seconds; accept millisecond timestamps defensively.
        ...(expiresRaw !== undefined ? { expires: Math.floor(expiresRaw > 1e12 ? expiresRaw / 1000 : expiresRaw) } : {}),
      })
    }
    if (cookies.length > 0) bundle.cookies = cookies
  }
  const normalizeStorage = (value: unknown): Record<string, string> | undefined => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 64)) {
      if (!k || typeof v !== 'string') continue
      out[k.slice(0, 256)] = v.slice(0, 8192)
    }
    return Object.keys(out).length > 0 ? out : undefined
  }
  const local = normalizeStorage(record.localStorage)
  const session = normalizeStorage(record.sessionStorage)
  if (local) bundle.localStorage = local
  if (session) bundle.sessionStorage = session
  if (typeof record.initScript === 'string' && record.initScript) bundle.initScript = record.initScript
  if (record.headers && typeof record.headers === 'object' && !Array.isArray(record.headers)) {
    const headers: Record<string, string> = {}
    for (const [k, v] of Object.entries(record.headers as Record<string, unknown>).slice(0, 32)) {
      if (typeof v === 'string' && !/[\r\n\0]/.test(k + v)) headers[k.slice(0, 128)] = v.slice(0, 4096)
    }
    if (Object.keys(headers).length > 0) bundle.headers = headers
  }
  return Object.keys(bundle).length > 0 ? bundle : null
}

/** Structural read of optional persona session material (legacy `headerType`/`value` sessions keep working). */
export function personaSessionBundle(grant: Grant, persona: string | undefined, origin?: string): BrowserSessionBundle | null {
  if (!persona) return null
  const resolved = grant.personas?.get(persona)
  if (!resolved) return null
  if (origin) {
    try {
      const attachment = buildPersonaBrowserAttachment(resolved, origin)
      if (attachment) {
        const cookies = attachment.cookies.map(cookie => ({
          name: cookie.name,
          value: cookie.value,
          domain: alignSeedCookieDomain(cookie, origin).domain,
          path: cookie.path,
          secure: cookie.secure,
          httpOnly: cookie.httpOnly,
          ...(cookie.sameSite ? { sameSite: cookie.sameSite } : {}),
          ...(cookie.expires !== undefined ? { expires: cookie.expires } : {}),
        }))
        const headers: Record<string, string> = { ...attachment.headers }
        // A cookie-auth persona stores a raw Cookie header. A pooled context must own the jar
        // instead: split the header into individual HttpOnly cookies and never forward it.
        const rawCookieHeader = headers.Cookie ?? headers.cookie
        if (rawCookieHeader) {
          if (cookies.length === 0) {
            for (const record of cookieRecordsFromHeader(rawCookieHeader, origin)) {
              cookies.push({
                name: record.name,
                value: record.value,
                domain: record.domain,
                path: record.path,
                secure: record.secure === true,
                httpOnly: record.httpOnly === true,
                ...(record.sameSite ? { sameSite: record.sameSite } : {}),
                ...(record.expires !== undefined ? { expires: record.expires } : {}),
              })
            }
          }
          delete headers.Cookie
          delete headers.cookie
        }
        return {
          ...(cookies.length > 0 ? { cookies } : {}),
          ...(attachment.storage?.localStorage ? { localStorage: attachment.storage.localStorage } : {}),
          ...(attachment.storage?.sessionStorage ? { sessionStorage: attachment.storage.sessionStorage } : {}),
          ...(attachment.initScript ? { initScript: attachment.initScript } : {}),
          ...(Object.keys(headers).length > 0 ? { headers } : {}),
        }
      }
    } catch {
      // Fall through to structural legacy material.
    }
  }
  const record = resolved as unknown as Record<string, unknown>
  for (const key of ['sessionBundle', 'bundle']) {
    const bundle = normalizeSeedBundle(record[key])
    if (bundle) return bundle
  }
  return normalizeSeedBundle({
    cookies: record.cookies,
    localStorage: record.localStorage,
    sessionStorage: record.sessionStorage,
  })
}

/**
 * Collect non-destructive SPA navigation affordances (tabs, drawers, pagination, filters, modals).
 * Form submits and destructive controls are excluded in read-only mode.
 */
async function collectInteractiveCandidates(page: PlaywrightPage): Promise<Array<{ selector: string; kind: string; text: string }>> {
  try {
    return await page.evaluate((readOnly: boolean) => {
      const destructive = /(?:^|\b)(?:delete|remove|destroy|drop|revoke|deactivate|logout|sign\s*out|pay|purchase|checkout|refund|charge|transfer|send|publish|deploy|reset|purge|wipe|approve|grant)(?:\b|$)/i
      const selectors = [
        '[role="tab"]',
        '[role="tablist"] [role="tab"]',
        '[data-testid*="tab" i]',
        '[data-test*="tab" i]',
        'a[rel="next"]',
        '[aria-label*="next" i]',
        '[data-testid*="pagination" i] a',
        '.pagination a',
        '[aria-expanded][aria-controls]',
        '[data-testid*="drawer" i] button',
        '[data-testid*="menu" i] button',
        '[data-testid*="filter" i] button',
        '[aria-haspopup="dialog"]',
        '[aria-haspopup="listbox"]',
        'button[aria-controls]',
      ]
      const cssPath = (el: Element): string => {
        const parts: string[] = []
        let node: Element | null = el
        let depth = 0
        while (node && node.nodeType === 1 && depth < 6) {
          let part = node.tagName.toLowerCase()
          const id = node.getAttribute('id')
          if (id && /^[A-Za-z][\w-]{0,63}$/.test(id)) { parts.unshift(`${part}#${id}`); break }
          const testId = node.getAttribute('data-testid')
          if (testId && /^[A-Za-z][\w-]{0,63}$/.test(testId)) { parts.unshift(`${part}[data-testid="${testId}"]`); break }
          const parent: Element | null = node.parentElement
          if (parent) {
            const siblings = Array.from(parent.children).filter(child => child.tagName === node!.tagName)
            if (siblings.length > 1) part += `:nth-of-type(${siblings.indexOf(node) + 1})`
          }
          parts.unshift(part)
          node = parent
          depth += 1
        }
        return parts.join(' > ')
      }
      const seen = new Set<string>()
      const out: Array<{ selector: string; kind: string; text: string }> = []
      for (const base of selectors) {
        let nodes: Element[] = []
        try { nodes = Array.from(document.querySelectorAll(base)) } catch { continue }
        for (const el of nodes.slice(0, 12)) {
          if (!(el instanceof HTMLElement)) continue
          if (el.closest('form') && readOnly) continue
          const tag = el.tagName.toLowerCase()
          if (readOnly && (tag === 'input' || tag === 'select' || tag === 'textarea')) continue
          if (readOnly && el.getAttribute('type') === 'submit') continue
          const text = (el.textContent || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().slice(0, 80)
          if (destructive.test(text)) continue
          const selector = cssPath(el)
          if (!selector || seen.has(selector)) continue
          seen.add(selector)
          out.push({ selector, kind: base, text })
          if (out.length >= 24) return out
        }
      }
      return out
    }, true)
  } catch {
    return []
  }
}

async function traverseInteractive(
  page: PlaywrightPage,
  opts: { maxClicks: number; readOnlyMode: boolean; timeoutMs: number; secrets: readonly NamedSecret[] },
): Promise<BrowserInteractiveTraversalSummary> {
  const candidates = await collectInteractiveCandidates(page)
  let clicked = 0
  let skipped = 0
  const visitedUrls: string[] = []
  for (const candidate of candidates) {
    if (clicked >= opts.maxClicks) break
    try {
      const before = page.url()
      if (typeof page.click === 'function') {
        await page.click(candidate.selector, { timeout: Math.min(2_500, opts.timeoutMs) })
      } else {
        await page.evaluate((selector: string) => {
          const el = document.querySelector(selector) as HTMLElement | null
          if (!el) throw new Error('candidate missing')
          el.click()
        }, candidate.selector)
      }
      await waitForBrowserSettle(page, Math.min(2_000, opts.timeoutMs))
      const after = page.url()
      clicked += 1
      if (after && after !== before && visitedUrls.length < 12) {
        visitedUrls.push(redact(after, [...opts.secrets]).slice(0, 512))
      }
    } catch {
      skipped += 1
    }
  }
  return {
    candidates: candidates.length,
    clicked,
    skipped: skipped + Math.max(0, candidates.length - clicked - skipped),
    visitedUrls,
    readOnlyMode: opts.readOnlyMode,
  }
}

export class ScopedBrowser extends ScopedBrowserPool implements AsyncDisposable {

  private async ensurePoolProxy(): Promise<EgressLoopbackProxy> {
    if (this.poolProxy) return this.poolProxy
    if (!this.poolProxyLaunch) {
      this.poolProxyLaunch = (async () => {
        try {
          // C5: The shared loopback proxy itself fails closed on default credentials; every pooled
          // BrowserContext registers its own random Proxy-Authorization credential + isolated policy
          // via `registerContextPolicy` so concurrent contexts NEVER union `allowLocalLab` or origins!
          const proxy = await EgressGateway.createLoopbackProxy({
            allowLocalLab: false,
            allowOrigin: () => ({
              allowed: false,
              reason: 'Pooled browser proxy requires per-context Proxy-Authorization credentials.',
            }),
            ...(this.options.proxyResolveHost ? { resolveHost: this.options.proxyResolveHost } : {}),
          })
          this.poolProxy = proxy
          return proxy
        } catch (err) {
          this.poolProxyLaunch = null
          throw err
        }
      })()
    }
    return await this.poolProxyLaunch
  }

  private async createVisitLoopbackProxy(params: {
    grant: Grant
    tier: number
    allowLocalLab: boolean
    assetScope?: AssetOriginScope
    wireVault?: BrowserWirePlaceholderVault
    getBlockedOrigins: () => Set<string>
  }): Promise<EgressLoopbackProxy> {
    const { grant, tier, allowLocalLab, assetScope, wireVault, getBlockedOrigins } = params
    return await EgressGateway.createLoopbackProxy({
      allowLocalLab,
      ...(grant.scopePolicy ? { scopePolicy: grant.scopePolicy } : {}),
      allowConnectPort: (port, hostname) => isBrowserConnectPortAllowed({
        port,
        hostname,
        grant,
        allowLocalLab,
        assetScope,
      }),
      allowOrigin: (origin, method, url) => {
        const decision = classifyBrowserHttpRequest({
          method: method === 'CONNECT' ? 'GET' : method,
          url: url.href,
          tier,
          canRead: o => grant.canRead(o),
          allowLocalLab,
          assetScope,
          scopePolicy: grant.scopePolicy,
        })
        if (decision.allowed) return true
        if (method === 'CONNECT' && allowLocalLab && url.protocol === 'https:') {
          const httpDecision = classifyBrowserHttpRequest({
            method: 'GET',
            url: url.href.replace(/^https:/i, 'http:'),
            tier,
            canRead: o => grant.canRead(o),
            allowLocalLab,
            assetScope,
            scopePolicy: grant.scopePolicy,
          })
          if (httpDecision.allowed) return true
        }
        return { allowed: false, reason: decision.reason ?? `Browser proxy denied origin "${origin}".` }
      },
      ...(wireVault
        ? {
            transformRequestHeaders: (url, headers) =>
              wireVault.substituteWireHeaders(url, headers, origin => grant.canRead(origin)),
          }
        : {}),
      ...(this.options.proxyResolveHost ? { resolveHost: this.options.proxyResolveHost } : {}),
      onDenied: event => {
        if (event.origin) getBlockedOrigins().add(event.origin)
        try { grant.audit('denied', event.origin || event.url) } catch { /* ignore */ }
      },
    })
  }

  private async resolveBundle(req: BrowserVisitRequest, grant: Grant, origin: string): Promise<BrowserSessionBundle | null> {
    if (req.sessionBundle) return normalizeSeedBundle(req.sessionBundle)
    // v6-auth: composite bundle (HttpOnly cookies, headers, persisted web storage) is the default
    // seeding source; legacy `headerType`/`value` sessions still resolve through the same helper.
    const fromVault = personaSessionBundle(grant, req.persona, origin)
    if (fromVault) return fromVault
    if (this.options.resolveSessionBundle && req.persona) {
      try {
        const resolved = await this.options.resolveSessionBundle(req.persona, origin)
        const bundle = normalizeSeedBundle(resolved)
        if (bundle) return bundle
      } catch {
        // No bundle available; context is seeded with broker jar cookies only.
      }
    }
    return null
  }

  private async ensurePooledContext(
    browser: PlaywrightBrowserLike,
    req: BrowserVisitRequest,
    initialOrigin: string,
    bundle: BrowserSessionBundle | null,
    signal?: AbortSignal,
  ): Promise<PooledRuntime> {
    // H9: `initialOrigin` in the key keeps cookies/initScripts/storage per origin; the seed fingerprint retires pre-refresh tokens.
    const { key, storageSeed } = seededPoolKey(`${req.runId ?? 'default'}::${req.persona ? `persona:${req.persona}` : 'anonymous'}::${initialOrigin}`, bundle, initialOrigin)
    const existing = this.pooled.get(key)
    if (existing && !existing.closed && !existing.closeOnRelease) {
      existing.lastUsed = Date.now()
      return existing
    }
    // H-24: Dedupe concurrent first-use creation with a promise map so no BrowserContext is orphaned.
    const pending = this.pooledPending.get(key)
    if (pending) {
      const created = await pending
      if (!created.closed && !created.closeOnRelease) return created
    }

    const createPromise = (async (): Promise<PooledRuntime> => {
      await this.reservePoolCreationSlot(signal)
      let slotReserved = true
      try {
        const activeBrowser = isBrowserConnected(browser) ? browser : await this.ensurePoolBrowser()
        const poolProxy = await this.ensurePoolProxy()
      const wireVault = new BrowserWirePlaceholderVault()
      const runtime: PooledRuntime = {
        key,
        runId: req.runId,
        origin: initialOrigin,
        context: undefined as unknown as PlaywrightContext,
        page: undefined as unknown as PlaywrightPage,
        proxyBinding: undefined as unknown as LoopbackProxyContextBinding,
        wireVault,
        sockets: new Map(),
        cdp: null,
        active: null,
        activeGrant: null,
        activeAllowLocalLab: false,
        activeAttestor: null,
        activeLeases: 0,
        leaseOwner: null,
        leaseQueue: [],
        closeOnRelease: false,
        closed: false,
        lastUsed: Date.now(),
      }

      // C5 + H-8: Dedicated per-context Proxy-Authorization credential + policy scoped strictly
      // to THIS runtime, with allowlisted-origin HttpOnly cookie / Authorization wire placeholder swap.
      const proxyBinding = poolProxy.registerContextPolicy({
        allowLocalLab: () => Boolean(runtime.active && runtime.activeAllowLocalLab),
        scopePolicy: () => runtime.activeGrant?.scopePolicy,
        allowConnectPort: (port, hostname) => {
          if (!runtime.active || !runtime.activeGrant) return false
          return isBrowserConnectPortAllowed({
            port,
            hostname,
            grant: runtime.activeGrant,
            allowLocalLab: runtime.activeAllowLocalLab,
            assetScope: runtime.active.assetScope,
          })
        },
        allowOrigin: (origin, method, url) => {
          if (!runtime.active || !runtime.activeGrant) {
            return {
              allowed: false,
              reason: 'Browser proxy denied request without an active visit grant.',
            }
          }
          const decision = classifyBrowserHttpRequest({
            method: method === 'CONNECT' ? 'GET' : method,
            url: url.href,
            tier: runtime.active.tier,
            canRead: o => runtime.activeGrant!.canRead(o),
            allowLocalLab: runtime.activeAllowLocalLab,
            assetScope: runtime.active.assetScope,
            scopePolicy: runtime.activeGrant.scopePolicy,
          })
          if (decision.allowed) return true
          if (method === 'CONNECT' && runtime.activeAllowLocalLab && url.protocol === 'https:') {
            const httpDecision = classifyBrowserHttpRequest({
              method: 'GET',
              url: url.href.replace(/^https:/i, 'http:'),
              tier: runtime.active.tier,
              canRead: o => runtime.activeGrant!.canRead(o),
              allowLocalLab: runtime.activeAllowLocalLab,
              assetScope: runtime.active.assetScope,
              scopePolicy: runtime.activeGrant.scopePolicy,
            })
            if (httpDecision.allowed) return true
          }
          return {
            allowed: false,
            reason: decision.reason ?? `Browser proxy denied out-of-scope origin "${origin}".`,
          }
        },
        transformRequestHeaders: (url, headers) =>
          runtime.wireVault.substituteWireHeaders(
            url,
            headers,
            origin => Boolean(runtime.active && runtime.activeGrant?.canRead(origin)),
          ),
        ...(this.options.proxyResolveHost ? { resolveHost: this.options.proxyResolveHost } : {}),
        onDenied: event => {
          if (!runtime.active || !runtime.activeGrant) return
          if (event.origin) runtime.active.blockedOrigins.add(event.origin)
          try { runtime.activeGrant.audit('denied', event.origin || event.url) } catch { /* ignore */ }
        },
      })
      runtime.proxyBinding = proxyBinding

      let context: PlaywrightContext
      try {
        context = await activeBrowser.newContext({
          ignoreHTTPSErrors: false,
          javaScriptEnabled: true,
          bypassCSP: false,
          serviceWorkers: 'block',
          proxy: proxyBinding.proxyConfig,
          userAgent: 'Kovo/6 pooled scoped inspector',
        })
      } catch (err) {
        proxyBinding.unregister()
        wireVault.clear()
        throw err
      }
      runtime.context = context
      this.poolStats.contextsCreated += 1

      await context.addInitScript(postMessageInstrumentationScript)
      await context.addInitScript(browserWebRtcGuardScript)
      await installWebSocketGuard(context, {
        canRead: origin => Boolean(runtime.activeGrant?.canRead(origin)),
        allowLocalLab: () => runtime.activeAllowLocalLab,
        scopePolicy: () => runtime.activeGrant?.scopePolicy,
        allowedPorts: () => runtime.activeGrant?.allowedPorts,
        allowConnectPort: (port, hostname) => {
          if (!runtime.activeGrant) return false
          return isBrowserConnectPortAllowed({
            port,
            hostname,
            grant: runtime.activeGrant,
            allowLocalLab: runtime.activeAllowLocalLab,
            assetScope: runtime.active?.assetScope,
          })
        },
        audit: (decision, origin) => { runtime.activeGrant?.audit(decision, origin) },
      })
      if (storageSeed) await context.addInitScript(storageSeed)

      await installWireTap(context, wireTapDeps, () => {
        const state = runtime.active, grant = runtime.activeGrant
        if (!state || !grant) return null
        return {
          broker: this.broker, grant, tier: state.tier, allowLocalLab: runtime.activeAllowLocalLab, assetScope: state.assetScope,
          pageOrigin: state.origin, persona: state.persona, validatedFetch: state.validatedFetch,
          brokerScope: {
            session: state.session, sessionGroupRole: state.sessionGroupRole as WireTapBrokerScope['sessionGroupRole'], csrfBind: state.csrfBind,
            runId: state.runId, assignmentId: state.assignmentId, traceId: state.traceId,
          },
          secrets: state.secrets, timeoutMs: 20_000, signal: state.signal ?? AbortSignal.timeout(25_000), xhrBodyBudget: state.xhrBodyBudget,
          readOnlyPrivileged: state.readOnlyPrivileged,
          onDenied: origin => { state.blockedOrigins.add(origin) },
          onRecord: (rec, ev) => recordPooledRequest(state, rec, ev),
        }
      })

      runtime.page = await context.newPage()
      this.poolStats.pagesCreated += 1
      // C-8: Register isolated-world host binding once per pooled page delegating to the active per-visit attestor.
      if (typeof runtime.page.exposeBinding === 'function') {
        await runtime.page.exposeBinding(KOVO_EXECUTION_ATTESTATION_BINDING, (source, rawNonce, rawSink) => {
          const attestor = runtime.activeAttestor
          if (!attestor) return { attested: false }
          return attestor.handleBindingCall(source, rawNonce, rawSink)
        })
      }
      runtime.page.on('console', msg => {
        const state = runtime.active
        if (!state || state.consoleMessages.length >= 50) return
        const type = msg.type()
        if (type !== 'error' && type !== 'warning') return
        state.consoleMessages.push({ type, text: redact(msg.text(), state.secrets).slice(0, 500) })
      })
      runtime.page.on('pageerror', err => {
        const state = runtime.active
        if (!state || state.consoleMessages.length >= 50) return
        state.consoleMessages.push({ type: 'error', text: redact(err.message || String(err), state.secrets).slice(0, 500) })
      })
      if (this.options.captureWebSockets !== false) {
        runtime.cdp = await attachWebSocketCapture(context, runtime.page, runtime.sockets, [])
      }
      this.pooled.set(key, runtime)
      this.retireStaleSeedRuntimes(key)
      slotReserved = false
      this.pooledCreating = Math.max(0, this.pooledCreating - 1)
      return runtime
      } finally {
        if (slotReserved) {
          this.pooledCreating = Math.max(0, this.pooledCreating - 1)
          this.notifyPoolSlotWaiters()
        }
      }
    })()

    this.pooledPending.set(key, createPromise)
    try {
      return await createPromise
    } finally {
      if (this.pooledPending.get(key) === createPromise) {
        this.pooledPending.delete(key)
      }
    }
  }

  /**
   * Visit a sequence of pages through one pooled Chromium and one BrowserContext per `(runId, persona, origin)`.
   * Contexts are leased per-visit with serialization protection, never evicting active contexts from
   * concurrent runs. Call `releaseRun(runId)` on run disposal to cleanly close that run's contexts.
   */
  async visitPages(
    requests: readonly BrowserVisitRequest[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult[]> {
    const tier = grant.tier ?? 1
    if (tier === 0) throw new BrokerDenied('Scoped browser inspection is disabled in Tier 0 (offline prepared mode).')
    if (!Array.isArray(requests) || requests.length === 0) return []
    const results: BrowserVisitResult[] = []
    const allowLocalLab = grantAllowsLocalLab(grant)

    for (const req of requests) {
      signal.throwIfAborted()
      const browser = await this.ensurePoolBrowser()
      const initialOrigin = new URL(req.origin).origin
      if (!req.pathAndQuery.startsWith('/') || req.pathAndQuery.startsWith('//') || /[\r\n\0]/.test(req.pathAndQuery)) {
        grant.audit('denied', initialOrigin)
        throw new BrokerDenied('Invalid browser visit path.')
      }
      if (hasDestructiveInput(req.pathAndQuery)) {
        grant.audit('denied', initialOrigin)
        throw new BrokerDenied('Browser visit blocked by destructive-payload denylist.')
      }
      const targetUrl = new URL(req.pathAndQuery, initialOrigin)
      if (targetUrl.origin !== initialOrigin || !grant.canRead(initialOrigin)) {
        grant.audit('denied', initialOrigin)
        throw new BrokerDenied('Browser destination is outside the current assignment scope.')
      }
      if (req.selector !== undefined) validateSafeSelector(req.selector, initialOrigin, grant)
      const actions = (req.actions ?? []).slice(0, maxInteractiveActions)
      for (const action of actions) {
        if (action.type === 'fill' || action.type === 'select_option') {
          validateSafeSelector(action.selector, initialOrigin, grant)
          if (action.value.length > 2048 || hasDestructiveInput(action.value)) {
            grant.audit('denied', initialOrigin)
            throw new BrokerDenied(`Browser ${action.type} value blocked by destructive-payload denylist or length limit.`)
          }
        } else if (action.type === 'click' || action.type === 'wait_for_selector') {
          validateSafeSelector(action.selector, initialOrigin, grant)
        }
      }

      const started = Date.now()
      const timeoutMs = Math.max(2_000, Math.min(req.timeoutMs ?? maxBrowserTimeoutMs, maxBrowserTimeoutMs))
      const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
      const secrets = [...collectSecrets(req, grant), ...this.broker.getRegisteredSecrets()]
      const bundle = await this.resolveBundle(req, grant, initialOrigin)
      secrets.push(...collectBundleSecrets(bundle))
      const allowedOrigins = resolveBundleAllowedOrigins(grant, req.persona, initialOrigin)

      // Acquire pooled runtime + exclusive per-runtime lease (retrying once if an idle entry closed mid-wait
      // or the underlying Chromium disconnected and relaunched).
      let runtime = await this.ensurePooledContext(browser, req, initialOrigin, bundle, deadline)
      let leaseOwner: symbol
      try {
        leaseOwner = await this.acquireRuntimeLease(runtime, deadline)
      } catch (err) {
        if (runtime.closed && !deadline.aborted) {
          const freshBrowser = await this.ensurePoolBrowser()
          runtime = await this.ensurePooledContext(freshBrowser, req, initialOrigin, bundle, deadline)
          leaseOwner = await this.acquireRuntimeLease(runtime, deadline)
        } else {
          throw err
        }
      }

      const attestor = createHostExecutionAttestor({
        nonce: req.attestationNonce,
        expectedOrigin: initialOrigin,
      })

      const state: PooledVisitState = {
        origin: initialOrigin,
        targetHref: targetUrl.href,
        ...(req.persona ? { persona: req.persona } : {}),
        ...(req.session ? { session: req.session } : {}),
        ...(req.sessionGroupRole ? { sessionGroupRole: req.sessionGroupRole } : {}),
        ...(req.csrfBind ? { csrfBind: req.csrfBind } : {}),
        ...(req.runId ? { runId: req.runId } : {}),
        ...(req.assignmentId ? { assignmentId: req.assignmentId } : {}),
        ...(req.traceId ? { traceId: req.traceId } : {}),
        tier,
        secrets,
        assetScope: this.assetScopeFor(req) ?? {},
        validatedFetch: null,
        exchanges: [],
        exchangeIds: [],
        xhrRequests: [],
        allRequests: [],
        xhrBodyBudget: { chars: 0 },
        blockedOrigins: new Set(),
        consoleMessages: [],
        primaryNavigationError: null,
        readOnlyPrivileged: tier <= 1 && req.readOnlyMode !== false ? { primaryHref: targetUrl.href } : null,
        ...(req.onExchange ? { onExchange: req.onExchange } : {}),
        signal: deadline,
      }

      try {
        await hydrateContextSession(runtime.context, bundle, initialOrigin, runtime.wireVault, allowedOrigins)
        runtime.active = state
        runtime.activeGrant = grant
        runtime.activeAllowLocalLab = allowLocalLab
        runtime.activeAttestor = attestor
        runtime.lastUsed = Date.now()
        runtime.sockets.clear()

        let navResponse: { status(): number } | null
        try {
          navResponse = await runtime.page.goto(targetUrl.href, {
            waitUntil: 'domcontentloaded',
            timeout: Math.max(2_000, timeoutMs - (Date.now() - started)),
          })
        } catch (navErr) {
          if (state.primaryNavigationError instanceof Error) {
            throw state.primaryNavigationError
          }
          throw navErr
        }
        if (state.primaryNavigationError && state.exchanges.length === 0) {
          throw state.primaryNavigationError
        }
        if (req.waitForNetworkIdle !== false) {
          await waitForBrowserSettle(runtime.page, Math.max(500, timeoutMs - (Date.now() - started) - 250))
        } else if ((req.waitAfterLoadMs ?? 0) > 0) {
          await runtime.page.waitForTimeout(Math.min(req.waitAfterLoadMs ?? 0, 5_000))
        }
        let interactiveTraversal: BrowserInteractiveTraversalSummary | undefined
        const traversal = req.interactiveTraversal
        if (traversal) {
          const readOnlyMode = req.readOnlyMode !== false
          const maxClicks = typeof traversal === 'object' ? Math.max(1, Math.min(traversal.maxClicks ?? 6, 12)) : 6
          interactiveTraversal = await traverseInteractive(runtime.page, {
            maxClicks,
            readOnlyMode,
            timeoutMs: Math.max(1_000, timeoutMs - (Date.now() - started)),
            secrets,
          })
          await waitForBrowserSettle(runtime.page, Math.max(500, timeoutMs - (Date.now() - started) - 250))
        }

        const snapshot = await runtime.page.evaluate(() => {
          const probe = (window as unknown as {
            __kovoBrowserProbe?: { handlers: Array<{ preview: string; checksOrigin: boolean }>; hasOnMessage: boolean; observedEvents: number }
          }).__kovoBrowserProbe
          const domHtml = document.documentElement?.outerHTML ?? ''
          const links = [...new Set(Array.from(document.querySelectorAll('a[href]')) // dedupe BEFORE the physical cap
            .map(el => el.getAttribute('href') || '').filter(Boolean))].slice(0, 160)
          const forms = Array.from(document.querySelectorAll('form')).slice(0, 40).map(form => ({
            action: form.getAttribute('action') || '',
            method: (form.getAttribute('method') || 'GET').toUpperCase(),
            inputNames: Array.from(form.querySelectorAll('input, select, textarea'))
              .map(el => el.getAttribute('name') || el.getAttribute('id') || '').filter(Boolean).slice(0, 30),
          }))
          const cookieNames = (document.cookie || '').split(';').map(pair => pair.split('=', 1)[0]?.trim() || '').filter(Boolean).slice(0, 64)
          let localStorageKeys: string[] = []
          let sessionStorageKeys: string[] = []
          try { localStorageKeys = Object.keys(window.localStorage).slice(0, 64) } catch { /* opaque origin */ }
          try { sessionStorageKeys = Object.keys(window.sessionStorage).slice(0, 64) } catch { /* opaque origin */ }
          return {
            domHtml,
            links,
            forms,
            cookieNames,
            localStorageKeys,
            sessionStorageKeys,
            postMessageListeners: {
              count: probe?.handlers.length ?? 0,
              hasOnMessage: Boolean(probe?.hasOnMessage),
              handlers: (probe?.handlers ?? []).slice(0, 30),
              observedEvents: probe?.observedEvents ?? 0,
              canaryHandledWithoutOriginCheck: false,
            },
          }
        })

        const finalUrlRaw = runtime.page.url()
        const runtimeSecrets = [...secrets, ...this.broker.getRegisteredSecrets()]
        const egress = createEgressSanitizer({ secrets: runtimeSecrets })
        const finalUrl = egress.redactText(finalUrlRaw, 'browser_result')
        const title = egress.redactText(await runtime.page.title().catch(() => ''), 'browser_result').slice(0, 300)
        let finalOrigin = initialOrigin
        try { finalOrigin = new URL(finalUrlRaw).origin } catch { /* keep initial */ }
        const primaryExchange = state.exchanges[0]
        const redirectOrigins = primaryExchange?.redirectOrigins ?? [initialOrigin]
        const initialRedactedUrl = egress.redactText(targetUrl.href, 'browser_result')
        const webSockets = [...runtime.sockets.values()].map(socket => ({
          ...socket,
          frames: socket.frames.map(frame => ({ ...frame, preview: egress.redactText(frame.preview, 'browser_result') })),
        }))
        if (webSockets.length > 0) {
          for (const socket of webSockets) {
            if (state.allRequests.length >= 200) break
            state.allRequests.push({
              method: 'GET',
              url: socket.url,
              origin: socket.origin || finalOrigin,
              resourceType: 'websocket',
              status: socket.handshakeStatus,
            })
          }
        }
        const attestation = attestor.snapshot()
        const attestedSinks = buildVerifiedTraceSinks({ attestation })
        results.push(egress.sanitizeBrowserResult({
          origin: initialOrigin,
          finalUrl,
          title,
          status: navResponse ? navResponse.status() : (primaryExchange?.status ?? null),
          domSnippet: egress.redactText(snapshot.domHtml, 'browser_result').slice(0, maxDomSnippetChars),
          links: [...new Set(snapshot.links.map(link => egress.redactText(link, 'browser_result')))].slice(0, 160),
          forms: snapshot.forms,
          xhrRequests: state.xhrRequests.slice(0, 100),
          allRequests: state.allRequests.slice(0, 200),
          blockedOrigins: [...state.blockedOrigins].slice(0, 100),
          consoleMessages: state.consoleMessages,
          postMessageListeners: {
            ...snapshot.postMessageListeners,
            handlers: snapshot.postMessageListeners.handlers.map(handler => ({
              preview: egress.redactText(handler.preview, 'browser_result'),
              checksOrigin: handler.checksOrigin,
            })),
          },
          cookieNames: snapshot.cookieNames,
          localStorageKeys: snapshot.localStorageKeys,
          sessionStorageKeys: snapshot.sessionStorageKeys,
          canaryCheck: {
            token: req.canaryToken ?? null,
            triggered: attestation.verified,
            detail: attestation.verified ? 'Host-attested isolated binding callback verified.' : null,
            attested: attestation.verified,
            nonce: attestation.nonce,
          },
          attestation,
          attestedSinks,
          domSinkTraces: [],
          ...(interactiveTraversal ? { interactiveTraversal } : {}),
          ...(webSockets.length > 0 ? { webSockets } : {}),
          selectorResult: null,
          fetchResult: null,
          redirectSummary: {
            initialUrl: initialRedactedUrl,
            finalUrl,
            redirected: finalUrl !== initialRedactedUrl || redirectOrigins.length > 1,
            finalOrigin,
            redirectOrigins,
            blockedRedirectAttempt: state.blockedOrigins.size > 0,
          },
          exchangeIds: state.exchangeIds,
          exchanges: state.exchanges,
          durationMs: Date.now() - started,
        }))
      } finally {
        await this.releaseRuntimeLease(runtime, leaseOwner)
      }
    }
    return results
  }

  async visitPage(req: BrowserVisitRequest, grant: Grant, signal: AbortSignal): Promise<BrowserVisitResult> {
    const tier = grant.tier ?? 1
    if (tier === 0) throw new BrokerDenied('Scoped browser inspection is disabled in Tier 0 (offline prepared mode).')

    const initialOrigin = new URL(req.origin).origin
    if (!req.pathAndQuery.startsWith('/') || req.pathAndQuery.startsWith('//') || /[\r\n\0]/.test(req.pathAndQuery)) {
      grant.audit('denied', initialOrigin)
      throw new BrokerDenied('Invalid browser visit path.')
    }
    if (hasDestructiveInput(req.pathAndQuery)) {
      grant.audit('denied', initialOrigin)
      throw new BrokerDenied('Browser visit blocked by destructive-payload denylist.')
    }
    const targetUrl = new URL(req.pathAndQuery, initialOrigin)
    if (targetUrl.origin !== initialOrigin || !grant.canRead(initialOrigin)) {
      grant.audit('denied', initialOrigin)
      throw new BrokerDenied('Browser destination is outside the current assignment scope.')
    }

    if (req.selector !== undefined) {
      validateSafeSelector(req.selector, initialOrigin, grant)
    }
    if (req.postMessagePayload !== undefined && hasDestructiveInput(JSON.stringify(req.postMessagePayload))) {
      grant.audit('denied', initialOrigin)
      throw new BrokerDenied('Browser postMessage payload blocked by destructive-payload denylist.')
    }

    // Validate all interactive actions up-front
    const actions = (req.actions ?? []).slice(0, maxInteractiveActions)
    for (const action of actions) {
      if (action.type === 'fill' || action.type === 'select_option') {
        validateSafeSelector(action.selector, initialOrigin, grant)
        if (action.value.length > 2048 || hasDestructiveInput(action.value)) {
          grant.audit('denied', initialOrigin)
          throw new BrokerDenied(`Browser ${action.type} value blocked by destructive-payload denylist or length limit.`)
        }
      } else if (action.type === 'click' || action.type === 'wait_for_selector') {
        validateSafeSelector(action.selector, initialOrigin, grant)
      }
    }

    let validatedFetch: { url: string; origin: string; method: 'GET' | 'HEAD' | 'OPTIONS'; credentials: 'include' | 'same-origin' | 'omit' } | null = null
    if (req.sameSiteFetch) {
      const fetchOrigin = new URL(req.sameSiteFetch.origin).origin
      const fetchPath = req.sameSiteFetch.pathAndQuery
      const fetchMethod = (req.sameSiteFetch.method ?? 'GET').toUpperCase() as 'GET' | 'HEAD' | 'OPTIONS'
      if (!safeReadOnlyFetchMethods.has(fetchMethod)) {
        grant.audit('denied', fetchOrigin)
        throw new BrokerDenied('Browser sameSiteFetch only permits read-only GET/HEAD/OPTIONS methods.')
      }
      if (!fetchPath.startsWith('/') || fetchPath.startsWith('//') || /[\r\n\0]/.test(fetchPath) || hasDestructiveInput(fetchPath)) {
        grant.audit('denied', fetchOrigin)
        throw new BrokerDenied('Invalid or blocked browser sameSiteFetch path.')
      }
      const fetchUrl = new URL(fetchPath, fetchOrigin)
      if (fetchUrl.origin !== fetchOrigin || !grant.canRead(fetchOrigin)) {
        grant.audit('denied', fetchOrigin)
        throw new BrokerDenied('Browser sameSiteFetch target is outside approved scope.')
      }
      validatedFetch = {
        url: fetchUrl.href,
        origin: fetchOrigin,
        method: fetchMethod,
        credentials: req.sameSiteFetch.credentials ?? 'include',
      }
    }

    const started = Date.now()
    const timeoutMs = Math.max(2_000, Math.min(req.timeoutMs ?? maxBrowserTimeoutMs, maxBrowserTimeoutMs))
    const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
    deadline.throwIfAborted()

    const secrets = [...collectSecrets(req, grant), ...this.broker.getRegisteredSecrets()]
    const allowLocalLab = grantAllowsLocalLab(grant)
    const secondOrderStorage = this.options.storage ?? grant.storage ?? this.broker.getStorage()
    const exchanges: BrokerExchangeResult[] = []
    const exchangeIds: string[] = []
    const xhrRequests: BrowserXhrRecord[] = []
    const allRequests: BrowserXhrRecord[] = []
    const xhrBodyBudget = { chars: 0 }
    const blockedOrigins = new Set<string>()
    const consoleMessages: Array<{ type: 'error' | 'warning'; text: string }> = []
    const xhrWaiters: Array<(rec: BrowserXhrRecord) => void> = []

    const bundle = req.sessionBundle ? normalizeSeedBundle(req.sessionBundle) : null
    if (bundle) secrets.push(...collectBundleSecrets(bundle))
    const allowedOrigins = resolveBundleAllowedOrigins(grant, req.persona, initialOrigin)
    const wireVault = new BrowserWirePlaceholderVault()
    const attestor = createHostExecutionAttestor({
      nonce: req.attestationNonce,
      expectedOrigin: initialOrigin,
    })
    const loopbackProxy = await this.createVisitLoopbackProxy({
      grant,
      tier,
      allowLocalLab,
      assetScope: this.assetScopeFor(req),
      wireVault,
      getBlockedOrigins: () => blockedOrigins,
    })
    const browser = await (this.options.launchBrowser ? this.options.launchBrowser() : launchChromium())
    let context: PlaywrightContext | undefined
    let page: PlaywrightPage | undefined
    let closed = false

    const forceClose = async () => {
      if (closed) return
      closed = true
      wireVault.clear()
      await page?.close().catch(() => undefined)
      await context?.close().catch(() => undefined)
      await browser.close().catch(() => undefined)
      await loopbackProxy.close().catch(() => undefined)
    }

    const onAbort = () => { void forceClose() }
    deadline.addEventListener('abort', onAbort, { once: true })

    try {
      deadline.throwIfAborted()
      context = await browser.newContext({
        ignoreHTTPSErrors: false,
        javaScriptEnabled: true,
        bypassCSP: false,
        serviceWorkers: 'block',
        proxy: loopbackProxy.proxyConfig,
        userAgent: 'Kovo/3 scoped headless inspector',
      })
      await context.addInitScript(postMessageInstrumentationScript)
      await context.addInitScript(browserWebRtcGuardScript)
      await installWebSocketGuard(context, {
        canRead: origin => grant.canRead(origin),
        allowLocalLab,
        scopePolicy: grant.scopePolicy,
        allowedPorts: grant.allowedPorts,
        allowConnectPort: (port, hostname) => isBrowserConnectPortAllowed({
          port,
          hostname,
          grant,
          allowLocalLab,
          assetScope: this.assetScopeFor(req),
        }),
        audit: (decision, origin) => grant.audit(decision, origin),
      })
      const storageSeed = seedStorageInitScript(bundle, initialOrigin)
      if (storageSeed) await context.addInitScript(storageSeed)
      await hydrateContextSession(context, bundle, initialOrigin, wireVault, allowedOrigins)

      const shouldInstallSinkHook = Boolean(
        req.enableSinkHook ||
        req.checkKind === 'dom_xss' ||
        actions.some(a => a.type === 'dom_xss_sink_hook'),
      )
      if (shouldInstallSinkHook) {
        await context.addInitScript(buildDomSinkHookScript(req.canaryToken ?? null))
      }

      // 100% network interception: every document, script, stylesheet, iframe, XHR, fetch, image, and redirect
      // is routed strictly through RequestBroker or aborted with blockedbyclient. Zero direct network egress!
      await installWireTap(context, wireTapDeps, () => ({
        broker: this.broker, grant, tier, allowLocalLab, assetScope: this.assetScopeFor(req), pageOrigin: initialOrigin, persona: req.persona, validatedFetch,
        brokerScope: { session: req.session, sessionGroupRole: req.sessionGroupRole, csrfBind: req.csrfBind, runId: req.runId, assignmentId: req.assignmentId, traceId: req.traceId },
        secrets, timeoutMs: Math.max(2_000, timeoutMs - (Date.now() - started)), signal: deadline, xhrBodyBudget,
        readOnlyPrivileged: tier <= 1 && req.readOnlyMode !== false ? { primaryHref: targetUrl.href } : null,
        onDenied: origin => { blockedOrigins.add(origin) },
        onRecord: (rec, ev) => {
          if (ev.exchange && !ev.assetHydration) {
            exchanges.push(ev.exchange)
            const recordedId = req.onExchange?.(ev.exchange)
            if (typeof recordedId === 'string' && recordedId) exchangeIds.push(recordedId)
          }
          if (allRequests.length < 150) allRequests.push(rec)
          if ((!ev.exchange || !ev.assetHydration) && isXhrRecord(rec)) {
            xhrRequests.push(rec)
            for (const notify of xhrWaiters) notify(rec)
          }
        },
      }))

      page = await context.newPage()
      // C-8: Register host-minted isolated callback binding on the page before navigation.
      await attestor.attachToPage(page)
      page.on('console', msg => {
        const type = msg.type()
        if ((type === 'error' || type === 'warning') && consoleMessages.length < 50) {
          consoleMessages.push({
            type,
            text: redact(msg.text(), secrets).slice(0, 500),
          })
        }
      })
      page.on('pageerror', err => {
        if (consoleMessages.length < 50) {
          consoleMessages.push({
            type: 'error',
            text: redact(err.message || String(err), secrets).slice(0, 500),
          })
        }
      })

      const navResponse = await page.goto(targetUrl.href, {
        waitUntil: 'domcontentloaded',
        timeout: Math.max(2_000, timeoutMs - (Date.now() - started)),
      })
      deadline.throwIfAborted()

      // Execute safe interactive actions (still 100% broker-proxied)
      const actionResults: BrowserActionOutcome[] = []
      const builtinResults: Record<string, Record<string, unknown>> = {}

      for (const action of actions) {
        deadline.throwIfAborted()
        const remainingMs = Math.max(500, timeoutMs - (Date.now() - started))
        try {
          if (action.type === 'dom_xss_sink_hook') {
            actionResults.push({ type: 'dom_xss_sink_hook', ok: true, detail: 'DOM XSS sink hook active.' })
          } else if (action.type === 'fill') {
            if (typeof page.fill === 'function') {
              await page.fill(action.selector, action.value, { timeout: Math.min(5_000, remainingMs) })
            } else {
              await page.evaluate(({ selector, value }) => {
                const el = document.querySelector(selector) as HTMLInputElement | HTMLTextAreaElement | null
                if (!el) throw new Error(`Element not found: ${selector}`)
                el.value = value
                el.dispatchEvent(new Event('input', { bubbles: true }))
                el.dispatchEvent(new Event('change', { bubbles: true }))
              }, { selector: action.selector, value: action.value })
            }
            actionResults.push({ type: 'fill', ok: true, detail: `Filled ${action.selector}` })
          } else if (action.type === 'click') {
            if (typeof page.click === 'function') {
              await page.click(action.selector, { timeout: Math.min(5_000, remainingMs) })
            } else {
              await page.evaluate((selector) => {
                const el = document.querySelector(selector) as HTMLElement | null
                if (!el) throw new Error(`Element not found: ${selector}`)
                el.click()
              }, action.selector)
            }
            actionResults.push({ type: 'click', ok: true, detail: `Clicked ${action.selector}` })
          } else if (action.type === 'select_option') {
            if (typeof page.selectOption === 'function') {
              await page.selectOption(action.selector, action.value, { timeout: Math.min(5_000, remainingMs) })
            } else {
              await page.evaluate(({ selector, value }) => {
                const el = document.querySelector(selector) as HTMLSelectElement | null
                if (!el) throw new Error(`Element not found: ${selector}`)
                el.value = value
                el.dispatchEvent(new Event('change', { bubbles: true }))
              }, { selector: action.selector, value: action.value })
            }
            actionResults.push({ type: 'select_option', ok: true, detail: `Selected option on ${action.selector}` })
          } else if (action.type === 'wait_for_selector') {
            const waitTimeout = Math.min(action.timeoutMs ?? 5_000, remainingMs)
            if (typeof page.waitForSelector === 'function') {
              await page.waitForSelector(action.selector, { timeout: waitTimeout })
            } else {
              const found = await page.evaluate((selector) => Boolean(document.querySelector(selector)), action.selector)
              if (!found) throw new Error(`Selector not found: ${action.selector}`)
            }
            actionResults.push({ type: 'wait_for_selector', ok: true, detail: `Matched ${action.selector}` })
          } else if (action.type === 'wait_for_xhr') {
            const waitTimeout = Math.min(action.timeoutMs ?? 5_000, remainingMs)
            const matches = (r: BrowserXhrRecord) => !action.urlPattern || r.url.includes(action.urlPattern)
            const existing = xhrRequests.find(matches)
            if (existing) {
              actionResults.push({ type: 'wait_for_xhr', ok: true, detail: `Matched XHR ${existing.method} ${existing.url}` })
            } else {
              const matched = await new Promise<BrowserXhrRecord | null>((resolve) => {
                const timer = setTimeout(() => {
                  const idx = xhrWaiters.indexOf(onXhr)
                  if (idx >= 0) xhrWaiters.splice(idx, 1)
                  resolve(null)
                }, waitTimeout)
                const onXhr = (rec: BrowserXhrRecord) => {
                  if (matches(rec)) {
                    clearTimeout(timer)
                    const idx = xhrWaiters.indexOf(onXhr)
                    if (idx >= 0) xhrWaiters.splice(idx, 1)
                    resolve(rec)
                  }
                }
                xhrWaiters.push(onXhr)
              })
              actionResults.push({
                type: 'wait_for_xhr',
                ok: Boolean(matched),
                detail: matched ? `Observed XHR ${matched.method} ${matched.url}` : 'Timed out waiting for matching XHR.',
              })
            }
          } else if (action.type === 'evaluate_builtin') {
            // Strictly Kovo-authored read-only DOM/sink inspectors (never arbitrary JS!)
            const data = await page.evaluate((opts: { check: BrowserBuiltinCheck; canaryToken: string | null }) => {
              const probe = (window as unknown as {
                __kovoBrowserProbe?: {
                  handlers: Array<{ preview: string; checksOrigin: boolean }>
                  hasOnMessage: boolean
                  observedEvents: number
                  sinkTraces?: BrowserDomSinkTrace[]
                }
              }).__kovoBrowserProbe

              if (opts.check === 'dom_sinks') {
                return {
                  sinkTraces: [...(probe?.sinkTraces ?? [])].sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary)).slice(0, 50),
                  inlineScriptsCount: document.querySelectorAll('script:not([src])').length,
                  eventHandlerAttrsCount: document.querySelectorAll('[onclick],[onerror],[onload],[onmouseover]').length,
                }
              }
              if (opts.check === 'forms_inventory') {
                return {
                  forms: Array.from(document.querySelectorAll('form')).slice(0, 30).map(form => ({
                    action: form.getAttribute('action') || '',
                    method: (form.getAttribute('method') || 'GET').toUpperCase(),
                    hasCsrfInput: Boolean(form.querySelector('input[name*="csrf" i], input[name*="token" i], input[name*="nonce" i]')),
                  })),
                }
              }
              if (opts.check === 'storage_keys') {
                let ls: string[] = []
                let ss: string[] = []
                try { ls = Object.keys(window.localStorage).slice(0, 64) } catch { /* ignore */ }
                try { ss = Object.keys(window.sessionStorage).slice(0, 64) } catch { /* ignore */ }
                return { localStorageKeys: ls, sessionStorageKeys: ss }
              }
              if (opts.check === 'postmessage_audit') {
                return {
                  count: probe?.handlers.length ?? 0,
                  hasOnMessage: Boolean(probe?.hasOnMessage),
                  uncheckedCount: (probe?.handlers ?? []).filter(h => !h.checksOrigin).length,
                }
              }
              if (opts.check === 'canary_presence') {
                const token = opts.canaryToken ?? ''
                const html = document.documentElement?.outerHTML ?? ''
                return {
                  canaryToken: token || null,
                  presentInHtml: Boolean(token && html.includes(token)),
                  presentInSinkTraces: Boolean(token && (probe?.sinkTraces ?? []).some(t => t.containsCanary)),
                }
              }
              return {
                title: document.title.slice(0, 300),
                readyState: document.readyState,
                iframeCount: document.querySelectorAll('iframe').length,
              }
            }, { check: action.builtinCheck, canaryToken: req.canaryToken ?? null })
            const safeData = JSON.parse(redact(JSON.stringify(data), secrets)) as Record<string, unknown>
            builtinResults[action.builtinCheck] = safeData
            actionResults.push({ type: 'evaluate_builtin', ok: true, detail: action.builtinCheck, data: safeData })
          }
        } catch (err) {
          actionResults.push({
            type: action.type,
            ok: false,
            detail: redact(err instanceof Error ? err.message : String(err), secrets).slice(0, 300),
          })
        }
      }

      const settleMs = Math.min(req.waitAfterLoadMs ?? 800, Math.max(100, timeoutMs - (Date.now() - started) - 1000))
      if (settleMs > 0) {
        await page.waitForTimeout(settleMs)
      }
      deadline.throwIfAborted()

      const canaryToken = req.canaryToken ?? null
      const snapshot = await page.evaluate(async (opts: {
        checkKind?: string
        canaryToken: string | null
        selector: string | null
        postMessageOrigin: string | null
        postMessagePayload: unknown
        hasCustomPostMessage: boolean
        sameSiteFetch: { url: string; origin: string; method: string; credentials: RequestCredentials } | null
      }) => {
        const probe = (window as unknown as {
          __kovoBrowserProbe?: {
            handlers: Array<{ preview: string; checksOrigin: boolean }>
            hasOnMessage: boolean
            observedEvents: number
            canaryObserved: boolean
            domCanaryTriggered?: boolean
            sinkTraces?: BrowserDomSinkTrace[]
          }
        }).__kovoBrowserProbe

        const handlers = (probe?.handlers ?? []).slice(0, 30)
        const hasUncheckedPostMessage = handlers.some(h => !h.checksOrigin)

        let canaryTriggered = false
        let canaryDetail: string | null = null
        let canaryHandledWithoutOriginCheck = false

        if ((opts.checkKind === 'postmessage' || opts.hasCustomPostMessage) && handlers.length > 0) {
          const pmToken = opts.canaryToken ?? 'kovo-pm-canary'
          const pmOrigin = opts.postMessageOrigin ?? 'https://untrusted-origin.invalid'
          const pmData = opts.hasCustomPostMessage && opts.postMessagePayload !== undefined
            ? opts.postMessagePayload
            : { kovoCanary: pmToken, type: 'kovo-probe' }
          try {
            window.dispatchEvent(new MessageEvent('message', {
              data: pmData,
              origin: pmOrigin,
            }))
          } catch { /* ignore */ }
          await new Promise(resolve => setTimeout(resolve, 40))
          if (hasUncheckedPostMessage) {
            canaryHandledWithoutOriginCheck = true
            canaryTriggered = true
            canaryDetail = `Detected ${handlers.filter(h => !h.checksOrigin).length} postMessage listener(s) without an apparent event.origin validation check.`
          }
        }

        let fetchResult: BrowserFetchResult | null = null
        if (opts.sameSiteFetch) {
          try {
            const resp = await window.fetch(opts.sameSiteFetch.url, {
              method: opts.sameSiteFetch.method,
              credentials: opts.sameSiteFetch.credentials,
            })
            const text = await resp.text().catch(() => '')
            fetchResult = {
              url: opts.sameSiteFetch.url,
              origin: opts.sameSiteFetch.origin,
              method: opts.sameSiteFetch.method,
              credentials: opts.sameSiteFetch.credentials,
              ok: resp.ok,
              status: resp.status,
              contentType: resp.headers.get('content-type'),
              bodyPreview: text.slice(0, 4096),
              bodyBytes: text.length,
              error: null,
            }
          } catch (err) {
            fetchResult = {
              url: opts.sameSiteFetch.url,
              origin: opts.sameSiteFetch.origin,
              method: opts.sameSiteFetch.method,
              credentials: opts.sameSiteFetch.credentials,
              ok: false,
              status: null,
              contentType: null,
              bodyPreview: '',
              bodyBytes: 0,
              error: err instanceof Error ? err.message : String(err),
            }
          }
        }

        // C-8: Do NOT trust main-world `window.__kovoDomCanary`, `[data-kovo-canary]` markers,
        // `document.title`, or mutable `probe.domCanaryTriggered` as execution proof; execution
        // attestation is verified strictly on the host via `page.exposeBinding` nonce matching.
        const sinkTraces = [...(probe?.sinkTraces ?? [])].sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary)).slice(0, 80) // canary-first

        let selectorResult: BrowserSelectorResult | null = null
        if (opts.selector) {
          try {
            const matchedNodes = Array.from(document.querySelectorAll(opts.selector)).slice(0, 50)
            const preview = matchedNodes
              .map(node => (node.textContent || node.outerHTML || '').trim())
              .filter(Boolean)
              .join(' | ')
              .slice(0, 1000)
            selectorResult = {
              selector: opts.selector,
              matched: matchedNodes.length > 0,
              count: matchedNodes.length,
              textPreview: preview,
            }
          } catch {
            selectorResult = {
              selector: opts.selector,
              matched: false,
              count: 0,
              textPreview: '',
            }
          }
        }

        const domHtml = document.documentElement?.outerHTML ?? ''
        const links = [...new Set(Array.from(document.querySelectorAll('a[href]'))
          .map(el => el.getAttribute('href') || '')
          .filter(Boolean))] // dedupe BEFORE the physical cap so repeated nav links never crowd out distinct ones
          .slice(0, 120)

        const forms = Array.from(document.querySelectorAll('form')).slice(0, 40).map(form => ({
          action: form.getAttribute('action') || '',
          method: (form.getAttribute('method') || 'GET').toUpperCase(),
          inputNames: Array.from(form.querySelectorAll('input, select, textarea'))
            .map(el => el.getAttribute('name') || el.getAttribute('id') || '')
            .filter(Boolean)
            .slice(0, 30),
        }))

        // Capture ONLY cookie & storage key names — never raw values!
        const cookieNames = (document.cookie || '')
          .split(';')
          .map(pair => pair.split('=', 1)[0]?.trim() || '')
          .filter(Boolean)
          .slice(0, 64)

        let localStorageKeys: string[] = []
        let sessionStorageKeys: string[] = []
        try { localStorageKeys = Object.keys(window.localStorage).slice(0, 64) } catch { /* opaque origin */ }
        try { sessionStorageKeys = Object.keys(window.sessionStorage).slice(0, 64) } catch { /* opaque origin */ }

        return {
          domHtml,
          links,
          forms,
          cookieNames,
          localStorageKeys,
          sessionStorageKeys,
          postMessageListeners: {
            count: handlers.length,
            hasOnMessage: Boolean(probe?.hasOnMessage),
            handlers,
            observedEvents: probe?.observedEvents ?? 0,
            canaryHandledWithoutOriginCheck,
          },
          canaryTriggered,
          canaryDetail,
          sinkTraces,
          selectorResult,
          fetchResult,
        }
      }, {
        checkKind: req.checkKind,
        canaryToken,
        selector: req.selector ?? null,
        postMessageOrigin: req.postMessageOrigin ?? null,
        postMessagePayload: req.postMessagePayload,
        hasCustomPostMessage: req.postMessageOrigin !== undefined || req.postMessagePayload !== undefined,
        sameSiteFetch: validatedFetch,
      })

      const finalUrlRaw = page.url()
      const runtimeSecrets = [...secrets, ...this.broker.getRegisteredSecrets()]
      const egress = createEgressSanitizer({ secrets: runtimeSecrets })
      const finalUrl = egress.redactText(finalUrlRaw, 'browser_result')
      const title = egress.redactText(await page.title().catch(() => ''), 'browser_result').slice(0, 300)
      const primaryExchange = exchanges[0]
      let finalOrigin = initialOrigin
      try { finalOrigin = new URL(finalUrlRaw).origin } catch { /* keep initialOrigin */ }
      const redirectOrigins = primaryExchange?.redirectOrigins ?? [initialOrigin]
      const initialRedactedUrl = egress.redactText(targetUrl.href, 'browser_result')
      const redirectSummary: BrowserRedirectSummary = {
        initialUrl: initialRedactedUrl,
        finalUrl,
        redirected: finalUrl !== initialRedactedUrl || redirectOrigins.length > 1,
        finalOrigin,
        redirectOrigins,
        blockedRedirectAttempt: blockedOrigins.size > 0,
      }

      if (secondOrderStorage && req.runId && snapshot.domHtml) {
        scanSecondOrderMarkers({
          text: snapshot.domHtml,
          runId: req.runId,
          assignmentId: req.assignmentId,
          origin: finalOrigin,
          endpoint: req.pathAndQuery,
          persona: req.persona ?? null,
          exchangeId: exchangeIds[0] ?? null,
          storage: secondOrderStorage,
        })
      }

      const safeSelectorResult: BrowserSelectorResult | null = snapshot.selectorResult
        ? {
            ...snapshot.selectorResult,
            textPreview: egress.redactText(snapshot.selectorResult.textPreview, 'browser_result'),
          }
        : null

      const safeFetchResult: BrowserFetchResult | null = snapshot.fetchResult
        ? {
            ...snapshot.fetchResult,
            url: egress.redactText(snapshot.fetchResult.url, 'browser_result'),
            bodyPreview: egress.redactText(snapshot.fetchResult.bodyPreview, 'browser_result'),
            error: snapshot.fetchResult.error ? egress.redactText(snapshot.fetchResult.error, 'browser_result') : null,
          }
        : null

      const safeSinkTraces: BrowserDomSinkTrace[] = (snapshot.sinkTraces ?? []).map(t => ({
        ...t,
        preview: egress.redactText(t.preview, 'browser_result').slice(0, 400),
      }))
      const attestation = attestor.snapshot()
      const attestedSinks = buildVerifiedTraceSinks({ attestation, domSinkTraces: safeSinkTraces })
      const canaryTriggered = attestation.verified || snapshot.canaryTriggered
      const canaryDetail = attestation.verified
        ? 'Host-attested isolated binding callback verified.'
        : snapshot.canaryDetail

      return egress.sanitizeBrowserResult({
        origin: initialOrigin,
        finalUrl,
        title,
        status: navResponse ? navResponse.status() : (exchanges[0]?.status ?? null),
        domSnippet: egress.redactText(snapshot.domHtml, 'browser_result').slice(0, maxDomSnippetChars),
        links: [...new Set(snapshot.links.map(l => egress.redactText(l, 'browser_result')))].slice(0, 120),
        forms: snapshot.forms,
        xhrRequests: xhrRequests.slice(0, 100),
        allRequests: allRequests.slice(0, 150),
        blockedOrigins: [...blockedOrigins].slice(0, 100),
        consoleMessages,
        postMessageListeners: {
          ...snapshot.postMessageListeners,
          handlers: snapshot.postMessageListeners.handlers.map(h => ({
            preview: egress.redactText(h.preview, 'browser_result'),
            checksOrigin: h.checksOrigin,
          })),
        },
        cookieNames: snapshot.cookieNames,
        localStorageKeys: snapshot.localStorageKeys,
        sessionStorageKeys: snapshot.sessionStorageKeys,
        canaryCheck: {
          token: canaryToken,
          triggered: canaryTriggered,
          detail: canaryDetail,
          attested: attestation.verified,
          nonce: attestation.nonce,
        },
        attestation,
        attestedSinks,
        domSinkTraces: safeSinkTraces,
        ...(actionResults.length > 0 ? { actionResults } : {}),
        ...(Object.keys(builtinResults).length > 0 ? { builtinResults } : {}),
        selectorResult: safeSelectorResult,
        fetchResult: safeFetchResult,
        redirectSummary,
        exchangeIds,
        exchanges,
        durationMs: Date.now() - started,
      })
    } finally {
      deadline.removeEventListener('abort', onAbort)
      await forceClose()
    }
  }

  async runBrowserSession(
    steps: readonly BrowserSessionStep[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult[]> {
    const tier = grant.tier ?? 1
    if (tier === 0) throw new BrokerDenied('Scoped browser inspection is disabled in Tier 0 (offline prepared mode).')
    if (!Array.isArray(steps) || steps.length === 0) return []

    // Pre-validate every step before launching Playwright
    const validatedSteps = steps.map((step, idx) => {
      const origin = new URL(step.origin).origin
      if (!grant.canRead(origin)) {
        grant.audit('denied', origin)
        throw new BrokerDenied('Browser destination is outside the current assignment scope.')
      }
      if (idx === 0 && !step.pathAndQuery) {
        throw new BrokerDenied('First browser session step must specify pathAndQuery.')
      }
      if (step.pathAndQuery !== undefined) {
        if (!step.pathAndQuery.startsWith('/') || step.pathAndQuery.startsWith('//') || /[\r\n\0]/.test(step.pathAndQuery)) {
          grant.audit('denied', origin)
          throw new BrokerDenied('Invalid browser visit path.')
        }
        if (hasDestructiveInput(step.pathAndQuery)) {
          grant.audit('denied', origin)
          throw new BrokerDenied('Browser visit blocked by destructive-payload denylist.')
        }
        const targetUrl = new URL(step.pathAndQuery, origin)
        if (targetUrl.origin !== origin) {
          grant.audit('denied', origin)
          throw new BrokerDenied('Browser destination escaped approved origin.')
        }
      }
      if (step.selector !== undefined) validateSafeSelector(step.selector, origin, grant)
      if (step.value !== undefined && (step.value.length > 2048 || hasDestructiveInput(step.value))) {
        grant.audit('denied', origin)
        throw new BrokerDenied('Browser step value blocked by destructive-payload denylist or length limit.')
      }
      if (step.postMessagePayload !== undefined && hasDestructiveInput(JSON.stringify(step.postMessagePayload))) {
        grant.audit('denied', origin)
        throw new BrokerDenied('Browser postMessage payload blocked by destructive-payload denylist.')
      }

      const actions: BrowserInteractiveAction[] = [...(step.actions ?? [])]
      if (actions.length === 0 && step.action) {
        if (step.action === 'fill' && step.selector) {
          actions.push({ type: 'fill', selector: step.selector, value: step.value ?? '' })
        } else if (step.action === 'click' && step.selector) {
          actions.push({ type: 'click', selector: step.selector })
        } else if (step.action === 'select_option' && step.selector) {
          actions.push({ type: 'select_option', selector: step.selector, value: step.value ?? '' })
        } else if (step.action === 'wait_for_selector' && step.selector) {
          actions.push({ type: 'wait_for_selector', selector: step.selector, timeoutMs: step.waitAfterLoadMs })
        } else if (step.action === 'wait_for_xhr') {
          actions.push({ type: 'wait_for_xhr', urlPattern: step.urlPattern, timeoutMs: step.waitAfterLoadMs })
        } else if (step.action === 'evaluate_builtin' && step.builtinCheck) {
          actions.push({ type: 'evaluate_builtin', builtinCheck: step.builtinCheck })
        } else if (step.action === 'dom_xss_sink_hook') {
          actions.push({ type: 'dom_xss_sink_hook' })
        }
      }
      if (step.builtinCheck && !actions.some(a => a.type === 'evaluate_builtin' && a.builtinCheck === step.builtinCheck)) {
        actions.push({ type: 'evaluate_builtin', builtinCheck: step.builtinCheck })
      }
      for (const action of actions) {
        if (action.type === 'fill' || action.type === 'select_option') {
          validateSafeSelector(action.selector, origin, grant)
          if (action.value.length > 2048 || hasDestructiveInput(action.value)) {
            grant.audit('denied', origin)
            throw new BrokerDenied(`Browser ${action.type} value blocked by destructive-payload denylist or length limit.`)
          }
        } else if (action.type === 'click' || action.type === 'wait_for_selector') {
          validateSafeSelector(action.selector, origin, grant)
        }
      }

      let validatedFetch: { url: string; origin: string; method: 'GET' | 'HEAD' | 'OPTIONS'; credentials: 'include' | 'same-origin' | 'omit' } | null = null
      if (step.fetchTarget) {
        const fetchOrigin = new URL(step.fetchTarget.origin).origin
        const fetchPath = step.fetchTarget.pathAndQuery
        const fetchMethod = (step.fetchTarget.method ?? 'GET').toUpperCase() as 'GET' | 'HEAD' | 'OPTIONS'
        if (!safeReadOnlyFetchMethods.has(fetchMethod)) {
          grant.audit('denied', fetchOrigin)
          throw new BrokerDenied('Browser sameSiteFetch only permits read-only GET/HEAD/OPTIONS methods.')
        }
        if (!fetchPath.startsWith('/') || fetchPath.startsWith('//') || /[\r\n\0]/.test(fetchPath) || hasDestructiveInput(fetchPath)) {
          grant.audit('denied', fetchOrigin)
          throw new BrokerDenied('Invalid or blocked browser sameSiteFetch path.')
        }
        const fetchUrl = new URL(fetchPath, fetchOrigin)
        if (fetchUrl.origin !== fetchOrigin || !grant.canRead(fetchOrigin)) {
          grant.audit('denied', fetchOrigin)
          throw new BrokerDenied('Browser sameSiteFetch target is outside approved scope.')
        }
        validatedFetch = {
          url: fetchUrl.href,
          origin: fetchOrigin,
          method: fetchMethod,
          credentials: step.fetchTarget.credentials ?? 'include',
        }
      }

      return { step, origin, actions: actions.slice(0, maxInteractiveActions), validatedFetch }
    })

    const sessionTimeoutMs = Math.max(10_000, Math.min(steps.length * maxBrowserTimeoutMs, 120_000))
    const deadline = AbortSignal.any([signal, AbortSignal.timeout(sessionTimeoutMs)])
    deadline.throwIfAborted()

    const allowLocalLab = grantAllowsLocalLab(grant)
    const secondOrderStorage = this.options.storage ?? grant.storage ?? this.broker.getStorage()
    let stepBlockedOrigins = new Set<string>()
    const sessionWireVault = new BrowserWirePlaceholderVault()
    let activeStepAttestor: HostExecutionAttestor | null = null
    const loopbackProxy = await this.createVisitLoopbackProxy({
      grant,
      tier,
      allowLocalLab,
      wireVault: sessionWireVault,
      getBlockedOrigins: () => stepBlockedOrigins,
    })
    const browser = await (this.options.launchBrowser ? this.options.launchBrowser() : launchChromium())

    let context: PlaywrightContext | undefined
    let page: PlaywrightPage | undefined
    let closed = false

    const forceClose = async () => {
      if (closed) return
      closed = true
      activeStepAttestor = null
      sessionWireVault.clear()
      await page?.close().catch(() => undefined)
      await context?.close().catch(() => undefined)
      await browser.close().catch(() => undefined)
      await loopbackProxy.close().catch(() => undefined)
    }

    const onAbort = () => { void forceClose() }
    deadline.addEventListener('abort', onAbort, { once: true })

    try {
      const results: BrowserVisitResult[] = []
      let activeControlProbeRole: 'control' | 'probe' | null = null
      let lastPersona: string | undefined
      let lastOrigin: string | undefined
      let sessionId = `bs_${randomBytes(4).toString('hex')}`
      let sinkHookInstalled = false
      let currentPathAndQuery = '/'
      let lastNavStatus: number | null = null

      // Mutable per-step collectors attached to the active context's route/page listeners
      let activeStep = validatedSteps[0]
      let stepExchanges: BrokerExchangeResult[] = []
      let stepExchangeIds: string[] = []
      let stepXhrRequests: BrowserXhrRecord[] = []
      let stepAllRequests: BrowserXhrRecord[] = []
      let stepXhrBodyBudget = { chars: 0 }
      let stepConsoleMessages: Array<{ type: 'error' | 'warning'; text: string }> = []
      const xhrWaiters: Array<(rec: BrowserXhrRecord) => void> = []

      const willResetAt = (idx: number): boolean => {
        if (idx === 0) return true
        const cur = validatedSteps[idx].step
        if (cur.resetContext === true || cur.reusePage === false) return true
        if ((cur.role === 'control' && activeControlProbeRole === 'probe') ||
            (cur.role === 'probe' && activeControlProbeRole === 'control') ||
            (cur.role === 'setup' && activeControlProbeRole !== null)) return true
        if ((cur.persona ?? undefined) !== lastPersona) return true
        if (validatedSteps[idx].origin !== lastOrigin) return true
        return false
      }

      for (let i = 0; i < validatedSteps.length; i += 1) {
        deadline.throwIfAborted()
        const entry = validatedSteps[i]
        const { step, origin: stepOrigin, actions, validatedFetch } = entry
        const stepStarted = Date.now()
        const stepSecrets: NamedSecret[] = [
          ...(grant.personas ? personaSecrets(grant.personas) : []),
          ...(grant.secrets ?? []),
          ...(step.secrets ?? []),
          ...this.broker.getRegisteredSecrets(),
        ]

        const shouldReset = willResetAt(i)
        if (step.resetContext === true || (shouldReset && step.role === 'setup')) activeControlProbeRole = null

        // Reset per-step arrays while preserving xhrWaiters/page when continuing a context
        activeStep = entry
        stepExchanges = []
        stepExchangeIds = []
        stepXhrRequests = []
        stepAllRequests = []
        stepXhrBodyBudget = { chars: 0 }
        stepBlockedOrigins = new Set<string>()
        stepConsoleMessages = []

        if (shouldReset) {
          if (!step.pathAndQuery) {
            throw new BrokerDenied(`Browser session step "${step.id}" requires pathAndQuery after context reset.`)
          }
          activeStepAttestor = null
          sessionWireVault.clear()
          await page?.close().catch(() => undefined)
          await context?.close().catch(() => undefined)
          page = undefined
          context = undefined
          sinkHookInstalled = false
          lastNavStatus = null
          sessionId = step.session ?? `bs_${randomBytes(4).toString('hex')}`

          // Look ahead across the contiguous group to check if any step needs the DOM sink hook init script
          let groupNeedsSinkHook = Boolean(
            step.enableSinkHook ||
            step.checkKind === 'dom_xss' ||
            step.action === 'dom_xss_sink_hook' ||
            actions.some(a => a.type === 'dom_xss_sink_hook'),
          )
          let groupCanaryToken: string | null = step.canaryToken ?? null
          let lookRole: 'control' | 'probe' | null =
            step.role === 'control' ? 'control' : step.role === 'probe' ? 'probe' : null
          for (let j = i + 1; j < validatedSteps.length; j += 1) {
            const nxt = validatedSteps[j]
            if (nxt.step.resetContext === true || nxt.step.reusePage === false) break
            if ((nxt.step.role === 'control' && lookRole === 'probe') ||
                (nxt.step.role === 'probe' && lookRole === 'control') ||
                (nxt.step.role === 'setup' && lookRole !== null)) break
            if ((nxt.step.persona ?? undefined) !== (step.persona ?? undefined)) break
            if (nxt.origin !== stepOrigin) break
            if (nxt.step.role === 'control' || nxt.step.role === 'probe') lookRole = nxt.step.role
            if (nxt.step.enableSinkHook || nxt.step.checkKind === 'dom_xss' ||
                nxt.step.action === 'dom_xss_sink_hook' ||
                nxt.actions.some(a => a.type === 'dom_xss_sink_hook')) {
              groupNeedsSinkHook = true
            }
            groupCanaryToken ??= nxt.step.canaryToken ?? null
          }

          context = await browser.newContext({
            ignoreHTTPSErrors: false,
            javaScriptEnabled: true,
            bypassCSP: false,
            serviceWorkers: 'block',
            proxy: loopbackProxy.proxyConfig,
            userAgent: 'Kovo/4 scoped headless session inspector',
          })
          await context.addInitScript(postMessageInstrumentationScript)
          await context.addInitScript(browserWebRtcGuardScript)
          await installWebSocketGuard(context, {
            canRead: origin => grant.canRead(origin),
            allowLocalLab,
            scopePolicy: grant.scopePolicy,
            allowedPorts: grant.allowedPorts,
            allowConnectPort: (port, hostname) => isBrowserConnectPortAllowed({
              port,
              hostname,
              grant,
              allowLocalLab,
              assetScope: this.assetScopeFor({}),
            }),
            audit: (decision, origin) => grant.audit(decision, origin),
          })
          if (groupNeedsSinkHook) {
            await context.addInitScript(buildDomSinkHookScript(groupCanaryToken))
            sinkHookInstalled = true
          }

          const currentStepSecrets = (): NamedSecret[] => [
            ...(grant.personas ? personaSecrets(grant.personas) : []),
            ...(grant.secrets ?? []),
            ...(activeStep?.step.secrets ?? []),
            ...this.broker.getRegisteredSecrets(),
          ]
          await installWireTap(context, wireTapDeps, () => {
            const cur = activeStep
            return {
              broker: this.broker, grant, tier, allowLocalLab, assetScope: this.assetScopeFor({}), pageOrigin: cur.origin, persona: cur.step.persona,
              validatedFetch: cur.validatedFetch,
              brokerScope: {
                session: cur.step.session ?? sessionId, sessionGroupRole: cur.step.role, csrfBind: cur.step.csrfBind,
                runId: cur.step.runId, assignmentId: cur.step.assignmentId, traceId: cur.step.traceId,
              },
              secrets: currentStepSecrets(), jarSecrets: stepSecrets, timeoutMs: maxBrowserTimeoutMs, signal: deadline, xhrBodyBudget: stepXhrBodyBudget,
              onDenied: origin => { stepBlockedOrigins.add(origin) },
              onRecord: (rec, ev) => {
                if (ev.exchange) {
                  stepExchanges.push(ev.exchange)
                  const recordedId = cur.step.onExchange?.(ev.exchange)
                  if (typeof recordedId === 'string' && recordedId) stepExchangeIds.push(recordedId)
                }
                if (stepAllRequests.length < 150) stepAllRequests.push(rec)
                if (isXhrRecord(rec)) {
                  stepXhrRequests.push(rec)
                  for (const notify of [...xhrWaiters]) notify(rec)
                }
              },
            }
          })

          page = await context.newPage()
          // C-8: Register isolated host callback binding once per session page, delegating to each step's fresh attestor.
          if (typeof page.exposeBinding === 'function') {
            await page.exposeBinding(KOVO_EXECUTION_ATTESTATION_BINDING, (source, rawNonce, rawSink) => {
              if (!activeStepAttestor) return { attested: false }
              return activeStepAttestor.handleBindingCall(source, rawNonce, rawSink)
            })
          }
          page.on('console', msg => {
            const type = msg.type()
            if ((type === 'error' || type === 'warning') && stepConsoleMessages.length < 50) {
              stepConsoleMessages.push({
                type,
                text: redact(msg.text(), currentStepSecrets()).slice(0, 500),
              })
            }
          })
          page.on('pageerror', err => {
            if (stepConsoleMessages.length < 50) {
              stepConsoleMessages.push({
                type: 'error',
                text: redact(err.message || String(err), currentStepSecrets()).slice(0, 500),
              })
            }
          })
        }

        if (!page) {
          throw new BrokerDenied('Browser session page initialization failed.')
        }
        // C-8: Mint a fresh per-step host nonce so control/probe steps cannot share or forge attestation.
        const stepAttestor = createHostExecutionAttestor({
          nonce: step.attestationNonce,
          expectedOrigin: stepOrigin,
        })
        activeStepAttestor = stepAttestor

        const navigated = step.pathAndQuery !== undefined
        if (step.pathAndQuery !== undefined) {
          currentPathAndQuery = step.pathAndQuery
          const navUrl = new URL(step.pathAndQuery, stepOrigin)
          const navResp = await page.goto(navUrl.href, {
            waitUntil: 'domcontentloaded',
            timeout: maxBrowserTimeoutMs,
          })
          lastNavStatus = navResp ? navResp.status() : (stepExchanges[0]?.status ?? lastNavStatus)
          deadline.throwIfAborted()
        }

        const stepNeedsSinkHook = Boolean(
          step.enableSinkHook ||
          step.checkKind === 'dom_xss' ||
          step.action === 'dom_xss_sink_hook' ||
          actions.some(a => a.type === 'dom_xss_sink_hook'),
        )
        if (stepNeedsSinkHook && !sinkHookInstalled) {
          await page.evaluate((tok) => {
            const probe = (window as unknown as { __kovoBrowserProbe?: Record<string, unknown> }).__kovoBrowserProbe
            if (!probe || probe.__sinkHookInstalled) return
            probe.__sinkHookInstalled = true
            const sinkTraces = Array.isArray(probe.sinkTraces) ? probe.sinkTraces as Array<Record<string, unknown>> : []
            probe.sinkTraces = sinkTraces
            const recordSink = (sink: string, raw: unknown) => {
              try {
                const text = typeof raw === 'string' ? raw : JSON.stringify(raw ?? '')
                const preview = String(text).slice(0, 400)
                const containsCanary = Boolean(tok && String(text).includes(tok))
                const evictAt = containsCanary && sinkTraces.length >= 80 ? sinkTraces.findIndex(t => !t.containsCanary) : -1; if (evictAt >= 0) sinkTraces.splice(evictAt, 1); if (sinkTraces.length < 80) sinkTraces.push({ sink, preview, containsCanary, timestamp: Date.now() }) // canary-first retention
                if (containsCanary) probe.domCanaryTriggered = true
              } catch { /* ignore */ }
            }
            const wrapSetter = (proto: object, prop: string, sinkName: string) => {
              try {
                const d = Object.getOwnPropertyDescriptor(proto, prop)
                if (d && d.set && d.configurable) {
                  Object.defineProperty(proto, prop, {
                    configurable: true,
                    enumerable: d.enumerable,
                    get() { return d.get ? d.get.call(this) : '' },
                    set(val) { recordSink(sinkName, val); return d.set!.call(this, val) },
                  })
                }
              } catch { /* ignore */ }
            }
            wrapSetter(Element.prototype, 'innerHTML', 'innerHTML')
            wrapSetter(Element.prototype, 'outerHTML', 'outerHTML')
          }, step.canaryToken ?? null)
          sinkHookInstalled = true
        }

        const actionResults: BrowserActionOutcome[] = []
        const builtinResults: Record<string, Record<string, unknown>> = {}

        for (const action of actions) {
          deadline.throwIfAborted()
          const remainingMs = Math.max(500, maxBrowserTimeoutMs - (Date.now() - stepStarted))
          try {
            if (action.type === 'dom_xss_sink_hook') {
              actionResults.push({ type: 'dom_xss_sink_hook', ok: true, detail: 'DOM XSS sink hook active.' })
            } else if (action.type === 'fill') {
              if (typeof page.fill === 'function') {
                await page.fill(action.selector, action.value, { timeout: Math.min(5_000, remainingMs) })
              } else {
                await page.evaluate(({ selector, value }) => {
                  const el = document.querySelector(selector) as HTMLInputElement | HTMLTextAreaElement | null
                  if (!el) throw new Error(`Element not found: ${selector}`)
                  el.value = value
                  el.dispatchEvent(new Event('input', { bubbles: true }))
                  el.dispatchEvent(new Event('change', { bubbles: true }))
                }, { selector: action.selector, value: action.value })
              }
              actionResults.push({ type: 'fill', ok: true, detail: `Filled ${action.selector}` })
            } else if (action.type === 'click') {
              if (typeof page.click === 'function') {
                await page.click(action.selector, { timeout: Math.min(5_000, remainingMs) })
              } else {
                await page.evaluate((selector) => {
                  const el = document.querySelector(selector) as HTMLElement | null
                  if (!el) throw new Error(`Element not found: ${selector}`)
                  el.click()
                }, action.selector)
              }
              actionResults.push({ type: 'click', ok: true, detail: `Clicked ${action.selector}` })
            } else if (action.type === 'select_option') {
              if (typeof page.selectOption === 'function') {
                await page.selectOption(action.selector, action.value, { timeout: Math.min(5_000, remainingMs) })
              } else {
                await page.evaluate(({ selector, value }) => {
                  const el = document.querySelector(selector) as HTMLSelectElement | null
                  if (!el) throw new Error(`Element not found: ${selector}`)
                  el.value = value
                  el.dispatchEvent(new Event('change', { bubbles: true }))
                }, { selector: action.selector, value: action.value })
              }
              actionResults.push({ type: 'select_option', ok: true, detail: `Selected option on ${action.selector}` })
            } else if (action.type === 'wait_for_selector') {
              const waitTimeout = Math.min(action.timeoutMs ?? 5_000, remainingMs)
              if (typeof page.waitForSelector === 'function') {
                await page.waitForSelector(action.selector, { timeout: waitTimeout })
              } else {
                const found = await page.evaluate((selector) => Boolean(document.querySelector(selector)), action.selector)
                if (!found) throw new Error(`Selector not found: ${action.selector}`)
              }
              actionResults.push({ type: 'wait_for_selector', ok: true, detail: `Matched ${action.selector}` })
            } else if (action.type === 'wait_for_xhr') {
              const waitTimeout = Math.min(action.timeoutMs ?? 5_000, remainingMs)
              const matches = (r: BrowserXhrRecord) => !action.urlPattern || r.url.includes(action.urlPattern)
              const existing = stepXhrRequests.find(matches)
              if (existing) {
                actionResults.push({ type: 'wait_for_xhr', ok: true, detail: `Matched XHR ${existing.method} ${existing.url}` })
              } else {
                const matched = await new Promise<BrowserXhrRecord | null>((resolve) => {
                  const timer = setTimeout(() => {
                    const idx = xhrWaiters.indexOf(onXhr)
                    if (idx >= 0) xhrWaiters.splice(idx, 1)
                    resolve(null)
                  }, waitTimeout)
                  const onXhr = (rec: BrowserXhrRecord) => {
                    if (matches(rec)) {
                      clearTimeout(timer)
                      const idx = xhrWaiters.indexOf(onXhr)
                      if (idx >= 0) xhrWaiters.splice(idx, 1)
                      resolve(rec)
                    }
                  }
                  xhrWaiters.push(onXhr)
                })
                actionResults.push({
                  type: 'wait_for_xhr',
                  ok: Boolean(matched),
                  detail: matched ? `Observed XHR ${matched.method} ${matched.url}` : 'Timed out waiting for matching XHR.',
                })
              }
            } else if (action.type === 'evaluate_builtin') {
              const data = await page.evaluate((opts: { check: BrowserBuiltinCheck; canaryToken: string | null }) => {
                const probe = (window as unknown as {
                  __kovoBrowserProbe?: {
                    handlers: Array<{ preview: string; checksOrigin: boolean }>
                    hasOnMessage: boolean
                    observedEvents: number
                    sinkTraces?: BrowserDomSinkTrace[]
                  }
                }).__kovoBrowserProbe
                if (opts.check === 'dom_sinks') {
                  return {
                    sinkTraces: [...(probe?.sinkTraces ?? [])].sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary)).slice(0, 50),
                    inlineScriptsCount: document.querySelectorAll('script:not([src])').length,
                    eventHandlerAttrsCount: document.querySelectorAll('[onclick],[onerror],[onload],[onmouseover]').length,
                  }
                }
                if (opts.check === 'forms_inventory') {
                  return {
                    forms: Array.from(document.querySelectorAll('form')).slice(0, 30).map(form => ({
                      action: form.getAttribute('action') || '',
                      method: (form.getAttribute('method') || 'GET').toUpperCase(),
                      hasCsrfInput: Boolean(form.querySelector('input[name*="csrf" i], input[name*="token" i], input[name*="nonce" i]')),
                    })),
                  }
                }
                if (opts.check === 'storage_keys') {
                  let ls: string[] = []
                  let ss: string[] = []
                  try { ls = Object.keys(window.localStorage).slice(0, 64) } catch { /* ignore */ }
                  try { ss = Object.keys(window.sessionStorage).slice(0, 64) } catch { /* ignore */ }
                  return { localStorageKeys: ls, sessionStorageKeys: ss }
                }
                if (opts.check === 'postmessage_audit') {
                  return {
                    count: probe?.handlers.length ?? 0,
                    hasOnMessage: Boolean(probe?.hasOnMessage),
                    uncheckedCount: (probe?.handlers ?? []).filter(h => !h.checksOrigin).length,
                  }
                }
                if (opts.check === 'canary_presence') {
                  const token = opts.canaryToken ?? ''
                  const html = document.documentElement?.outerHTML ?? ''
                  return {
                    canaryToken: token || null,
                    presentInHtml: Boolean(token && html.includes(token)),
                    presentInSinkTraces: Boolean(token && (probe?.sinkTraces ?? []).some(t => t.containsCanary)),
                  }
                }
                return {
                  title: document.title.slice(0, 300),
                  readyState: document.readyState,
                  iframeCount: document.querySelectorAll('iframe').length,
                }
              }, { check: action.builtinCheck, canaryToken: step.canaryToken ?? null })
              const safeData = JSON.parse(redact(JSON.stringify(data), stepSecrets)) as Record<string, unknown>
              builtinResults[action.builtinCheck] = safeData
              actionResults.push({ type: 'evaluate_builtin', ok: true, detail: action.builtinCheck, data: safeData })
            }
          } catch (err) {
            actionResults.push({
              type: action.type,
              ok: false,
              detail: redact(err instanceof Error ? err.message : String(err), stepSecrets).slice(0, 300),
            })
          }
        }

        const settleMs = step.waitAfterLoadMs !== undefined
          ? Math.min(step.waitAfterLoadMs, 5000)
          : (navigated ? 250 : 120)
        if (settleMs > 0) await page.waitForTimeout(settleMs)
        deadline.throwIfAborted()

        const resolvedCheckKind = step.checkKind ??
          (step.action === 'postmessage_probe' ? 'postmessage'
            : (step.action === 'dom_check' || step.action === 'dom_xss_sink_hook') ? 'dom_xss' : undefined)

        const canaryToken = step.canaryToken ?? null
        const snapshot = await page.evaluate(async (opts: {
          checkKind?: string
          canaryToken: string | null
          selector: string | null
          postMessageOrigin: string | null
          postMessagePayload: unknown
          hasCustomPostMessage: boolean
          sameSiteFetch: { url: string; origin: string; method: string; credentials: RequestCredentials } | null
        }) => {
          const probe = (window as unknown as {
            __kovoBrowserProbe?: {
              handlers: Array<{ preview: string; checksOrigin: boolean }>
              hasOnMessage: boolean
              observedEvents: number
              canaryObserved: boolean
              domCanaryTriggered?: boolean
              sinkTraces?: BrowserDomSinkTrace[]
            }
          }).__kovoBrowserProbe

          const handlers = (probe?.handlers ?? []).slice(0, 30)
          const hasUncheckedPostMessage = handlers.some(h => !h.checksOrigin)
          let canaryTriggered = false
          let canaryDetail: string | null = null
          let canaryHandledWithoutOriginCheck = false

          if ((opts.checkKind === 'postmessage' || opts.hasCustomPostMessage) && handlers.length > 0) {
            const pmToken = opts.canaryToken ?? 'kovo-pm-canary'
            const pmOrigin = opts.postMessageOrigin ?? 'https://untrusted-origin.invalid'
            const pmData = opts.hasCustomPostMessage && opts.postMessagePayload !== undefined
              ? opts.postMessagePayload
              : { kovoCanary: pmToken, type: 'kovo-probe' }
            try {
              window.dispatchEvent(new MessageEvent('message', { data: pmData, origin: pmOrigin }))
            } catch { /* ignore */ }
            await new Promise(resolve => setTimeout(resolve, 40))
            if (hasUncheckedPostMessage) {
              canaryHandledWithoutOriginCheck = true
              canaryTriggered = true
              canaryDetail = `Detected ${handlers.filter(h => !h.checksOrigin).length} postMessage listener(s) without an apparent event.origin validation check.`
            }
          }

          let fetchResult: BrowserFetchResult | null = null
          if (opts.sameSiteFetch) {
            try {
              const resp = await window.fetch(opts.sameSiteFetch.url, {
                method: opts.sameSiteFetch.method,
                credentials: opts.sameSiteFetch.credentials,
              })
              const text = await resp.text().catch(() => '')
              fetchResult = {
                url: opts.sameSiteFetch.url,
                origin: opts.sameSiteFetch.origin,
                method: opts.sameSiteFetch.method,
                credentials: opts.sameSiteFetch.credentials,
                ok: resp.ok,
                status: resp.status,
                contentType: resp.headers.get('content-type'),
                bodyPreview: text.slice(0, 4096),
                bodyBytes: text.length,
                error: null,
              }
            } catch (err) {
              fetchResult = {
                url: opts.sameSiteFetch.url,
                origin: opts.sameSiteFetch.origin,
                method: opts.sameSiteFetch.method,
                credentials: opts.sameSiteFetch.credentials,
                ok: false,
                status: null,
                contentType: null,
                bodyPreview: '',
                bodyBytes: 0,
                error: err instanceof Error ? err.message : String(err),
              }
            }
          }

          // C-8: Do NOT trust main-world `window.__kovoDomCanary`, `[data-kovo-canary]` markers,
          // `document.title`, or mutable `probe.domCanaryTriggered` as execution proof; execution
          // attestation is verified strictly on the host via `page.exposeBinding` nonce matching.
          const sinkTraces = [...(probe?.sinkTraces ?? [])].sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary)).slice(0, 80) // canary-first

          let selectorResult: BrowserSelectorResult | null = null
          if (opts.selector) {
            try {
              const matchedNodes = Array.from(document.querySelectorAll(opts.selector)).slice(0, 50)
              const preview = matchedNodes
                .map(node => (node.textContent || node.outerHTML || '').trim())
                .filter(Boolean)
                .join(' | ')
                .slice(0, 1000)
              selectorResult = {
                selector: opts.selector,
                matched: matchedNodes.length > 0,
                count: matchedNodes.length,
                textPreview: preview,
              }
            } catch {
              selectorResult = { selector: opts.selector, matched: false, count: 0, textPreview: '' }
            }
          }

          const domHtml = document.documentElement?.outerHTML ?? ''
          const links = [...new Set(Array.from(document.querySelectorAll('a[href]')).map(el => el.getAttribute('href') || '').filter(Boolean))].slice(0, 120)
          const forms = Array.from(document.querySelectorAll('form')).slice(0, 40).map(form => ({
            action: form.getAttribute('action') || '',
            method: (form.getAttribute('method') || 'GET').toUpperCase(),
            inputNames: Array.from(form.querySelectorAll('input, select, textarea')).map(el => el.getAttribute('name') || el.getAttribute('id') || '').filter(Boolean).slice(0, 30),
          }))
          const cookieNames = (document.cookie || '').split(';').map(p => p.split('=', 1)[0]?.trim() || '').filter(Boolean).slice(0, 64)
          let localStorageKeys: string[] = []
          let sessionStorageKeys: string[] = []
          try { localStorageKeys = Object.keys(window.localStorage).slice(0, 64) } catch { /* ignore */ }
          try { sessionStorageKeys = Object.keys(window.sessionStorage).slice(0, 64) } catch { /* ignore */ }

          return {
            domHtml,
            links,
            forms,
            cookieNames,
            localStorageKeys,
            sessionStorageKeys,
            postMessageListeners: {
              count: handlers.length,
              hasOnMessage: Boolean(probe?.hasOnMessage),
              handlers,
              observedEvents: probe?.observedEvents ?? 0,
              canaryHandledWithoutOriginCheck,
            },
            canaryTriggered,
            canaryDetail,
            sinkTraces,
            selectorResult,
            fetchResult,
          }
        }, {
          checkKind: resolvedCheckKind,
          canaryToken,
          selector: step.selector ?? null,
          postMessageOrigin: step.action === 'postmessage_probe'
            ? (step.postMessageOrigin ?? 'https://untrusted-origin.invalid')
            : (step.postMessageOrigin ?? null),
          postMessagePayload: step.postMessagePayload,
          hasCustomPostMessage: step.postMessageOrigin !== undefined || step.postMessagePayload !== undefined,
          sameSiteFetch: validatedFetch,
        })

        const finalUrlRaw = page.url()
        const runtimeSecrets = [...stepSecrets, ...this.broker.getRegisteredSecrets()]
        const egress = createEgressSanitizer({ secrets: runtimeSecrets })
        const finalUrl = egress.redactText(finalUrlRaw, 'browser_result')
        const title = egress.redactText(await page.title().catch(() => ''), 'browser_result').slice(0, 300)
        const primaryExchange = stepExchanges[0]
        let finalOrigin = stepOrigin
        try { finalOrigin = new URL(finalUrlRaw).origin } catch { /* keep stepOrigin */ }
        const redirectOrigins = primaryExchange?.redirectOrigins ?? [stepOrigin]
        const initialRedactedUrl = egress.redactText(new URL(currentPathAndQuery, stepOrigin).href, 'browser_result')
        const redirectSummary: BrowserRedirectSummary = {
          initialUrl: initialRedactedUrl,
          finalUrl,
          redirected: finalUrl !== initialRedactedUrl || redirectOrigins.length > 1,
          finalOrigin,
          redirectOrigins,
          blockedRedirectAttempt: stepBlockedOrigins.size > 0,
        }

        if (secondOrderStorage && step.runId && snapshot.domHtml) {
          scanSecondOrderMarkers({
            text: snapshot.domHtml,
            runId: step.runId,
            assignmentId: step.assignmentId,
            origin: finalOrigin,
            endpoint: currentPathAndQuery,
            persona: step.persona ?? null,
            exchangeId: stepExchangeIds[0] ?? null,
            storage: secondOrderStorage,
          })
        }

        const safeSelectorResult: BrowserSelectorResult | null = snapshot.selectorResult
          ? { ...snapshot.selectorResult, textPreview: egress.redactText(snapshot.selectorResult.textPreview, 'browser_result') }
          : null
        const safeFetchResult: BrowserFetchResult | null = snapshot.fetchResult
          ? {
              ...snapshot.fetchResult,
              url: egress.redactText(snapshot.fetchResult.url, 'browser_result'),
              bodyPreview: egress.redactText(snapshot.fetchResult.bodyPreview, 'browser_result'),
              error: snapshot.fetchResult.error ? egress.redactText(snapshot.fetchResult.error, 'browser_result') : null,
            }
          : null
        const safeSinkTraces: BrowserDomSinkTrace[] = (snapshot.sinkTraces ?? []).map(t => ({
          ...t,
          preview: egress.redactText(t.preview, 'browser_result').slice(0, 400),
        }))
        const stepAttestation = stepAttestor.snapshot()
        activeStepAttestor = null
        const stepAttestedSinks = buildVerifiedTraceSinks({
          attestation: stepAttestation,
          domSinkTraces: safeSinkTraces,
        })
        const stepCanaryTriggered = stepAttestation.verified || snapshot.canaryTriggered
        const stepCanaryDetail = stepAttestation.verified
          ? 'Host-attested isolated binding callback verified.'
          : snapshot.canaryDetail

        results.push(egress.sanitizeBrowserResult({
          origin: stepOrigin,
          finalUrl,
          title,
          status: stepExchanges[0]?.status ?? lastNavStatus,
          domSnippet: egress.redactText(snapshot.domHtml, 'browser_result').slice(0, maxDomSnippetChars),
          links: [...new Set(snapshot.links.map(l => egress.redactText(l, 'browser_result')))].slice(0, 120),
          forms: snapshot.forms,
          xhrRequests: stepXhrRequests.slice(0, 100),
          allRequests: stepAllRequests.slice(0, 150),
          blockedOrigins: [...stepBlockedOrigins].slice(0, 100),
          consoleMessages: stepConsoleMessages,
          postMessageListeners: {
            ...snapshot.postMessageListeners,
            handlers: snapshot.postMessageListeners.handlers.map(h => ({
              preview: egress.redactText(h.preview, 'browser_result'),
              checksOrigin: h.checksOrigin,
            })),
          },
          cookieNames: snapshot.cookieNames,
          localStorageKeys: snapshot.localStorageKeys,
          sessionStorageKeys: snapshot.sessionStorageKeys,
          canaryCheck: {
            token: canaryToken,
            triggered: stepCanaryTriggered,
            detail: stepCanaryDetail,
            attested: stepAttestation.verified,
            nonce: stepAttestation.nonce,
          },
          attestation: stepAttestation,
          attestedSinks: stepAttestedSinks,
          domSinkTraces: safeSinkTraces,
          ...(actionResults.length > 0 ? { actionResults } : {}),
          ...(Object.keys(builtinResults).length > 0 ? { builtinResults } : {}),
          selectorResult: safeSelectorResult,
          fetchResult: safeFetchResult,
          redirectSummary,
          exchangeIds: stepExchangeIds,
          exchanges: stepExchanges,
          durationMs: Date.now() - stepStarted,
        }))

        if (step.role === 'control' || step.role === 'probe') {
          activeControlProbeRole = step.role
        }
        lastPersona = step.persona ?? undefined
        lastOrigin = stepOrigin
      }

      return results
    } finally {
      deadline.removeEventListener('abort', onAbort)
      await forceClose()
    }
  }
}

export async function visitPage(
  broker: RequestBroker,
  req: BrowserVisitRequest,
  grant: Grant,
  signal: AbortSignal,
  options?: ScopedBrowserOptions,
): Promise<BrowserVisitResult> {
  return new ScopedBrowser(broker, options).visitPage(req, grant, signal)
}

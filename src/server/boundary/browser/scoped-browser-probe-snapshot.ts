/**
 * Post-load page capture for {@link ScopedBrowser} (split from `scoped-browser.ts`): the in-page snapshot (DOM, links,
 * forms, cookie/storage key NAMES only, postMessage listeners, canary-first sink traces, selector / same-site fetch
 * probes) and the host-side, egress-sanitized assembly of the {@link BrowserVisitResult}. Execution attestation is
 * verified strictly on the host via the facade-owned `buildVerifiedTraceSinks`.
 */
import { scanSecondOrderMarkers } from '../transport/canary-broker.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker-types.ts'
import { createEgressSanitizer } from '../egress/sanitizer.ts'
import type { NamedSecret } from '../../redact.ts'
import type { InteractiveActionResults } from './scoped-browser-interactive.ts'
import type { PooledVisitState } from './scoped-browser-pool.ts'
import type { BrowserWebSocketRecord } from './scoped-browser-context-capture.ts'
import type {
  BrowserDomSinkTrace,
  BrowserExecutionAttestation,
  BrowserFetchResult,
  BrowserInteractiveTraversalSummary,
  BrowserRedirectSummary,
  BrowserSelectorResult,
  BrowserVisitResult,
  BrowserXhrRecord,
  PlaywrightPage,
} from './scoped-browser-types.ts'

const maxDomSnippetChars = 16_384

/** Facade-owned C-8 verified-sink builder (`buildVerifiedTraceSinks` in `scoped-browser.ts`). */
export type VerifiedTraceSinkBuilder = (input: {
  attestation: BrowserExecutionAttestation | null | undefined
  domSinkTraces?: readonly BrowserDomSinkTrace[]
}) => string[]

export interface ProbeSnapshotOptions {
  checkKind?: string | undefined
  canaryToken: string | null
  selector: string | null
  postMessageOrigin: string | null
  postMessagePayload: unknown
  hasCustomPostMessage: boolean
  sameSiteFetch: {
    url: string
    origin: string
    method: string
    credentials: RequestCredentials
  } | null
}

/** In-page snapshot for isolated visits and session steps (postMessage canary, same-site fetch, selector probe). */
export function captureProbeSnapshot(page: PlaywrightPage, probeOptions: ProbeSnapshotOptions) {
  return page.evaluate(async (opts: ProbeSnapshotOptions) => {
    const probe = (
      window as unknown as {
        __kovoBrowserProbe?: {
          handlers: Array<{ preview: string; checksOrigin: boolean }>
          hasOnMessage: boolean
          observedEvents: number
          canaryObserved: boolean
          domCanaryTriggered?: boolean
          sinkTraces?: BrowserDomSinkTrace[]
        }
      }
    ).__kovoBrowserProbe

    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const handlers = (probe?.handlers ?? []).slice(0, 30)
    const hasUncheckedPostMessage = handlers.some(h => !h.checksOrigin)

    let canaryTriggered = false
    let canaryDetail: string | null = null
    let canaryHandledWithoutOriginCheck = false

    if ((opts.checkKind === 'postmessage' || opts.hasCustomPostMessage) && handlers.length > 0) {
      const pmToken = opts.canaryToken ?? 'kovo-pm-canary'
      const pmOrigin = opts.postMessageOrigin ?? 'https://untrusted-origin.invalid'
      const pmData =
        opts.hasCustomPostMessage && opts.postMessagePayload !== undefined
          ? opts.postMessagePayload
          : { kovoCanary: pmToken, type: 'kovo-probe' }
      try {
        window.dispatchEvent(
          new MessageEvent('message', {
            data: pmData,
            origin: pmOrigin,
          }),
        )
      } catch {
        /* ignore */
      }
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
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const sinkTraces = [...(probe?.sinkTraces ?? [])]
      .sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary))
      .slice(0, 80) // canary-first

    let selectorResult: BrowserSelectorResult | null = null
    if (opts.selector) {
      try {
        // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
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
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const links = [
      ...new Set(
        Array.from(document.querySelectorAll('a[href]'))
          .map(el => el.getAttribute('href') || '')
          .filter(Boolean),
      ),
    ] // dedupe BEFORE the physical cap so repeated nav links never crowd out distinct ones
      .slice(0, 120)

    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const forms = Array.from(document.querySelectorAll('form'))
      .slice(0, 40)
      .map(form => ({
        action: form.getAttribute('action') || '',
        method: (form.getAttribute('method') || 'GET').toUpperCase(),
        inputNames: Array.from(form.querySelectorAll('input, select, textarea'))
          .map(el => el.getAttribute('name') || el.getAttribute('id') || '')
          .filter(Boolean)
          .slice(0, 30),
      }))

    // Capture ONLY cookie & storage key names — never raw values! Sandboxed / opaque-origin documents throw
    // `SecurityError` on `document.cookie`; that must never fail the visit.
    let cookieJar = ''
    try {
      cookieJar = document.cookie || ''
    } catch {
      /* opaque origin */
    }
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const cookieNames = cookieJar
      .split(';')
      .map(pair => pair.split('=', 1)[0]?.trim() || '')
      .filter(Boolean)
      .slice(0, 64)

    let localStorageKeys: string[] = []
    let sessionStorageKeys: string[] = []
    try {
      // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
      localStorageKeys = Object.keys(window.localStorage).slice(0, 64)
    } catch {
      /* opaque origin */
    }
    try {
      // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
      sessionStorageKeys = Object.keys(window.sessionStorage).slice(0, 64)
    } catch {
      /* opaque origin */
    }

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
  }, probeOptions)
}

export type ProbeSnapshot = Awaited<ReturnType<typeof captureProbeSnapshot>>

/** In-page snapshot for pooled visits (no probes; key names only). */
export function capturePooledSnapshot(page: PlaywrightPage) {
  return page.evaluate(() => {
    const probe = (
      window as unknown as {
        __kovoBrowserProbe?: {
          handlers: Array<{ preview: string; checksOrigin: boolean }>
          hasOnMessage: boolean
          observedEvents: number
        }
      }
    ).__kovoBrowserProbe
    const domHtml = document.documentElement?.outerHTML ?? ''
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const links = [
      ...new Set(
        Array.from(document.querySelectorAll('a[href]')) // dedupe BEFORE the physical cap
          .map(el => el.getAttribute('href') || '')
          .filter(Boolean),
      ),
    ].slice(0, 160)
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const forms = Array.from(document.querySelectorAll('form'))
      .slice(0, 40)
      .map(form => ({
        action: form.getAttribute('action') || '',
        method: (form.getAttribute('method') || 'GET').toUpperCase(),
        inputNames: Array.from(form.querySelectorAll('input, select, textarea'))
          .map(el => el.getAttribute('name') || el.getAttribute('id') || '')
          .filter(Boolean)
          .slice(0, 30),
      }))
    let cookieJar = ''
    try {
      cookieJar = document.cookie || '' // sandboxed / opaque-origin documents throw `SecurityError`
    } catch {
      /* opaque origin */
    }
    // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
    const cookieNames = cookieJar
      .split(';')
      .map(pair => pair.split('=', 1)[0]?.trim() || '')
      .filter(Boolean)
      .slice(0, 64)
    // Drain the WireTap router-history trail: client-side router states (pathname + hash route, value-free).
    const routerTrail: string[] = []
    try {
      const trail = (
        window as unknown as { __kovoRouterTrail?: Array<{ path?: unknown; hashRoute?: unknown }> }
      ).__kovoRouterTrail
      if (Array.isArray(trail)) {
        for (const entry of trail.splice(0, trail.length)) {
          const route = `${typeof entry.path === 'string' ? entry.path : ''}${typeof entry.hashRoute === 'string' ? entry.hashRoute : ''}`
          if (route.startsWith('/') && !routerTrail.includes(route)) routerTrail.push(route)
        }
      }
    } catch {
      /* never break the snapshot */
    }
    let localStorageKeys: string[] = []
    let sessionStorageKeys: string[] = []
    try {
      // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
      localStorageKeys = Object.keys(window.localStorage).slice(0, 64)
    } catch {
      /* opaque origin */
    }
    try {
      // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
      sessionStorageKeys = Object.keys(window.sessionStorage).slice(0, 64)
    } catch {
      /* opaque origin */
    }
    return {
      domHtml,
      links,
      routerTrail,
      forms,
      cookieNames,
      localStorageKeys,
      sessionStorageKeys,
      postMessageListeners: {
        count: probe?.handlers.length ?? 0,
        hasOnMessage: Boolean(probe?.hasOnMessage),
        // kovo-cap: render:browser-snapshot-window (bounded page capture returned in the visit report)
        handlers: (probe?.handlers ?? []).slice(0, 30),
        observedEvents: probe?.observedEvents ?? 0,
        canaryHandledWithoutOriginCheck: false,
      },
    }
  })
}

export type PooledSnapshot = Awaited<ReturnType<typeof capturePooledSnapshot>>

/** Live per-visit (or per-session-step) collectors and identity feeding {@link assembleProbeVisitResult}. */
export interface ProbeVisitResultInput {
  page: PlaywrightPage
  snapshot: ProbeSnapshot
  runtimeSecrets: NamedSecret[]
  origin: string
  /** Absolute URL of the visited (or current session) path, before redirects. */
  initialHref: string
  /** Second-order marker scan: endpoint label + request identity + optional store. */
  endpoint: string
  identity: {
    runId?: string | undefined
    assignmentId?: string | undefined
    persona?: string | undefined
  }
  secondOrderStorage: SecondOrderStore | undefined
  canaryToken: string | null
  /** Evaluated when the result is assembled (after the title read), like the inline original. */
  status: () => number | null
  /** Snapshot (and, for sessions, retire) the host execution attestor. */
  takeAttestation: () => BrowserExecutionAttestation
  verifyTraceSinks: VerifiedTraceSinkBuilder
  exchanges: BrokerExchangeResult[]
  exchangeIds: string[]
  xhrRequests: BrowserXhrRecord[]
  allRequests: BrowserXhrRecord[]
  blockedOrigins: Set<string>
  consoleMessages: Array<{ type: 'error' | 'warning'; text: string }>
  actions: InteractiveActionResults
  startedAt: number
}

/** Egress-sanitized visit result for isolated visits and session steps (C-8 host attestation decides the canary). */
export async function assembleProbeVisitResult(
  input: ProbeVisitResultInput,
): Promise<BrowserVisitResult> {
  const { page, snapshot, origin, exchanges, exchangeIds, blockedOrigins } = input
  const { actionResults, builtinResults } = input.actions
  const finalUrlRaw = page.url()
  const egress = createEgressSanitizer({ secrets: input.runtimeSecrets })
  const finalUrl = egress.redactText(finalUrlRaw, 'browser_result')
  // kovo-cap: render:browser-result-title (bounded page title in the visit report)
  const title = egress
    .redactText(await page.title().catch(() => ''), 'browser_result')
    .slice(0, 300)
  const primaryExchange = exchanges[0]
  let finalOrigin = origin
  try {
    finalOrigin = new URL(finalUrlRaw).origin
  } catch {
    /* keep the visit origin */
  }
  const redirectOrigins = primaryExchange?.redirectOrigins ?? [origin]
  const initialRedactedUrl = egress.redactText(input.initialHref, 'browser_result')
  const redirectSummary: BrowserRedirectSummary = {
    initialUrl: initialRedactedUrl,
    finalUrl,
    redirected: finalUrl !== initialRedactedUrl || redirectOrigins.length > 1,
    finalOrigin,
    redirectOrigins,
    blockedRedirectAttempt: blockedOrigins.size > 0,
  }

  if (input.secondOrderStorage && input.identity.runId && snapshot.domHtml) {
    scanSecondOrderMarkers({
      text: snapshot.domHtml,
      runId: input.identity.runId,
      ...(input.identity.assignmentId !== undefined
        ? { assignmentId: input.identity.assignmentId }
        : {}),
      origin: finalOrigin,
      endpoint: input.endpoint,
      persona: input.identity.persona ?? null,
      exchangeId: exchangeIds[0] ?? null,
      storage: input.secondOrderStorage,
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
        error: snapshot.fetchResult.error
          ? egress.redactText(snapshot.fetchResult.error, 'browser_result')
          : null,
      }
    : null
  const safeSinkTraces: BrowserDomSinkTrace[] = (snapshot.sinkTraces ?? []).map(t => ({
    ...t,
    // kovo-cap: render:dom-sink-trace-preview (bounded sink excerpt in the visit report)
    preview: egress.redactText(t.preview, 'browser_result').slice(0, 400),
  }))
  const attestation = input.takeAttestation()
  const attestedSinks = input.verifyTraceSinks({ attestation, domSinkTraces: safeSinkTraces })
  const canaryTriggered = attestation.verified || snapshot.canaryTriggered
  const canaryDetail = attestation.verified
    ? 'Host-attested isolated binding callback verified.'
    : snapshot.canaryDetail

  // kovo-cap: render:browser-visit-report-windows (links / requests / blocked origins returned to the caller)
  return egress.sanitizeBrowserResult({
    origin,
    finalUrl,
    title,
    status: input.status(),
    domSnippet: egress.redactText(snapshot.domHtml, 'browser_result').slice(0, maxDomSnippetChars),
    links: [...new Set(snapshot.links.map(l => egress.redactText(l, 'browser_result')))].slice(
      0,
      120,
    ),
    forms: snapshot.forms,
    xhrRequests: input.xhrRequests.slice(0, 100),
    allRequests: input.allRequests.slice(0, 150),
    blockedOrigins: [...blockedOrigins].slice(0, 100),
    consoleMessages: input.consoleMessages,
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
      token: input.canaryToken,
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
    durationMs: Date.now() - input.startedAt,
  })
}

/** Pooled-visit collectors + identity feeding {@link assemblePooledVisitResult}. */
export interface PooledVisitResultInput {
  page: PlaywrightPage
  snapshot: PooledSnapshot
  runtimeSecrets: NamedSecret[]
  state: PooledVisitState
  sockets: Map<string, BrowserWebSocketRecord>
  initialOrigin: string
  targetHref: string
  navResponse: { status(): number } | null
  interactiveTraversal: BrowserInteractiveTraversalSummary | undefined
  canaryToken: string | null
  attestation: () => BrowserExecutionAttestation
  verifyTraceSinks: VerifiedTraceSinkBuilder
  startedAt: number
}

/** Egress-sanitized pooled visit result (WebSocket handshakes are folded into `allRequests`). */
export async function assemblePooledVisitResult(
  input: PooledVisitResultInput,
): Promise<BrowserVisitResult> {
  const { page, snapshot, state, initialOrigin, navResponse, interactiveTraversal } = input
  const finalUrlRaw = page.url()
  const egress = createEgressSanitizer({ secrets: input.runtimeSecrets })
  const finalUrl = egress.redactText(finalUrlRaw, 'browser_result')
  // kovo-cap: render:browser-result-title (bounded page title in the visit report)
  const title = egress
    .redactText(await page.title().catch(() => ''), 'browser_result')
    .slice(0, 300)
  let finalOrigin = initialOrigin
  try {
    finalOrigin = new URL(finalUrlRaw).origin
  } catch {
    /* keep initial */
  }
  const primaryExchange = state.exchanges[0]
  const redirectOrigins = primaryExchange?.redirectOrigins ?? [initialOrigin]
  const initialRedactedUrl = egress.redactText(input.targetHref, 'browser_result')
  const webSockets = [...input.sockets.values()].map(socket => ({
    ...socket,
    frames: socket.frames.map(frame => ({
      ...frame,
      preview: egress.redactText(frame.preview, 'browser_result'),
    })),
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
  const attestation = input.attestation()
  const attestedSinks = input.verifyTraceSinks({ attestation })
  // kovo-cap: render:browser-visit-report-windows (links / requests / blocked origins returned to the caller)
  return egress.sanitizeBrowserResult({
    origin: initialOrigin,
    finalUrl,
    title,
    status: navResponse ? navResponse.status() : (primaryExchange?.status ?? null),
    domSnippet: egress.redactText(snapshot.domHtml, 'browser_result').slice(0, maxDomSnippetChars),
    // Router-trail states lead so the page's own link window never crowds out real client-side navigations.
    links: [
      ...new Set(
        [...(snapshot.routerTrail ?? []), ...snapshot.links].map(link =>
          egress.redactText(link, 'browser_result'),
        ),
      ),
    ].slice(0, 160),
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
      token: input.canaryToken,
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
    durationMs: Date.now() - input.startedAt,
  })
}

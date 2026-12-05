/**
 * Interactive login capture runner (embedded CDP screencast): owns the per-session Chromium lifecycle,
 * live frame/URL stream, operator input forwarding, and storage snapshot. Every proxy, context route,
 * and operator navigation is admitted through the facade-owned {@link InteractiveCaptureHost}
 * guards (split from `browser-session-auth.ts`).
 */
import { randomBytes } from 'node:crypto'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { newHardenedBrowserContext } from '../browser/launch.ts'
import { normalizeBrowserStorageBundle, normalizePlaywrightStorageState } from '../custody/vault.ts'
import type { BrowserStorageBundle, PlaywrightStorageState } from '../custody/vault.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type {
  InteractiveCaptureHost,
  StartInteractiveCaptureOptions,
} from './browser-session-auth.ts'
import {
  dispatchCaptureKeyInput,
  dispatchCaptureMouseInput,
} from './browser-session-auth-capture-input.ts'
import type {
  CaptureKeyInput,
  CaptureMouseInput,
  PlaywrightCdpSessionLike,
} from './browser-session-auth-capture-input.ts'
import {
  createInteractiveRequestObserver,
  detectInteractiveProxyResponseError,
  formatInteractiveNavigationError,
} from './browser-session-auth-interactive.ts'
import {
  assertAllowedBrowserHost,
  buildBrowserSessionChromiumLaunchOptions,
} from './browser-session-auth-origins.ts'
import type {
  CaptureSessionState,
  CaptureStreamEvent,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightBrowserLike,
  PlaywrightContextLike,
  PlaywrightPageLike,
  ScreencastFrame,
} from './browser-session-auth-types.ts'
import { buildObservedHeaderMaps, findJwtInStorage } from './browser-session-headers.ts'

/** Normalized capture geometry/TTL resolved by `startInteractiveLoginCapture` from its options + defaults. */
export interface InteractiveCaptureGeometry {
  readonly allowLocalLab: boolean
  readonly targetUrl: URL
  readonly viewport: { width: number; height: number }
  readonly jpegQuality: number
  readonly ttlMs: number
}

type InteractiveCapturePolicy = Parameters<
  InteractiveCaptureHost['evaluateInteractiveCaptureOrigin']
>[0]
type InteractiveRequestObserver = ReturnType<typeof createInteractiveRequestObserver>

interface InteractiveCaptureResources {
  readonly proxy: EgressLoopbackProxy
  readonly browser: PlaywrightBrowserLike
  readonly context: PlaywrightContextLike
  readonly page: PlaywrightPageLike
}

function createVisitedUrlRecorder(
  visitedDocOrigins: Set<string>,
  allowLocalLab: boolean,
): (raw: string | undefined) => void {
  return (raw: string | undefined) => {
    if (!raw) return
    try {
      const parsed = new URL(raw)
      if (parsed.protocol !== 'https:' && !(allowLocalLab && parsed.protocol === 'http:')) return
      const norm = normalizeScopeOrigin(parsed.origin)
      if (norm) visitedDocOrigins.add(norm)
    } catch {
      /* ignore non-HTTP URLs like about:blank / chrome-error:// */
    }
  }
}

async function openInteractiveCaptureResources(
  host: InteractiveCaptureHost,
  options: StartInteractiveCaptureOptions,
  geometry: InteractiveCaptureGeometry,
  interactivePolicy: InteractiveCapturePolicy,
  onRequest: InteractiveRequestObserver['onRequest'],
): Promise<InteractiveCaptureResources> {
  const { allowLocalLab, viewport } = geometry
  let proxy: EgressLoopbackProxy | undefined
  let browser: PlaywrightBrowserLike | undefined
  let context: PlaywrightContextLike | undefined
  let page: PlaywrightPageLike | undefined

  const launch = options.launchBrowser ?? host.launchDefaultBrowserSessionChromium
  try {
    proxy = await host.createInteractiveCaptureProxy({
      allowLocalLab,
      scopePolicy: options.scopePolicy,
      resolveHost: options.resolveHost,
    })
    browser = await launch(buildBrowserSessionChromiumLaunchOptions())
    context = await newHardenedBrowserContext(browser, {
      viewport,
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      bypassCSP: false,
      serviceWorkers: 'block',
      proxy: proxy.proxyConfig,
    })
    await host.installInteractiveCaptureContextGuards(context, interactivePolicy)
    page = await context.newPage()
    page.on?.('request', onRequest)
    return { proxy, browser, context, page }
  } catch (err) {
    await page?.close().catch(() => undefined)
    await context?.close().catch(() => undefined)
    await browser?.close().catch(() => undefined)
    await proxy?.close().catch(() => undefined)
    throw err
  }
}

async function closeInteractiveCaptureResources(
  cdp: PlaywrightCdpSessionLike | undefined,
  { proxy, browser, context, page }: InteractiveCaptureResources,
): Promise<void> {
  try {
    await cdp?.send('Page.stopScreencast').catch(() => undefined)
  } catch {
    /* ignore */
  }
  try {
    await cdp?.detach?.().catch(() => undefined)
  } catch {
    /* ignore */
  }
  await page.close().catch(() => undefined)
  await context.close().catch(() => undefined)
  await browser.close().catch(() => undefined)
  await proxy.close().catch(() => undefined)
}

function buildScreencastFrame(
  payload: Record<string, unknown>,
  data: string,
  viewport: InteractiveCaptureGeometry['viewport'],
  url: string,
  title: string,
): ScreencastFrame {
  const meta =
    payload.metadata && typeof payload.metadata === 'object'
      ? (payload.metadata as Record<string, unknown>)
      : {}
  return {
    data,
    width:
      typeof meta.deviceWidth === 'number' && meta.deviceWidth > 0
        ? meta.deviceWidth
        : viewport.width,
    height:
      typeof meta.deviceHeight === 'number' && meta.deviceHeight > 0
        ? meta.deviceHeight
        : viewport.height,
    timestamp: Date.now(),
    url,
    ...(title ? { title } : {}),
  }
}

function admitInteractiveNavigationUrl(
  host: InteractiveCaptureHost,
  interactivePolicy: InteractiveCapturePolicy,
  rawUrl: string,
): URL {
  const { allowLocalLab } = interactivePolicy
  let parsed: URL
  try {
    parsed = new URL(rawUrl.trim())
  } catch {
    throw new Error('Navigation URL must be a valid HTTP(S) URL.')
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Navigation URL must use http:// or https://.')
  }
  if (parsed.username || parsed.password) {
    throw new Error('Navigation URL must not contain embedded credentials.')
  }
  if (parsed.protocol === 'http:' && !allowLocalLab) {
    throw new Error('Plaintext HTTP navigation is blocked outside local-lab mode.')
  }
  assertAllowedBrowserHost(parsed.hostname, allowLocalLab, 'Navigation URL')
  const verdict = host.evaluateInteractiveCaptureOrigin(
    interactivePolicy,
    parsed.origin,
    'GET',
    parsed,
  )
  if (!verdict.allowed) {
    throw new Error(verdict.reason)
  }
  return parsed
}

function buildCapturedBrowserBundle(
  storageState: PlaywrightStorageState,
  meta: InteractiveCaptureMetadata,
  headersByOrigin: InteractiveRequestObserver['headersByOrigin'],
): BrowserStorageBundle {
  // H-8 credential isolation: extract observed auth headers ONLY from first-party app origins
  // (never from external IdP origins), preferring `verifyOrigin` last so it wins.
  const appHeaderOrder = [
    ...meta.capturedAppOrigins.filter(o => o !== meta.verifyOrigin),
    meta.verifyOrigin,
  ]
  const { observedHeaders: headers, observedHeadersByOrigin } = buildObservedHeaderMaps(
    headersByOrigin,
    appHeaderOrder,
    meta.verifyOrigin,
    () => findJwtInStorage(storageState, new Set<string>(meta.capturedAppOrigins)),
  )
  return normalizeBrowserStorageBundle(
    {
      v: 1,
      kind: 'browser_session',
      targetOrigin: meta.verifyOrigin,
      capturedAt: Date.now(),
      storageState,
      ...(Object.keys(headers).length ? { observedHeaders: headers } : {}),
      ...(observedHeadersByOrigin ? { observedHeadersByOrigin } : {}),
    },
    meta.verifyOrigin,
  )
}

const CAPTURE_NAVIGATION_OPTIONS = { waitUntil: 'domcontentloaded', timeout: 15_000 } as const

function isHttpPageUrl(url: string): boolean {
  return url.startsWith('http://') || url.startsWith('https://')
}

function createCaptureEmitter() {
  const listeners = new Set<(event: CaptureStreamEvent) => void>()
  const emit = (event: CaptureStreamEvent) => {
    for (const listener of listeners) {
      try {
        listener(event)
      } catch {
        /* ignore broken subscriber */
      }
    }
  }
  return { listeners, emit }
}

/** Opens the CDP screencast; `bindSession` receives the CDP session as soon as it exists. */
async function openInteractiveScreencast(
  context: PlaywrightContextLike,
  page: PlaywrightPageLike,
  geometry: InteractiveCaptureGeometry,
  bindSession: (cdp: PlaywrightCdpSessionLike) => void,
  onFrameData: (payload: Record<string, unknown>, data: string) => void,
): Promise<void> {
  if (typeof context.newCDPSession !== 'function') return
  let cdp: PlaywrightCdpSessionLike | undefined
  try {
    cdp = await context.newCDPSession(page)
    bindSession(cdp)
    cdp.on('Page.screencastFrame', payload => {
      const sessionId = payload.sessionId
      if (sessionId !== undefined && cdp) {
        void cdp.send('Page.screencastFrameAck', { sessionId }).catch(() => undefined)
      }
      const data = typeof payload.data === 'string' ? payload.data : ''
      if (!data) return
      onFrameData(payload, data)
    })
    await cdp.send('Page.startScreencast', {
      format: 'jpeg',
      quality: geometry.jpegQuality,
      maxWidth: geometry.viewport.width,
      maxHeight: geometry.viewport.height,
      everyNthFrame: 1,
    })
  } catch {
    // CDP screencast may be unavailable in mock/non-Chromium test harnesses; capture still works.
  }
}

function interactiveNavigationFailureMessage(err: unknown, url: string): string {
  return err instanceof Error &&
    (err.message.startsWith('Failed to load ') || err.message.startsWith('Blocked while loading '))
    ? err.message
    : formatInteractiveNavigationError(err, url)
}

/** Runs one interactive capture session (see `startInteractiveLoginCapture` for the security contract). */
export async function runInteractiveLoginCapture(
  host: InteractiveCaptureHost,
  options: StartInteractiveCaptureOptions,
  geometry: InteractiveCaptureGeometry,
): Promise<InteractiveLoginCaptureSession> {
  const { allowLocalLab, targetUrl, viewport, ttlMs } = geometry
  const id = `cap_${randomBytes(16).toString('hex')}`
  const createdAt = Date.now()
  const expiresAt = createdAt + ttlMs

  const interactivePolicy = {
    allowLocalLab,
    ...(options.scopePolicy ? { scopePolicy: options.scopePolicy } : {}),
  }
  const initialAllowedOrigins = [targetUrl.origin, ...(options.allowedOrigins ?? [])]
  const visitedDocOrigins = new Set<string>()
  const recordVisitedUrl = createVisitedUrlRecorder(visitedDocOrigins, allowLocalLab)
  recordVisitedUrl(targetUrl.origin)

  const { observedRequestOrigins, headersByOrigin, onRequest } = createInteractiveRequestObserver(
    origin => visitedDocOrigins.add(origin),
  )

  const resources = await openInteractiveCaptureResources(
    host,
    options,
    geometry,
    interactivePolicy,
    onRequest,
  )
  const { context, page } = resources
  let cdp: PlaywrightCdpSessionLike | undefined

  let state: CaptureSessionState = 'active'
  let latestFrame: ScreencastFrame | null = null
  let lastKnownUrl = targetUrl.toString()
  let lastTitle = ''
  let lastNavigationError: string | null = null
  let completedMeta: InteractiveCaptureMetadata | null = null
  const { listeners, emit } = createCaptureEmitter()
  let disposing: Promise<void> | null = null

  const cleanupResources = async (nextState: CaptureSessionState, reason?: string) => {
    if (disposing) return disposing
    if (state === 'active') state = nextState
    clearTimeout(ttlTimer)
    emit({ type: 'status', state, ...(reason ? { reason } : {}) })
    listeners.clear()
    options.onClosed?.(id, state)

    disposing = closeInteractiveCaptureResources(cdp, resources)
    await disposing
  }

  const ttlTimer = setTimeout(() => {
    void cleanupResources('expired', 'Capture session timed out after TTL.')
  }, ttlMs)
  ttlTimer.unref?.()

  page.on?.('framenavigated', (frame?: unknown) => {
    if (state !== 'active' || !page) return
    if (frame !== undefined && typeof page.mainFrame === 'function') {
      try {
        if (frame !== page.mainFrame()) return
      } catch {
        /* ignore */
      }
    }
    const nextUrl = page.url()
    if (nextUrl) {
      if (isHttpPageUrl(nextUrl)) {
        recordVisitedUrl(nextUrl)
        if (lastNavigationError) {
          lastNavigationError = null
          emit({ type: 'error', message: '' })
        }
      }
      if (nextUrl !== lastKnownUrl) {
        lastKnownUrl = nextUrl
        emit({ type: 'url', url: nextUrl })
      }
    }
  })

  const bindCdpSession = (session: PlaywrightCdpSessionLike) => {
    cdp = session
  }
  await openInteractiveScreencast(context, page, geometry, bindCdpSession, (payload, data) => {
    if (state !== 'active') return
    const url = page?.url() || lastKnownUrl
    if (url) {
      recordVisitedUrl(url)
      if (url !== lastKnownUrl) {
        lastKnownUrl = url
        emit({ type: 'url', url })
      }
    }
    const frame = buildScreencastFrame(payload, data, viewport, lastKnownUrl, lastTitle)
    latestFrame = frame
    emit({ type: 'frame', frame })
  })

  // Navigate to initial targetOrigin and surface any navigation/network/proxy error cleanly
  // instead of silently swallowing it into a blank canvas.
  try {
    const initialRes = await page.goto(targetUrl.toString(), CAPTURE_NAVIGATION_OPTIONS)
    lastNavigationError = await detectInteractiveProxyResponseError(
      initialRes,
      targetUrl.toString(),
    )
  } catch (err) {
    lastNavigationError = formatInteractiveNavigationError(err, targetUrl.toString())
  }
  const initialPageUrl = page.url()
  if (initialPageUrl && isHttpPageUrl(initialPageUrl)) {
    lastKnownUrl = initialPageUrl
    recordVisitedUrl(initialPageUrl)
  } else {
    lastKnownUrl = targetUrl.toString()
  }
  if (typeof page.title === 'function') {
    lastTitle = await page.title().catch(() => '')
  }

  const computeMetadata = (storageState?: PlaywrightStorageState): InteractiveCaptureMetadata => {
    const current = state === 'active' && page ? page.url() || lastKnownUrl : lastKnownUrl
    recordVisitedUrl(current)
    return host.classifyInteractiveCapturedOrigins({
      targetOrigin: targetUrl.origin,
      initialAllowedOrigins,
      finalUrl: current,
      visitedDocOrigins,
      observedRequestOrigins,
      storageState,
      allowLocalLab,
    })
  }

  const assertActive = () => {
    if (state !== 'active') {
      throw new Error(`Interactive login capture session is no longer active (${state}).`)
    }
  }

  return {
    id,
    projectId: options.projectId,
    targetOrigin: targetUrl.origin,
    createdAt,
    expiresAt,
    viewport,
    get state() {
      return state
    },
    currentUrl() {
      if (state === 'active' && page) {
        try {
          const u = page.url()
          if (u && isHttpPageUrl(u)) {
            lastKnownUrl = u
            recordVisitedUrl(u)
          }
        } catch {
          /* ignore */
        }
      }
      return lastKnownUrl
    },
    lastError() {
      return lastNavigationError
    },
    latestFrame() {
      return latestFrame
    },
    captureMetadata() {
      return completedMeta ?? computeMetadata()
    },
    subscribe(listener) {
      if (state !== 'active') {
        listener({ type: 'status', state })
        return () => {}
      }
      listeners.add(listener)
      if (latestFrame) {
        listener({ type: 'frame', frame: latestFrame })
      } else {
        listener({ type: 'url', url: lastKnownUrl })
      }
      if (lastNavigationError) {
        listener({ type: 'error', message: lastNavigationError, url: lastKnownUrl })
      }
      return () => {
        listeners.delete(listener)
      }
    },
    async dispatchMouse(input: CaptureMouseInput): Promise<void> {
      assertActive()
      if (!cdp) return
      await dispatchCaptureMouseInput(cdp, viewport, input)
    },
    async dispatchKey(input: CaptureKeyInput): Promise<void> {
      assertActive()
      if (!cdp) return
      await dispatchCaptureKeyInput(cdp, input)
    },
    async navigate(rawUrl: string): Promise<{ url: string }> {
      assertActive()
      const parsed = admitInteractiveNavigationUrl(host, interactivePolicy, rawUrl)
      try {
        const navRes = await page.goto(parsed.toString(), CAPTURE_NAVIGATION_OPTIONS)
        const proxyErr = await detectInteractiveProxyResponseError(navRes, parsed.toString())
        if (proxyErr) {
          lastNavigationError = proxyErr
          emit({ type: 'error', message: proxyErr, url: parsed.toString() })
          throw new Error(proxyErr)
        }
        lastNavigationError = null
        emit({ type: 'error', message: '' })
      } catch (err) {
        const msg = interactiveNavigationFailureMessage(err, parsed.toString())
        lastNavigationError = msg
        emit({ type: 'error', message: msg, url: parsed.toString() })
        throw new Error(msg)
      }
      const afterUrl = page.url()
      lastKnownUrl = afterUrl && isHttpPageUrl(afterUrl) ? afterUrl : parsed.toString()
      recordVisitedUrl(lastKnownUrl)
      emit({ type: 'url', url: lastKnownUrl })
      return { url: lastKnownUrl }
    },
    async completeCapture(): Promise<BrowserStorageBundle> {
      assertActive()
      state = 'completed'
      try {
        const rawState = await context.storageState()
        const storageState = normalizePlaywrightStorageState(rawState)
        const meta = computeMetadata(storageState)
        completedMeta = meta
        return buildCapturedBrowserBundle(storageState, meta, headersByOrigin)
      } finally {
        await cleanupResources('completed')
      }
    },
    async cancelCapture(): Promise<void> {
      await cleanupResources('canceled', 'Capture session canceled by operator.')
    },
    async dispose(): Promise<void> {
      await cleanupResources(state === 'active' ? 'canceled' : state)
    },
  }
}

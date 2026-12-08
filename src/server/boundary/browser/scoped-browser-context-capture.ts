import { filterCookiesForOrigin, toPlaywrightSeedCookie } from './session-seed.ts'
import { isXhrRecord } from './wire-tap.ts'
import type { WireTapEvent } from './wire-tap.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import type {
  BrowserXhrRecord,
  PlaywrightContext,
  BrowserSessionBundle,
  PlaywrightPage,
  PlaywrightCdpSession,
} from './scoped-browser-types.ts'
import type { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import type { PooledVisitState } from './scoped-browser-pool.ts'

export interface BrowserWebSocketFrame {
  direction: 'sent' | 'received'
  opcode: number | null
  payloadLength: number
  /** Bounded, redacted preview; frame bodies never enter findings verbatim. */
  preview: string
  timestamp: number
}

export interface BrowserWebSocketRecord {
  url: string
  origin: string
  protocol: string | null
  handshakeStatus: number | null
  openedAt: number
  closedAt?: number
  closeCode?: number | null
  frames: BrowserWebSocketFrame[]
  frameCount: number
}

/** Pooled-visit recording: passive assets are logged as `asset:` rows only; failed primary navigations surface as errors. */
export function recordPooledRequest(
  state: PooledVisitState,
  rec: BrowserXhrRecord,
  ev: WireTapEvent,
): void {
  if (ev.assetHydration) {
    if (ev.exchange && state.allRequests.length < 200) {
      state.allRequests.push({
        method: rec.method,
        url: `asset:${ev.url.origin}${ev.url.pathname}`,
        origin: rec.origin,
        resourceType: rec.resourceType,
        status: rec.status,
      })
    }
    return
  }
  if (!ev.exchange) {
    if (
      rec.resourceType === 'document' &&
      ev.url.href === state.targetHref &&
      state.primaryNavigationError === null
    )
      state.primaryNavigationError = ev.error
  } else {
    state.exchanges.push(ev.exchange)
    const recordedId = state.onExchange?.(ev.exchange)
    if (typeof recordedId === 'string' && recordedId) state.exchangeIds.push(recordedId)
  }
  if (state.allRequests.length < 200) state.allRequests.push(rec)
  if (ev.exchange && isXhrRecord(rec)) state.xhrRequests.push(rec)
}

export async function hydrateContextSession(
  context: PlaywrightContext,
  bundle: BrowserSessionBundle | null,
  origin: string,
  wireVault?: BrowserWirePlaceholderVault,
  allowedOrigins?: readonly string[],
): Promise<void> {
  if (!bundle) return
  const prepared = wireVault
    ? wireVault.prepareSeedBundle(bundle, origin, allowedOrigins)
    : { cookies: filterCookiesForOrigin(bundle.cookies ?? [], origin), placeholderHeaders: {} }
  // `Authorization` + non-`Authorization` persona headers (tenant context plain, credential custom headers as
  // origin-scoped placeholders swapped by the wire vault / stripped by the WireTap before the broker).
  const extraHeaders: Record<string, string> = {}
  for (const [name, value] of Object.entries(prepared.placeholderHeaders)) {
    extraHeaders[name === 'authorization' ? 'Authorization' : name] = value
  }
  if (context.setExtraHTTPHeaders && Object.keys(extraHeaders).length > 0) {
    try {
      await context.setExtraHTTPHeaders(extraHeaders)
    } catch {
      // Best-effort placeholder header binding; never fail a visit if mock context refuses.
    }
  }
  const seeded = prepared.cookies.flatMap(
    cookie =>
      toPlaywrightSeedCookie(
        {
          name: cookie.name,
          value: cookie.value,
          domain: cookie.domain,
          path: cookie.path,
          ...(cookie.secure !== undefined ? { secure: cookie.secure } : {}),
          httpOnly: cookie.httpOnly === true,
          ...(cookie.sameSite ? { sameSite: cookie.sameSite } : {}),
          ...(cookie.expires !== undefined ? { expires: cookie.expires } : {}),
        },
        origin,
      ) ?? [],
  )
  if (!context.addCookies || !seeded.length) return
  try {
    await context.addCookies(seeded)
  } catch {
    // Hydration is best-effort: a rejected cookie must never fail a visit.
  }
}

/** Wait for network-idle plus DOM stability instead of a fixed settle sleep. */
export async function waitForBrowserSettle(page: PlaywrightPage, timeoutMs: number): Promise<void> {
  const limit = Math.max(250, Math.min(timeoutMs, 5_000))
  if (typeof page.waitForLoadState === 'function') {
    await page.waitForLoadState('networkidle', { timeout: limit }).catch(() => undefined)
  } else {
    await page.waitForTimeout(Math.min(400, limit)).catch(() => undefined)
  }
  try {
    await page.evaluate(async (quietMs: number) => {
      await new Promise<void>(resolve => {
        let timer: ReturnType<typeof setTimeout> | null = null
        let observer: MutationObserver | null = null
        const finish = () => {
          try {
            observer?.disconnect()
          } catch {
            /* ignore */
          }
          resolve()
        }
        try {
          observer = new MutationObserver(() => {
            if (timer) clearTimeout(timer)
            timer = setTimeout(finish, quietMs)
          })
          observer.observe(document.documentElement || document, {
            childList: true,
            subtree: true,
            attributes: true,
            characterData: true,
          })
          timer = setTimeout(finish, quietMs + 100)
        } catch {
          finish()
        }
      })
    }, 200)
  } catch {
    // DOM stability is best-effort; a page without MutationObserver is still inspected.
  }
}

/** Attach CDP `Network.webSocket*` observation; degrades silently when CDP is unavailable. */
export async function attachWebSocketCapture(
  context: PlaywrightContext,
  page: PlaywrightPage,
  sockets: Map<string, BrowserWebSocketRecord>,
  secrets: readonly NamedSecret[],
): Promise<PlaywrightCdpSession | null> {
  if (typeof context.newCDPSession !== 'function') return null
  let session: PlaywrightCdpSession
  try {
    session = await context.newCDPSession(page)
  } catch {
    return null
  }
  const boundedPreview = (raw: unknown): string => {
    const text = typeof raw === 'string' ? raw : ''
    return redact(text, [...secrets]).slice(0, 200)
  }
  const ensureSocket = (payload: Record<string, unknown>): BrowserWebSocketRecord | null => {
    const requestId = typeof payload.requestId === 'string' ? payload.requestId : ''
    if (!requestId) return null
    const url = typeof payload.url === 'string' ? payload.url : ''
    let record = sockets.get(requestId)
    if (record) return record
    if (!url) return null
    if (sockets.size >= 20) return null
    let socketOrigin = ''
    try {
      const parsed = new URL(url)
      socketOrigin = `${parsed.protocol === 'wss:' ? 'https:' : parsed.protocol === 'ws:' ? 'http:' : parsed.protocol}//${parsed.host}`
    } catch {
      /* keep empty */
    }
    record = {
      url: redact(url, [...secrets]).slice(0, 512),
      origin: socketOrigin,
      protocol: null,
      handshakeStatus: null,
      openedAt: Date.now(),
      frames: [],
      frameCount: 0,
    }
    sockets.set(requestId, record)
    return record
  }
  session.on('Network.webSocketCreated', payload => {
    ensureSocket(payload)
  })
  session.on('Network.webSocketWillSendHandshakeRequest', payload => {
    const record = ensureSocket(payload)
    if (!record) return
    const request = payload.request as Record<string, unknown> | undefined
    const headers = request?.headers as Record<string, unknown> | undefined
    if (headers) {
      const protocol = headers['Sec-WebSocket-Protocol'] ?? headers['sec-websocket-protocol']
      if (typeof protocol === 'string') record.protocol = protocol.slice(0, 128)
    }
  })
  session.on('Network.webSocketHandshakeResponseReceived', payload => {
    const record = ensureSocket(payload)
    if (!record) return
    const response = payload.response as Record<string, unknown> | undefined
    const status = response?.status
    if (typeof status === 'number') record.handshakeStatus = status
  })
  const recordFrame = (direction: 'sent' | 'received', payload: Record<string, unknown>) => {
    const record = ensureSocket(payload)
    if (!record) return
    if (record.frames.length >= 40) return
    const response = payload.response as Record<string, unknown> | undefined
    const rawData = response?.payloadData
    const opcode = typeof response?.opcode === 'number' ? response.opcode : null
    record.frames.push({
      direction,
      opcode,
      payloadLength: typeof rawData === 'string' ? rawData.length : 0,
      preview: boundedPreview(rawData),
      timestamp: Date.now(),
    })
    record.frameCount += 1
  }
  session.on('Network.webSocketFrameSent', payload => recordFrame('sent', payload))
  session.on('Network.webSocketFrameReceived', payload => recordFrame('received', payload))
  session.on('Network.webSocketClosed', payload => {
    const record = ensureSocket(payload)
    if (!record) return
    record.closedAt = Date.now()
  })
  session.on('Network.webSocketFrameError', payload => {
    const record = ensureSocket(payload)
    if (!record || record.frames.length >= 40) return
    record.frames.push({
      direction: 'received',
      opcode: null,
      payloadLength: 0,
      preview: `frame_error:${boundedPreview(payload.errorMessage)}`,
      timestamp: Date.now(),
    })
    record.frameCount += 1
  })
  try {
    await session.send('Network.enable')
  } catch {
    // Observation still works for events emitted by the browser even if enable is a no-op.
  }
  return session
}

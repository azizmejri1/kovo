/**
 * Layer-1 transport for the RequestBroker.
 *
 * Everything in this module is transport *plumbing* only: the broker keeps sole authority over
 * scope, approvals, redaction, DNS pinning and circuit breakers, and calls these primitives only
 * after a request has passed the same preflight as the legacy HTTP/1.1 path. Nothing here can
 * reach an origin the broker did not already authorize.
 *
 * Capabilities, all opt-in:
 *   - HTTP/2 (h2 / h2c) with per-(origin, pinned-address) connection pooling and an HTTP/1.1
 *     fallback when the peer cannot speak h2.
 *   - A `RaceBarrier` used by `executeRaceBurst` to release synchronized HTTP/2 streams on one
 *     connection (last-byte gating where a body is present).
 *   - Egress through a corporate HTTP(S) CONNECT proxy or a SOCKS5 proxy, mTLS client
 *     certificates, and an authorized User-Agent/header profile.
 *   - A turn-aware WebSocket session helper (awaited frames, continuation reassembly, cookies).
 */
import { Agent as HttpAgent, request as httpRequest } from 'node:http'
import type { IncomingMessage } from 'node:http'
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https'
import { connect as http2Connect } from 'node:http2'
import type { ClientHttp2Session } from 'node:http2'
import type { Socket as NetSocket } from 'node:net'
import { TLSSocket } from 'node:tls'
import type { DetailedPeerCertificate } from 'node:tls'
import type { Duplex } from 'node:stream'
import type { PublicAddress, RawHttpResponse, TlsMetadata, Transport } from './broker.ts'
import { socketEgressIp } from '../egress/gateway.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import {
  applyHeaderProfile,
  crlf,
  loadMtls,
  normalizeHeaderProfile,
  normalizeProxy,
  parseBooleanFlag,
  parseHeaderProfileFile,
  TransportConfigError,
} from './transport-config.ts'
import type { HeaderProfile, TransportConfig } from './transport-config.ts'
import type { RaceBarrier } from './transport-race.ts'
import { openStream } from './transport-socket.ts'
import {
  awaitH2Connect,
  buildH2RequestHeaders,
  closeAllSessions,
  collectH2Body,
  evictOldestSessions,
  h2Headers,
  H2UnavailableError,
  hasStartedH2,
  isH2ProtocolFailure,
  normalizeH2ResponseHeaders,
} from './transport-h2.ts'
import type { Http2PoolEntry } from './transport-h2.ts'
import { buildProxyHttp1Headers, openProxyHttp1Route, readProxiedHttp1Response } from './transport-proxy-h1.ts'

// Split modules (behavior-identical re-exports; this file stays the public entry point).
export { defaultUserAgent, TransportConfigError } from './transport-config.ts'
export type { EgressProxy, HeaderProfile, MtlsMaterial, TransportConfig } from './transport-config.ts'
export { RaceBarrier } from './transport-race.ts'
export { H2UnavailableError } from './transport-h2.ts'
export { WebSocketSession } from './transport-websocket.ts'
export type { WsAssembledMessage, WsSessionOptions } from './transport-websocket.ts'

/**
 * Resolve transport configuration from the environment plus explicit overrides.
 * Invalid configuration throws `TransportConfigError` — never silently downgrades.
 */
export function resolveTransportConfig(
  env: Record<string, string | undefined> = process.env,
  overrides: Partial<TransportConfig> = {},
): TransportConfig {
  const envHttp2 = parseBooleanFlag(env.KOVO_HTTP2, 'KOVO_HTTP2')
  const proxyRaw = env.KOVO_EGRESS_PROXY
  const proxy = proxyRaw ? normalizeProxy(proxyRaw) : undefined
  const mtls = loadMtls(env)

  let headerProfile: HeaderProfile | undefined
  if (env.KOVO_UA_PROFILE) {
    headerProfile = parseHeaderProfileFile(env.KOVO_UA_PROFILE)
  }
  if (env.KOVO_USER_AGENT !== undefined) {
    if (env.KOVO_USER_AGENT.trim() === '') {
      throw new TransportConfigError('KOVO_USER_AGENT must not be empty')
    }
    if (crlf.test(env.KOVO_USER_AGENT)) {
      throw new TransportConfigError('KOVO_USER_AGENT contains CR/LF/NUL')
    }
    headerProfile = { ...(headerProfile ?? { headers: {} }), userAgent: env.KOVO_USER_AGENT }
  }
  if (env.KOVO_AUTHORIZED_HEADERS) {
    let parsed: unknown
    try {
      parsed = JSON.parse(env.KOVO_AUTHORIZED_HEADERS)
    } catch (err) {
      throw new TransportConfigError(`KOVO_AUTHORIZED_HEADERS is not valid JSON: ${(err as Error).message}`)
    }
    const fromEnv = normalizeHeaderProfile(parsed, 'KOVO_AUTHORIZED_HEADERS')
    headerProfile = {
      ...(headerProfile?.userAgent ? { userAgent: headerProfile.userAgent } : {}),
      headers: { ...(headerProfile?.headers ?? {}), ...fromEnv.headers },
    }
    if (!headerProfile.userAgent && fromEnv.userAgent) headerProfile.userAgent = fromEnv.userAgent
  }

  const effectiveProxy = overrides.proxy ?? proxy
  const effectiveMtls = overrides.mtls ?? mtls
  const effectiveHeaderProfile = overrides.headerProfile ?? headerProfile
  return {
    http2: overrides.http2 ?? envHttp2 ?? false,
    ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
    ...(effectiveMtls ? { mtls: effectiveMtls } : {}),
    ...(effectiveHeaderProfile ? { headerProfile: effectiveHeaderProfile } : {}),
    ...(overrides.http2MaxSessions !== undefined ? { http2MaxSessions: overrides.http2MaxSessions } : {}),
  }
}

// ---------------------------------------------------------------------------
// TLS metadata (shared with the broker)
// ---------------------------------------------------------------------------

export function certObjectToRecord(obj: unknown): Record<string, string> {
  if (!obj || typeof obj !== 'object') return {}
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v.slice(0, 256)
    else if (Array.isArray(v)) out[k] = v.map(String).join(', ').slice(0, 256)
  }
  return out
}

export function hostnameMatchesPattern(hostname: string, pattern: string): boolean {
  const h = hostname.toLowerCase()
  const p = pattern.toLowerCase()
  if (p === h) return true
  if (p.startsWith('*.')) {
    const suffix = p.slice(1) // ".example.com"
    const rest = h.slice(0, -suffix.length)
    return h.endsWith(suffix) && rest.length > 0 && !rest.includes('.')
  }
  return false
}

export function extractTlsMetadata(socket: TLSSocket, hostname: string): TlsMetadata {
  const protocol = socket.getProtocol() ?? null
  const cipherObj = socket.getCipher()
  const cipher = cipherObj?.name ?? null
  const cert = socket.getPeerCertificate(false) as DetailedPeerCertificate | Record<string, never>
  const hasCert = Boolean(cert && Object.keys(cert).length > 0)
  const subject = hasCert ? certObjectToRecord(cert.subject) : {}
  const issuer = hasCert ? certObjectToRecord(cert.issuer) : {}
  const rawSans = hasCert && typeof cert.subjectaltname === 'string' ? cert.subjectaltname : ''
  const sans = rawSans
    .split(',')
    .map(entry => entry.trim())
    .filter(Boolean)
    .map(entry => entry.replace(/^(?:DNS|IP Address):/i, '').trim())
    .slice(0, 64)
  const validFrom = hasCert && typeof cert.valid_from === 'string' ? cert.valid_from : null
  const validTo = hasCert && typeof cert.valid_to === 'string' ? cert.valid_to : null
  const expiryMs = validTo ? Date.parse(validTo) : NaN
  const daysUntilExpiry = Number.isFinite(expiryMs)
    ? Math.floor((expiryMs - Date.now()) / (24 * 60 * 60 * 1000))
    : null
  const expired = Number.isFinite(expiryMs) ? expiryMs < Date.now() : false
  const cn = subject.CN
  const hostnameMatchesSan = sans.length > 0
    ? sans.some(san => hostnameMatchesPattern(hostname, san))
    : Boolean(cn && hostnameMatchesPattern(hostname, cn))
  const weakProtocol = Boolean(protocol && /^(?:SSLv|TLSv1(?:\.0|\.1)?$)/i.test(protocol))
  return {
    protocol,
    cipher,
    authorized: Boolean(socket.authorized),
    authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
    subject,
    issuer,
    sans,
    validFrom,
    validTo,
    fingerprint256: hasCert && typeof cert.fingerprint256 === 'string' ? cert.fingerprint256 : null,
    serialNumber: hasCert && typeof cert.serialNumber === 'string' ? cert.serialNumber : null,
    daysUntilExpiry,
    expired,
    hostnameMatchesSan,
    weakProtocol,
  }
}

export type HttpTransportOptions = {
  method?: string
  headers?: Record<string, string>
  body?: string
  maxBodyBytes?: number
  readBody?: boolean
  rejectUnauthorized?: boolean
  raceBarrier?: RaceBarrier
  /** Internal: force the HTTP/1.1 path (used after an h2 downgrade). */
  forceHttp1?: boolean
  /** H-2: Tenant namespace for per-tenant kill-switch checks. */
  tenantId?: string | null
  /** H-2: Optional kill-switch instance. */
  killSwitch?: GlobalKillSwitch
}

export type HttpTransport = Transport & {
  close: () => void
  mode: 'http2' | 'http1'
  isHttp2Enabled: () => boolean
}

const defaultMaxBodyBytes = 1024 * 1024
const hardMaxBodyBytes = 2 * 1024 * 1024

/**
 * Build the broker's default transport: HTTP/2 when enabled, with a transparent fallback to the
 * supplied HTTP/1.1 implementation. Scope/approval/redaction all happen in the broker *before*
 * this function is called, so both paths share the exact same preflight.
 */
export function createHttpTransport(config: TransportConfig, fallback: Transport): HttpTransport {
  const sessions = new Map<string, Http2PoolEntry>()
  const unavailable = new Set<string>()
  const maxSessions = Math.max(1, Math.min(config.http2MaxSessions ?? 8, 64))

  const profileAgent = (headers: Record<string, string>) => applyHeaderProfile(config, headers)

  const evict = () => evictOldestSessions(sessions, maxSessions)

  const pendingSessions = new Map<string, Promise<ClientHttp2Session>>()

  const openSession = async (
    url: URL,
    address: PublicAddress,
    signal: AbortSignal,
    rejectUnauthorized: boolean,
    key: string,
  ): Promise<ClientHttp2Session> => {
    const socket = await openStream(url, address, signal, {
      rejectUnauthorized,
      ...(config.proxy ? { proxy: config.proxy } : {}),
      ...(config.mtls ? { mtls: config.mtls } : {}),
      ...(url.protocol === 'https:' ? { alpn: ['h2', 'http/1.1'] } : {}),
    })

    const session = http2Connect(url.origin, {
      createConnection: () => socket as NetSocket,
      settings: { enablePush: false },
    })
    const entry: Http2PoolEntry = { session, key, authority: url.origin, lastUsed: Date.now(), socket }
    sessions.set(key, entry)
    evict()

    const forget = () => {
      if (sessions.get(key) === entry) sessions.delete(key)
    }
    session.once('close', forget)
    session.once('error', forget)
    session.once('goaway', forget)

    await awaitH2Connect(session, signal)
    return session
  }

  const getSession = async (
    url: URL,
    address: PublicAddress,
    signal: AbortSignal,
    rejectUnauthorized: boolean,
  ): Promise<ClientHttp2Session> => {
    const key = `${url.origin}\0${address.address}\0${config.proxy ? config.proxy.protocol + config.proxy.host + config.proxy.port : ''}`
    const existing = sessions.get(key)
    if (existing && !existing.session.closed && !existing.session.destroyed) {
      existing.lastUsed = Date.now()
      return existing.session
    }
    if (existing) sessions.delete(key)
    // Single-flight: a synchronized burst must share one connection, not dial once per stream.
    const pending = pendingSessions.get(key)
    if (pending) return pending
    const promise = openSession(url, address, signal, rejectUnauthorized, key)
    pendingSessions.set(key, promise)
    try {
      return await promise
    } finally {
      pendingSessions.delete(key)
    }
  }

  const sendH2 = async (
    url: URL,
    address: PublicAddress,
    signal: AbortSignal,
    options: HttpTransportOptions,
  ): Promise<RawHttpResponse> => {
    const methodName = (options.method ?? 'GET').toUpperCase()
    const session = await getSession(url, address, signal, options.rejectUnauthorized ?? true)
    const headers = buildH2RequestHeaders(config, options)

    const requestHeaders = h2Headers(url, methodName, headers)

    // Every participant waits for the barrier before its HEADERS frame is written, so a race
    // burst arrives on the wire in one event-loop turn on the single pooled connection.
    if (options.raceBarrier) await options.raceBarrier.arrive()
    signal.throwIfAborted()

    return new Promise<RawHttpResponse>((resolve, reject) => {
      let settled = false
      const stream = session.request(requestHeaders, { endStream: false })
      const tls = session.socket instanceof TLSSocket ? extractTlsMetadata(session.socket, url.hostname) : undefined
      const egressIp = socketEgressIp(session.socket), egress = egressIp ? { egressIp } : {} // real socket, never a fallback
      const fail = (err: Error) => {
        if (settled) return
        settled = true
        signal.removeEventListener('abort', onAbort)
        reject(err)
      }
      const onAbort = () => {
        try { stream.close(8) } catch { /* ignore */ }
        fail(signal.reason ?? new Error('aborted'))
      }
      signal.addEventListener('abort', onAbort, { once: true })

      stream.once('response', rawHeaders => {
        try {
          const status = Number(rawHeaders[':status'] ?? 0)
          const responseHeaders = normalizeH2ResponseHeaders(rawHeaders)
          const cap = Math.min(options.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes)
          if (!(options.readBody ?? false) || methodName === 'HEAD') {
            settled = true
            signal.removeEventListener('abort', onAbort)
            resolve({ status, headers: responseHeaders, body: '', bodyBytes: 0, bodyTruncated: false, tls, ...egress })
            try { stream.close(8) } catch { /* ignore */ }
            return
          }
          collectH2Body(stream, responseHeaders, cap).then(result => {
            if (settled) return
            settled = true
            signal.removeEventListener('abort', onAbort)
            resolve({ status, headers: result.headers, body: result.body, bodyBytes: result.bodyBytes, bodyTruncated: result.bodyTruncated, tls, ...egress })
          }).catch(fail)
        } catch (err) {
          fail(err instanceof Error ? err : new Error(String(err)))
        }
      })

      stream.once('error', err => fail(err))
      stream.once('aborted', () => fail(new Error('HTTP/2 stream aborted')))

      if (options.body !== undefined && options.body !== '') {
        stream.write(options.body)
        stream.end()
      } else {
        stream.end()
      }
    })
  }

  const proxyHttp1 = async (
    url: URL,
    address: PublicAddress,
    signal: AbortSignal,
    options: HttpTransportOptions,
  ): Promise<RawHttpResponse> => {
    const proxy = config.proxy
    if (!proxy) throw new Error('proxyHttp1 called without a proxy')
    const methodName = (options.method ?? 'GET').toUpperCase()
    const headers = buildProxyHttp1Headers(config, options)
    const { socket, requestHost, requestPort, requestPath, extraHeaders } = await openProxyHttp1Route(
      url, address, signal, proxy, { rejectUnauthorized: options.rejectUnauthorized ?? true, mtls: config.mtls }, headers,
    )

    const useTls = socket instanceof TLSSocket
    const agent = socket
      ? useTls
        ? new HttpsAgent({ keepAlive: false })
        : new HttpAgent({ keepAlive: false })
      : undefined
    if (agent && socket) {
      // Route the single request over the pre-established tunnel.
      ;(agent as unknown as { createConnection: () => NetSocket }).createConnection = () => socket
    }

    const requestOptions = {
      host: requestHost,
      port: requestPort,
      path: requestPath,
      method: methodName,
      headers: { ...headers, ...extraHeaders },
      signal,
      ...(agent ? { agent } : {}),
    }

    return new Promise<RawHttpResponse>((resolve, reject) => {
      let done = false
      let activeDecomp: Duplex | undefined
      let activeRes: IncomingMessage | undefined
      const cleanup = () => {
        signal.removeEventListener('abort', onAbort)
      }
      const fail = (err: unknown) => {
        if (done) return
        done = true
        cleanup()
        try { activeDecomp?.destroy() } catch { /* ignore */ }
        try { activeRes?.destroy() } catch { /* ignore */ }
        try { req.destroy() } catch { /* ignore */ }
        reject(err)
      }
      const onResponse = (res: IncomingMessage) => {
        try {
          activeRes = res
          const tls = res.socket instanceof TLSSocket ? extractTlsMetadata(res.socket, url.hostname) : undefined, egressIp = socketEgressIp(res.socket)
          const cap = Math.min(options.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes)
          readProxiedHttp1Response(res, {
            methodName, readBody: options.readBody, cap, tls, egressIp, resolve, fail,
            isDone: () => done,
            markDone: () => { done = true; cleanup() },
            trackDecomp: stream => { activeDecomp = stream },
          })
        } catch (err) {
          fail(err)
        }
      }
      const req = useTls
        ? httpsRequest(requestOptions as never, onResponse)
        : httpRequest(requestOptions as never, onResponse)
      const onAbort = () => fail(signal.reason ?? new Error('Proxied HTTP/1.1 request aborted.'))
      if (signal.aborted) {
        onAbort()
        return
      }
      signal.addEventListener('abort', onAbort, { once: true })
      req.once('error', err => fail(err))
      if (options.body !== undefined) req.write(options.body)
      req.end()
    })
  }

  const sendHttp1 = (url: URL, address: PublicAddress, signal: AbortSignal, options: HttpTransportOptions) => config.proxy
    ? proxyHttp1(url, address, signal, options)
    : fallback(url, address, signal, { ...options, headers: profileAgent(options.headers ?? {}) })

  const transport = (async (
    url: URL,
    address: PublicAddress,
    signal: AbortSignal,
    options: HttpTransportOptions = {},
  ): Promise<RawHttpResponse> => {
    const methodName = (options.method ?? 'GET').toUpperCase()
    const idempotent = methodName === 'GET' || methodName === 'HEAD' || methodName === 'OPTIONS'
    const key = `${url.origin}\0${address.address}`
    const canUseH2 = config.http2 && options.forceHttp1 !== true && !unavailable.has(key) &&
      !(config.proxy && url.protocol === 'http:')

    if (canUseH2) {
      try {
        return await sendH2(url, address, signal, options)
      } catch (err) {
        options.raceBarrier?.skip()
        const protocolFailure = isH2ProtocolFailure(err)
        if (protocolFailure) unavailable.add(key)
        // Never replay a non-idempotent request whose bytes may already have reached the target.
        const safe = err instanceof H2UnavailableError ? err.safeToRetry : (protocolFailure && (idempotent || !hasStartedH2(err as Error)))
        if (!safe && !idempotent) throw err
        return sendHttp1(url, address, signal, options)
      }
    }

    // Barrier participants that never touch h2 must release their peers.
    options.raceBarrier?.skip()
    return sendHttp1(url, address, signal, options)
  }) as unknown as HttpTransport

  transport.close = () => closeAllSessions(sessions)
  transport.mode = config.http2 ? 'http2' : 'http1'
  transport.isHttp2Enabled = () => config.http2
  return transport
}

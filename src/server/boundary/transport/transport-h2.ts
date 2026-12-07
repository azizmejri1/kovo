/** HTTP/2 helpers for the RequestBroker Layer-1 transport (split from `transport.ts`). */
import type { IncomingHttpHeaders } from 'node:http'
import type {
  ClientHttp2Session,
  ClientHttp2Stream,
  IncomingHttpHeaders as Http2IncomingHeaders,
  IncomingHttpStatusHeader,
} from 'node:http2'
import type { Socket as NetSocket } from 'node:net'
import type { TLSSocket } from 'node:tls'
import { pipeline } from 'node:stream'
import type { Duplex } from 'node:stream'
import { createBrotliDecompress, createGunzip, createInflate } from 'node:zlib'
import { cloneNullProtoHeaders, isReservedProtoHeaderKey } from '../egress/gateway.ts'
import { rawWirePathOf } from '../egress/gateway-http1.ts'
import { canonicalizeUniqueHeaders, defaultUserAgent } from './transport-config.ts'
import type { TransportConfig } from './transport-config.ts'

// ---------------------------------------------------------------------------
// HTTP/2 transport
// ---------------------------------------------------------------------------

export class H2UnavailableError extends Error {
  readonly safeToRetry: boolean
  constructor(message: string, safeToRetry: boolean) {
    super(message)
    this.name = 'H2UnavailableError'
    this.safeToRetry = safeToRetry
  }
}

export type Http2PoolEntry = {
  session: ClientHttp2Session
  key: string
  authority: string
  lastUsed: number
  socket: NetSocket | TLSSocket
}

export const h2UnavailableCodes = new Set([
  'ERR_HTTP2_ERROR',
  'ERR_HTTP2_PROTOCOL_ERROR',
  'ERR_HTTP2_STREAM_ERROR',
  'ERR_HTTP2_INVALID_SESSION',
  'ERR_SSL_WRONG_VERSION_NUMBER',
  'ERR_SSL_NO_APPLICATION_PROTOCOL',
])

const hopByHopHeaders = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
])

export function h2Headers(
  url: URL,
  method: string,
  headers: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {
    ':method': method,
    ':scheme': url.protocol.replace(':', ''),
    ':authority': url.host,
    ':path': rawWirePathOf(url) ?? `${url.pathname}${url.search}`,
  }
  const normalized = canonicalizeUniqueHeaders(headers, 'HTTP/2 headers')
  for (const [k, v] of Object.entries(normalized)) {
    if (k.startsWith(':') || hopByHopHeaders.has(k)) continue
    // Connection-specific header lists are illegal on HTTP/2.
    out[k] = v
  }
  return out
}

export function decompressStream(headers: IncomingHttpHeaders): {
  stream?: Duplex
  decompressed: boolean
} {
  const encoding = String(headers['content-encoding'] ?? '')
    .toLowerCase()
    .trim()
  if (encoding === 'gzip' || encoding === 'x-gzip')
    return { stream: createGunzip(), decompressed: true }
  if (encoding === 'deflate') return { stream: createInflate(), decompressed: true }
  if (encoding === 'br') return { stream: createBrotliDecompress(), decompressed: true }
  return { decompressed: false }
}

/** Extract the response body from an h2 stream, honoring size caps and content-encoding (`R2-H-19`). */
export function collectH2Body(
  stream: ClientHttp2Stream,
  headers: IncomingHttpHeaders,
  cap: number,
): Promise<{
  body: string
  bodyBytes: number
  bodyTruncated: boolean
  headers: IncomingHttpHeaders
}> {
  return new Promise((resolve, reject) => {
    const decomp = decompressStream(headers)
    const source: NodeJS.ReadableStream = decomp.stream ?? stream
    const chunks: Buffer[] = []
    let total = 0
    let truncated = false
    let settled = false
    const finish = () => {
      try {
        if (settled) return
        settled = true
        const outHeaders = cloneNullProtoHeaders(headers)
        if (decomp.decompressed) {
          delete outHeaders['content-encoding']
          delete outHeaders['content-length']
        }
        resolve({
          body: Buffer.concat(chunks).toString('utf8'),
          bodyBytes: total,
          bodyTruncated: truncated,
          headers: outHeaders,
        })
      } catch (err) {
        fail(err)
      }
    }
    const fail = (err: unknown) => {
      if (settled) return
      settled = true
      try {
        decomp.stream?.destroy()
      } catch {
        /* ignore */
      }
      reject(err)
    }
    if (decomp.stream) {
      pipeline(stream, decomp.stream, err => {
        if (settled) return
        if (err) {
          if (truncated) finish()
          else fail(err)
        }
      })
    }
    source.on('data', (chunk: Buffer) => {
      try {
        if (settled) return
        if (total + chunk.length > cap) {
          const remaining = cap - total
          if (remaining > 0) chunks.push(chunk.subarray(0, remaining))
          total = cap
          truncated = true
          try {
            decomp.stream?.destroy()
          } catch {
            /* ignore */
          }
          try {
            stream.close(8 /* NGHTTP2_CANCEL */)
          } catch {
            /* ignore */
          }
          finish()
          return
        }
        chunks.push(chunk)
        total += chunk.length
      } catch (err) {
        fail(err)
      }
    })
    source.once('end', finish)
    source.once('error', err => {
      if (settled) return
      if (truncated) finish()
      else fail(err)
    })
    stream.once('error', err => {
      if (settled) return
      if (truncated) finish()
      else fail(err)
    })
    stream.once('aborted', () => {
      if (settled) return
      if (truncated) finish()
      else fail(new Error('HTTP/2 stream aborted'))
    })
    stream.once('close', () => {
      if (settled) return
      if (truncated) finish()
      else if (!stream.readableEnded) fail(new Error('HTTP/2 stream closed prematurely'))
    })
  })
}

/** Conservative check that the failure happened before any request bytes were flushed. */
export function hasStartedH2(err: Error): boolean {
  const code = (err as NodeJS.ErrnoException).code ?? ''
  return !(
    code === 'ECONNREFUSED' ||
    code === 'ENOTFOUND' ||
    code === 'EHOSTUNREACH' ||
    code === 'ENETUNREACH' ||
    code === 'CERT_HAS_EXPIRED' ||
    code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
    code === 'ERR_TLS_CERT_ALTNAME_INVALID'
  )
}

/** Close and drop least-recently-used pooled sessions until the pool fits `maxSessions`. */
export function evictOldestSessions(
  sessions: Map<string, Http2PoolEntry>,
  maxSessions: number,
): void {
  while (sessions.size > maxSessions) {
    let oldestKey: string | undefined
    let oldest = Infinity
    for (const [key, entry] of sessions) {
      if (entry.lastUsed < oldest) {
        oldest = entry.lastUsed
        oldestKey = key
      }
    }
    if (!oldestKey) break
    const entry = sessions.get(oldestKey)
    sessions.delete(oldestKey)
    try {
      entry?.session.close()
    } catch {
      /* ignore */
    }
  }
}

/** Resolve once the HTTP/2 session connects; reject on session error or caller abort. */
export function awaitH2Connect(session: ClientHttp2Session, signal: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new Error('aborted'))
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    session.once('connect', () => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    })
    session.once('error', err => {
      signal.removeEventListener('abort', onAbort)
      reject(err)
    })
  })
}

/** Canonical HTTP/2 request headers: caller headers, header-profile gap fill, then defaults. */
export function buildH2RequestHeaders(
  config: TransportConfig,
  options: { headers?: Record<string, string>; body?: string },
): Record<string, string> {
  const headers = canonicalizeUniqueHeaders({ ...(options.headers ?? {}) }, 'HTTP/2 headers')
  if (config.headerProfile?.userAgent && headers['user-agent'] === undefined) {
    headers['user-agent'] = config.headerProfile.userAgent
  }
  for (const [name, value] of Object.entries(config.headerProfile?.headers ?? {})) {
    if (headers[name] === undefined) headers[name] = value
  }
  if (headers['user-agent'] === undefined) headers['user-agent'] = defaultUserAgent
  if (headers.accept === undefined) headers.accept = 'text/html, application/json;q=0.9, */*;q=0.1'
  if (headers['accept-encoding'] === undefined) headers['accept-encoding'] = 'gzip, deflate, br'
  if (options.body !== undefined && headers['content-type'] === undefined)
    headers['content-type'] = 'application/json'
  return headers
}

/** Null-prototype response headers from an HTTP/2 response (pseudo + reserved keys dropped). */
export function normalizeH2ResponseHeaders(
  rawHeaders: Http2IncomingHeaders & IncomingHttpStatusHeader,
): IncomingHttpHeaders {
  const responseHeaders = Object.create(null) as IncomingHttpHeaders
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (k.startsWith(':')) continue
    const lower = k.toLowerCase()
    if (isReservedProtoHeaderKey(lower)) continue
    if (lower === 'set-cookie') {
      responseHeaders[lower] = Array.isArray(v) ? v.map(String) : [String(v)]
    } else {
      responseHeaders[lower] = Array.isArray(v) ? v.map(String).join(', ') : String(v)
    }
  }
  return responseHeaders
}

/** True when an h2 attempt failed for a protocol-level reason (the origin should stay on HTTP/1.1). */
export function isH2ProtocolFailure(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException)?.code ?? ''
  return (
    err instanceof H2UnavailableError ||
    h2UnavailableCodes.has(code) ||
    /protocol error|NGHTTP2|ALPN/i.test((err as Error).message ?? '')
  )
}

/** Close every pooled session (errors ignored) and empty the pool. */
export function closeAllSessions(sessions: Map<string, Http2PoolEntry>): void {
  for (const entry of sessions.values()) {
    try {
      entry.session.close()
    } catch {
      /* ignore */
    }
  }
  sessions.clear()
}

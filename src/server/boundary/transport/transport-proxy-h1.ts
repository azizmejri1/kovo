/**
 * Proxied HTTP/1.1 plumbing for the RequestBroker Layer-1 transport (split from `transport.ts`):
 * header preparation, tunnel/route selection through the configured egress proxy, and bounded
 * response-body collection. The raw HTTP request itself is still issued by `transport.ts`.
 */
import type { IncomingMessage } from 'node:http'
import type { Socket as NetSocket } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import { pipeline } from 'node:stream'
import type { Duplex } from 'node:stream'
import type { PublicAddress, RawHttpResponse, TlsMetadata } from './broker.ts'
import { cloneNullProtoHeaders, parseRawHeadersNullProto } from '../egress/gateway.ts'
import { rawWirePathOf } from '../egress/gateway-http1.ts'
import { applyHeaderProfile, defaultUserAgent, TransportConfigError } from './transport-config.ts'
import type { EgressProxy, MtlsMaterial, TransportConfig } from './transport-config.ts'
import { decompressStream } from './transport-h2.ts'
import {
  connectTcp,
  httpProxyTunnel,
  socks5Tunnel,
  tlsOptions,
  waitForTls,
} from './transport-socket.ts'

/** Profile-merged request headers for a proxied HTTP/1.1 request, with defaults and body framing. */
export function buildProxyHttp1Headers(
  config: TransportConfig,
  options: { headers?: Record<string, string>; body?: string },
): Record<string, string> {
  const headers = applyHeaderProfile(config, { ...(options.headers ?? {}) })
  if (headers['user-agent'] === undefined) headers['user-agent'] = defaultUserAgent
  if (headers.accept === undefined) headers.accept = 'text/html, application/json;q=0.9, */*;q=0.1'
  if (headers['accept-encoding'] === undefined) headers['accept-encoding'] = 'gzip, deflate, br'
  if (options.body !== undefined) {
    if (headers['content-type'] === undefined) headers['content-type'] = 'application/json'
    headers['content-length'] = String(Buffer.byteLength(options.body))
  }
  return headers
}

export type ProxyHttp1Route = {
  socket: NetSocket | undefined
  requestHost: string
  requestPort: number
  requestPath: string
  extraHeaders: Record<string, string>
}

/**
 * Pick the request line target for a proxied HTTP/1.1 request and, where needed, open the
 * CONNECT / SOCKS5 tunnel (TLS inside it for https targets). Mutates `headers.host`.
 */
export async function openProxyHttp1Route(
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  proxy: EgressProxy,
  tlsAuth: { rejectUnauthorized: boolean; mtls: MtlsMaterial | undefined },
  headers: Record<string, string>,
): Promise<ProxyHttp1Route> {
  const isHttps = url.protocol === 'https:'
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80
  const rawPath = rawWirePathOf(url)
  let socket: NetSocket | undefined
  let requestHost = proxy.host
  let requestPort = proxy.port
  let requestPath = rawPath ?? `${url.pathname}${url.search}`
  let extraHeaders: Record<string, string> = {}

  if (isHttps) {
    // CONNECT tunnel (HTTP proxy) or SOCKS5 tunnel, then TLS inside it.
    const raw = await connectTcp(proxy.host, proxy.port, signal)
    socket =
      proxy.protocol === 'socks5:' || proxy.protocol === 'socks5h:'
        ? await socks5Tunnel(
            raw,
            { host: url.hostname.replace(/^\[|\]$/g, ''), port, address: address.address },
            proxy,
            signal,
          )
        : await httpProxyTunnel(raw, { host: url.hostname, port }, proxy, signal)
    const tlsSocket = tlsConnect(tlsOptions(url, tlsAuth.rejectUnauthorized, tlsAuth.mtls, socket))
    await waitForTls(tlsSocket, signal)
    socket = tlsSocket
    requestHost = url.hostname
    requestPort = port
    headers.host = url.host
  } else if (proxy.protocol === 'http:') {
    // Plain HTTP through an HTTP proxy: absolute-form request line.
    requestPath = rawPath ? `${url.origin}${rawPath}` : url.href
    headers.host = url.host
    if (proxy.authorization) extraHeaders['proxy-authorization'] = proxy.authorization
  } else if (proxy.protocol === 'https:') {
    // Fail closed: an HTTPS proxy needs a CONNECT tunnel, which we only implement for TLS
    // targets. Silently sending plaintext to the proxy would leak the request outside it.
    throw new TransportConfigError('HTTPS egress proxy requires an https:// target')
  } else {
    const raw = await connectTcp(proxy.host, proxy.port, signal)
    socket = await socks5Tunnel(
      raw,
      { host: url.hostname.replace(/^\[|\]$/g, ''), port, address: address.address },
      proxy,
      signal,
    )
    requestHost = address.address
    requestPort = port
    headers.host = url.host
  }
  return { socket, requestHost, requestPort, requestPath, extraHeaders }
}

/** Settlement hooks the facade's request promise lends to {@link readProxiedHttp1Response}. */
export type ProxiedHttp1ResponseContext = {
  methodName: string
  readBody: boolean | undefined
  cap: number
  tls: TlsMetadata | undefined
  egressIp: string | undefined
  isDone: () => boolean
  /** Mark the request settled and detach the abort listener (before building the result). */
  markDone: () => void
  trackDecomp: (stream: Duplex | undefined) => void
  resolve: (value: RawHttpResponse) => void
  fail: (err: unknown) => void
}

/** Collect a proxied HTTP/1.1 response (decompressed, capped at `ctx.cap` bytes) and settle it. */
export function readProxiedHttp1Response(
  res: IncomingMessage,
  ctx: ProxiedHttp1ResponseContext,
): void {
  const { methodName, cap, tls, egressIp, resolve, fail } = ctx
  const parsedHeaders = parseRawHeadersNullProto(res.rawHeaders)
  if (!(ctx.readBody ?? false) || methodName === 'HEAD') {
    if (!ctx.isDone()) {
      ctx.markDone()
      resolve({
        status: res.statusCode ?? 0,
        headers: parsedHeaders,
        body: '',
        bodyBytes: 0,
        bodyTruncated: false,
        tls,
        ...(egressIp ? { egressIp } : {}),
      })
    }
    res.destroy()
    return
  }
  const decomp = decompressStream(parsedHeaders)
  ctx.trackDecomp(decomp.stream)
  const source: NodeJS.ReadableStream = decomp.stream ?? res
  const chunks: Buffer[] = []
  let total = 0
  let truncated = false
  const finish = () => {
    try {
      if (ctx.isDone()) return
      ctx.markDone()
      const outHeaders = cloneNullProtoHeaders(parsedHeaders)
      if (decomp.decompressed) {
        delete outHeaders['content-encoding']
        delete outHeaders['content-length']
      }
      resolve({
        status: res.statusCode ?? 0,
        headers: outHeaders,
        body: Buffer.concat(chunks).toString('utf8'),
        bodyBytes: total,
        bodyTruncated: truncated,
        tls,
        ...(egressIp ? { egressIp } : {}),
      })
    } catch (err) {
      fail(err)
    }
  }
  if (decomp.stream) {
    pipeline(res, decomp.stream, err => {
      if (ctx.isDone()) return
      if (err) {
        if (truncated) finish()
        else fail(err)
      }
    })
  }
  source.on('data', (chunk: Buffer) => {
    try {
      if (ctx.isDone()) return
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
        res.destroy()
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
    if (ctx.isDone()) return
    if (truncated) finish()
    else fail(err)
  })
  res.once('aborted', () => {
    if (ctx.isDone()) return
    if (truncated) finish()
    else fail(new Error('Proxied HTTP/1.1 response aborted mid-body.'))
  })
  res.once('close', () => {
    if (ctx.isDone()) return
    if (truncated) finish()
    else if (!res.complete)
      fail(new Error('Proxied HTTP/1.1 response closed prematurely mid-body.'))
  })
}

/**
 * `EgressGateway` pinned-IP HTTP/1.1 dialers: the buffered single-hop dial behind `egressFetch`
 * and the `RequestBroker` raw transport hook behind `egressRawHttp1`.
 */
import type { IncomingMessage } from 'node:http'
import { isAbsolute } from 'node:path'
import type { Duplex } from 'node:stream'
import { pipeline } from 'node:stream'
import { TLSSocket } from 'node:tls'
import { isIpLiteralHost } from '../../public-suffix.ts'
import {
  createPinnedLookup,
  isMetadataOrLinkLocalAddress,
  stripBracketsAndZone,
} from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  cloneNullProtoHeaders,
  createResponseDecompressor,
  killSwitchAwareEgressError,
  DEFAULT_MAX_RESPONSE_BYTES,
  parseRawHeadersNullProto,
  responseHeadersFromRawHeaders,
} from './gateway-headers.ts'
import { EgressDeniedError, socketEgressIp } from './gateway-types.ts'
import type { EgressGatewayHost, EgressRawHttp1Response, PinnedAddress } from './gateway-types.ts'
import type { EgressRawHttp1Options } from './gateway.ts'

const RAW_WIRE_PATH_BY_URL = new WeakMap<URL, string>()

/** Node `http.request` accepts only `\u0021-\u00ff` request-target bytes (else `ERR_UNESCAPED_CHARACTERS` on write). */
const isValidRawWirePath = (rawPath: string): boolean =>
  rawPath.startsWith('/') && !rawPath.startsWith('//') && !/[^\u0021-\u00ff]/.test(rawPath)

/**
 * Bind an admission-approved raw wire request-target to an ephemeral per-hop `URL` instance.
 * Consumed strictly by the pinned H1, proxied H1, and H2 wire writers (never leaks across `new URL` redirects).
 */
export function bindRawWirePath(url: URL, rawPath: string): URL {
  if (!isValidRawWirePath(rawPath)) {
    throw new Error(
      'Raw wire path must be a single-slash origin-form path of visible \\u0021-\\u00ff characters.',
    )
  }
  RAW_WIRE_PATH_BY_URL.set(url, rawPath)
  return url
}

/** Read the admission-bound raw wire request-target for `url`, or `undefined` when absent. */
export function rawWirePathOf(url: URL): string | undefined {
  const raw = RAW_WIRE_PATH_BY_URL.get(url)
  return raw !== undefined && isValidRawWirePath(raw) ? raw : undefined
}

// ---------------------------------------------------------------------------
// Buffered Single-Hop Dial (`egressFetch`)
// ---------------------------------------------------------------------------

export async function dialSinglePinnedHttp1(
  host: EgressGatewayHost,
  params: {
    url: URL
    hostname: string
    addresses: readonly PinnedAddress[]
    method: string
    headers: Record<string, string>
    body: Buffer | undefined
    timeoutMs: number
    maxResponseBytes: number
    rejectUnauthorized: boolean
    signal?: AbortSignal
  },
): Promise<Response> {
  const {
    url,
    hostname,
    addresses,
    method,
    headers,
    body,
    timeoutMs,
    maxResponseBytes,
    rejectUnauthorized,
    signal,
  } = params
  const reqHeaders: Record<string, string> = { ...headers }
  const hasHostHeader = Object.keys(reqHeaders).some(k => k.toLowerCase() === 'host')
  if (!hasHostHeader) reqHeaders.host = url.host
  if (body && !Object.keys(reqHeaders).some(k => k.toLowerCase() === 'content-length')) {
    reqHeaders['content-length'] = String(body.byteLength)
  }

  const requestFn = url.protocol === 'https:' ? host.httpsRequest : host.httpRequest
  return await new Promise<Response>((resolve, reject) => {
    let settled = false
    const finish = (err: unknown, value?: Response) => {
      if (settled) return
      settled = true
      signal?.removeEventListener('abort', onAbort)
      if (err) reject(err)
      else resolve(value!)
    }

    const req = requestFn(
      {
        protocol: url.protocol,
        hostname,
        port: url.port || undefined,
        path: `${url.pathname}${url.search}`,
        method,
        headers: reqHeaders,
        agent: false,
        timeout: timeoutMs, // `timeout` arms pre-connect; req.setTimeout only arms after 'connect' (blackholed SYNs hung >80s)
        lookup: createPinnedLookup(hostname, addresses) as never,
        ...(url.protocol === 'https:'
          ? {
              servername: !isIpLiteralHost(hostname) ? hostname : undefined,
              rejectUnauthorized,
            }
          : {}),
      },
      res => {
        try {
          const chunks: Buffer[] = []
          let total = 0
          res.on('data', (chunk: Buffer) => {
            try {
              total += chunk.byteLength
              if (total > maxResponseBytes) {
                const err = new EgressDeniedError(
                  'response_too_large',
                  `Egress response exceeded the ${maxResponseBytes}-byte size limit.`,
                )
                req.destroy(err)
                finish(err)
                return
              }
              chunks.push(chunk)
            } catch (err) {
              req.destroy()
              finish(err)
            }
          })
          res.on('end', () => {
            try {
              const status = res.statusCode ?? 0
              const responseBody = status === 204 || status === 304 ? null : Buffer.concat(chunks)
              finish(
                null,
                new Response(responseBody, {
                  status,
                  statusText: res.statusMessage ?? '',
                  headers: responseHeadersFromRawHeaders(res.rawHeaders),
                }),
              )
            } catch (err) {
              req.destroy()
              finish(err)
            }
          })
          res.on('error', err => finish(err))
          res.once('aborted', () => finish(new Error('Egress HTTP/1.1 response aborted mid-body.')))
          res.once('close', () => {
            if (!settled && !res.complete) {
              finish(new Error('Egress HTTP/1.1 response closed prematurely mid-body.'))
            }
          })
        } catch (err) {
          req.destroy()
          finish(err)
        }
      },
    )

    req.setTimeout(timeoutMs, () => {
      const err = new Error(`Egress request timed out after ${timeoutMs}ms.`)
      req.destroy(err)
      finish(err)
    })
    req.on('error', err => finish(err))

    const onAbort = () => {
      const reason =
        signal?.reason instanceof Error ? signal.reason : new Error('Egress request aborted.')
      req.destroy(reason)
      finish(reason)
    }
    if (signal?.aborted) {
      onAbort()
      return
    }
    signal?.addEventListener('abort', onAbort, { once: true })
    req.on('close', () => signal?.removeEventListener('abort', onAbort))

    if (body) req.write(body)
    req.end()
  })
}

// ---------------------------------------------------------------------------
// Raw Transport Hook (`egressRawHttp1`)
// ---------------------------------------------------------------------------

/** `egressRawHttp1` transport (public contract documented on the `gateway.ts` export). */
export async function dialPinnedRawHttp1<TTls = unknown>(
  host: EgressGatewayHost,
  url: URL,
  address: { address: string; family?: number },
  options: EgressRawHttp1Options<TTls>,
): Promise<EgressRawHttp1Response<TTls>> {
  host.warnIfEnvProxyEnabled()
  const { ks, tenantId } = host.resolveEgressKillSwitch(options)
  ks.assertAllowed(tenantId)

  const pinnedIp = stripBracketsAndZone(address.address)
  if (!pinnedIp || isMetadataOrLinkLocalAddress(pinnedIp)) {
    throw new EgressDeniedError(
      'metadata_blocked',
      `Egress address "${address.address}" is a link-local/cloud-metadata endpoint; never permitted.`,
    )
  }

  const socketPath = options.socketPath
  if (socketPath !== undefined && (url.protocol !== 'http:' || !isAbsolute(socketPath))) {
    throw new EgressDeniedError(
      'scheme_blocked',
      'Unix-socket egress requires plain http: and an absolute socket path.',
    )
  }

  const ksBound = bindEgressKillSwitchSignal(ks, options.signal, tenantId)
  const signal = ksBound.signal

  try {
    return await new Promise<EgressRawHttp1Response<TTls>>((resolve, reject) => {
      const isHttps = url.protocol === 'https:'
      const port = url.port ? Number(url.port) : isHttps ? 443 : 80
      const method = options.method ?? 'GET'
      const readBody = options.readBody ?? false
      const cap = Math.max(1, options.maxBodyBytes ?? DEFAULT_MAX_RESPONSE_BYTES)
      const headers: Record<string, string> = { ...(options.headers ?? {}) }
      if (!Object.keys(headers).some(k => k.toLowerCase() === 'host')) {
        headers.Host = url.host
      }
      const hostname = stripBracketsAndZone(url.hostname)

      let finished = false
      let activeDecoder: Duplex | null = null
      let activeRes: IncomingMessage | null = null

      const cleanupListeners = () => {
        signal.removeEventListener('abort', onAbort)
      }

      const fail = (err: unknown) => {
        if (finished) return
        finished = true
        cleanupListeners()
        try {
          activeDecoder?.destroy()
        } catch {
          /* ignore */
        }
        try {
          activeRes?.destroy()
        } catch {
          /* ignore */
        }
        try {
          req.destroy()
        } catch {
          /* ignore */
        }
        reject(err)
      }

      const onResponse = (res: IncomingMessage) => {
        try {
          activeRes = res
          const tls =
            options.extractTls && res.socket instanceof TLSSocket
              ? options.extractTls(res.socket, hostname)
              : undefined
          const egressIp = socketEgressIp(res.socket) ?? null
          const parsedHeaders = parseRawHeadersNullProto(res.rawHeaders)
          if (!readBody || method === 'HEAD') {
            if (!finished) {
              finished = true
              cleanupListeners()
              resolve({
                status: res.statusCode ?? 0,
                headers: parsedHeaders,
                body: '',
                bodyBytes: 0,
                bodyTruncated: false,
                ...(tls !== undefined ? { tls } : {}),
                ...(egressIp ? { egressIp } : {}),
              })
            }
            res.destroy()
            return
          }

          const decomp = createResponseDecompressor(parsedHeaders['content-encoding'])
          const decompressed = decomp !== null
          activeDecoder = decomp?.decoder ?? null
          const stream: NodeJS.ReadableStream = decomp ? decomp.decoder : res

          const chunks: Buffer[] = []
          let total = 0
          let truncated = false

          const done = () => {
            try {
              if (finished) return
              finished = true
              cleanupListeners()
              const responseHeaders = cloneNullProtoHeaders(parsedHeaders)
              if (decompressed) {
                delete responseHeaders['content-encoding']
                delete responseHeaders['content-length']
              }
              resolve({
                status: res.statusCode ?? 0,
                headers: responseHeaders,
                body: Buffer.concat(chunks).toString('utf8'),
                bodyBytes: total,
                bodyTruncated: truncated,
                ...(tls !== undefined ? { tls } : {}),
                ...(egressIp ? { egressIp } : {}),
              })
            } catch (err) {
              fail(err)
            }
          }

          if (decomp) {
            // R2-H-19: `stream.pipeline` guarantees premature EOF / FIN mid-body propagates
            // into the zlib decoder and settles the promise instead of hanging forever.
            pipeline(res, decomp.decoder, err => {
              if (finished) return
              if (err) {
                if (truncated) done()
                else fail(err)
              }
            })
          }

          stream.on('data', (chunk: Buffer) => {
            try {
              if (finished) return
              if (total + chunk.length > cap) {
                const remaining = cap - total
                if (remaining > 0) chunks.push(chunk.subarray(0, remaining))
                total = cap
                truncated = true
                try {
                  decomp?.decoder.destroy()
                } catch {
                  /* ignore */
                }
                res.destroy()
                done()
                return
              }
              chunks.push(chunk)
              total += chunk.length
            } catch (err) {
              fail(err)
            }
          })
          stream.once('end', done)
          stream.once('error', err => {
            if (finished) return
            if (truncated) done()
            else fail(err)
          })
          res.once('aborted', () => {
            if (finished) return
            if (truncated) done()
            else fail(new Error('HTTP/1.1 response aborted mid-body.'))
          })
          res.once('close', () => {
            if (finished) return
            if (truncated) done()
            else if (!res.complete)
              fail(new Error('HTTP/1.1 response closed prematurely mid-body.'))
          })
        } catch (err) {
          fail(err)
        }
      }

      const family = address.family === 4 || address.family === 6 ? address.family : undefined
      const requestPath = rawWirePathOf(url) ?? `${url.pathname}${url.search}`
      const req = isHttps
        ? host.httpsRequest(
            {
              hostname: pinnedIp,
              ...(family ? { family } : {}),
              servername: !isIpLiteralHost(hostname) ? hostname : undefined,
              port,
              path: requestPath,
              method,
              agent: false,
              rejectUnauthorized: options.rejectUnauthorized ?? true,
              signal,
              headers,
            },
            onResponse,
          )
        : host.httpRequest(
            {
              ...(socketPath !== undefined
                ? { socketPath }
                : { hostname: pinnedIp, ...(family ? { family } : {}), port }),
              path: requestPath,
              method,
              agent: false,
              signal,
              headers,
            },
            onResponse,
          )

      const onAbort = () => {
        fail(signal.reason ?? new Error('HTTP/1.1 egress request aborted.'))
      }
      if (signal.aborted) {
        onAbort()
        return
      }
      signal.addEventListener('abort', onAbort, { once: true })

      req.once('error', err => fail(err))
      if (options.body !== undefined) req.write(options.body)
      req.end()
    })
  } catch (err) {
    throw killSwitchAwareEgressError(ks, tenantId, ksBound.signal, err)
  } finally {
    ksBound.release()
  }
}

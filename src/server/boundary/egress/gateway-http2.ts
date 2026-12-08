/**
 * `EgressGateway` pinned-IP HTTP/2 dialer (`egressHttp2`).
 */
import { constants as http2Constants } from 'node:http2'
import type { ClientHttp2Session } from 'node:http2'
import { connect as netConnect } from 'node:net'
import { pipeline } from 'node:stream'
import type { Duplex } from 'node:stream'
import { connect as tlsConnect } from 'node:tls'
import { isIpLiteralHost } from '../../public-suffix.ts'
import { resolveAndValidateHost } from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  createResponseDecompressor,
  killSwitchAwareEgressError,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  RESERVED_PROTO_HEADER_KEYS,
  stripHttp2HopByHopHeaders,
} from './gateway-headers.ts'
import { EgressDeniedError, socketEgressIp } from './gateway-types.ts'
import type { EgressGatewayHost, EgressHttp2Init, EgressHttp2Response } from './gateway-types.ts'
import type { EgressPolicy } from './gateway.ts'

/** `egressHttp2` transport (public contract documented on the `gateway.ts` export). */
export async function dialPinnedHttp2(
  host: EgressGatewayHost,
  urlInput: string | URL,
  init: EgressHttp2Init,
  policy: EgressPolicy,
): Promise<EgressHttp2Response> {
  host.warnIfEnvProxyEnabled()
  const { ks, tenantId } = host.resolveEgressKillSwitch(policy)
  ks.assertAllowed(tenantId)

  const method = (init.method ?? 'GET').toUpperCase()
  const validated = await resolveAndValidateHost(urlInput, policy, method)
  ks.assertAllowed(tenantId)
  const pinned = validated.addresses.find(a => a.family === 4) ?? validated.addresses[0]!
  policy.onAllow?.({
    url: validated.url.href,
    origin: validated.url.origin,
    pinnedAddress: pinned.address,
  })

  const timeoutMs = Math.max(250, policy.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const maxResponseBytes = Math.max(1024, policy.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES)
  const rejectUnauthorized = policy.rejectUnauthorized ?? true
  const isHttps = validated.url.protocol === 'https:'
  const port = validated.url.port ? Number(validated.url.port) : isHttps ? 443 : 80

  // C-1: Strip pseudo-headers, `host`, and all RFC 9110/9113 hop-by-hop headers cleanly.
  const reqHeaders = stripHttp2HopByHopHeaders(init.headers)
  const bodyBuf = encodeHttp2RequestBody(init.body)
  if (bodyBuf && !('content-length' in reqHeaders)) {
    reqHeaders['content-length'] = String(bodyBuf.byteLength)
  }

  const ksBound = bindEgressKillSwitchSignal(ks, init.signal, tenantId)
  const signal = ksBound.signal
  const started = Date.now()
  let activeSocket: Duplex | undefined
  const client: ClientHttp2Session = host.http2Connect(validated.url.origin, {
    createConnection: () => {
      const tcpSocket = netConnect({
        host: pinned.address,
        port,
        family: pinned.family,
      })
      if (isHttps) {
        const tlsSock = tlsConnect({
          socket: tcpSocket,
          servername: !isIpLiteralHost(validated.hostname) ? validated.hostname : undefined,
          ALPNProtocols: ['h2'],
          rejectUnauthorized,
        })
        activeSocket = tlsSock
        return tlsSock
      }
      activeSocket = tcpSocket
      return tcpSocket
    },
  })

  try {
    signal.throwIfAborted()
    return await new Promise<EgressHttp2Response>((resolve, reject) => {
      let settled = false
      let activeDecoder: Duplex | null = null
      const timer = setTimeout(() => {
        const err = new Error(`HTTP/2 egress request timed out after ${timeoutMs}ms.`)
        activeDecoder?.destroy()
        client.destroy(err)
        activeSocket?.destroy()
        finish(err)
      }, timeoutMs)
      timer.unref?.()

      const finish = (err: unknown, result?: EgressHttp2Response) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        signal.removeEventListener('abort', onAbort)
        if (err) {
          try {
            activeDecoder?.destroy()
          } catch {
            /* ignore */
          }
          reject(err)
        } else {
          resolve(result!)
        }
      }

      const onAbort = () => {
        const reason =
          signal.reason instanceof Error
            ? signal.reason
            : new Error('HTTP/2 egress request aborted.')
        activeDecoder?.destroy()
        client.destroy(reason)
        activeSocket?.destroy()
        finish(reason)
      }
      signal.addEventListener('abort', onAbort, { once: true })
      client.once('error', err => finish(err))

      let stream: ReturnType<ClientHttp2Session['request']>
      try {
        stream = client.request({
          ...reqHeaders,
          ':method': method,
          ':path': `${validated.url.pathname}${validated.url.search}`,
          ':authority': validated.url.host,
          ':scheme': isHttps ? 'https' : 'http',
        })
      } catch (err) {
        client.destroy()
        activeSocket?.destroy()
        finish(err)
        return
      }

      let status = 0
      const rawHeaders = Object.create(null) as Record<string, string>
      const chunks: Buffer[] = []
      let rawCaptured = 0
      let captured = 0
      let truncated = false
      let decompressed = false
      let bodyStream: NodeJS.ReadableStream = stream
      let bodyListenersAttached = false

      const attachBodyListeners = (targetStream: NodeJS.ReadableStream) => {
        if (bodyListenersAttached) return
        bodyListenersAttached = true
        targetStream.on('data', (chunk: Buffer) => {
          try {
            if (settled) return
            captured += chunk.length
            if (captured > maxResponseBytes) {
              truncated = true
              activeDecoder?.destroy()
              stream.close(http2Constants.NGHTTP2_CANCEL)
              finish(
                new EgressDeniedError(
                  'response_too_large',
                  `HTTP/2 egress response exceeded the ${maxResponseBytes}-byte limit.`,
                ),
              )
              return
            }
            chunks.push(chunk)
          } catch (err) {
            finish(err)
          }
        })
        targetStream.once('error', err => finish(err))
        targetStream.once('end', () => {
          try {
            const body = Buffer.concat(chunks).toString('utf8')
            const egressIp = socketEgressIp(activeSocket)
            const outHeaders = Object.create(null) as Record<string, string>
            for (const [k, v] of Object.entries(rawHeaders)) {
              if (!RESERVED_PROTO_HEADER_KEYS.has(k.toLowerCase())) outHeaders[k] = v
            }
            if (decompressed) {
              delete outHeaders['content-encoding']
              delete outHeaders['content-length']
            }
            finish(null, {
              status,
              headers: outHeaders,
              rawHeaders,
              body,
              bodyBytes: captured,
              bodyTruncated: truncated,
              pinnedAddress: pinned.address,
              ...(egressIp ? { egressIp } : {}),
              durationMs: Date.now() - started,
            })
          } catch (err) {
            finish(err)
          }
        })
      }

      stream.on('response', value => {
        try {
          status = Number(value[':status'] ?? 0)
          for (const [k, v] of Object.entries(value)) {
            if (k.startsWith(':') || v === undefined) continue
            const lower = k.toLowerCase()
            if (RESERVED_PROTO_HEADER_KEYS.has(lower)) continue
            rawHeaders[lower] = Array.isArray(v) ? v.join(', ') : String(v)
          }
          const decomp = createResponseDecompressor(rawHeaders['content-encoding'])
          if (decomp) {
            activeDecoder = decomp.decoder
            decompressed = true
            // Also enforce raw compressed byte cap to prevent decompression-bomb DoS.
            stream.on('data', (rawChunk: Buffer) => {
              try {
                rawCaptured += rawChunk.length
                if (rawCaptured > maxResponseBytes) {
                  truncated = true
                  stream.close(http2Constants.NGHTTP2_CANCEL)
                  decomp.decoder.destroy()
                  finish(
                    new EgressDeniedError(
                      'response_too_large',
                      `HTTP/2 egress response exceeded the ${maxResponseBytes}-byte limit.`,
                    ),
                  )
                }
              } catch (err) {
                finish(err)
              }
            })
            pipeline(stream, decomp.decoder, err => {
              if (settled) return
              if (err) finish(err)
            })
            bodyStream = decomp.decoder
          }
          attachBodyListeners(bodyStream)
        } catch (err) {
          finish(err)
        }
      })
      stream.once('error', err => finish(err))
      stream.once('aborted', () => finish(new Error('HTTP/2 stream aborted mid-body.')))
      stream.once('close', () => {
        if (!settled && !stream.readableEnded) {
          finish(new Error('HTTP/2 stream closed prematurely mid-body.'))
        }
      })
      stream.end(bodyBuf)
    })
  } catch (err) {
    throw killSwitchAwareEgressError(ks, tenantId, ksBound.signal, err)
  } finally {
    ksBound.release()
    closeHttp2Session(client, activeSocket)
  }
}

/** Request body as one buffer (strings are UTF-8 encoded); `undefined` when there is no body. */
function encodeHttp2RequestBody(body: EgressHttp2Init['body']): Buffer | undefined {
  return body === undefined || body === null
    ? undefined
    : typeof body === 'string'
      ? Buffer.from(body, 'utf8')
      : Buffer.isBuffer(body)
        ? body
        : Buffer.from(body.buffer, body.byteOffset, body.byteLength)
}

/** Best-effort teardown of the HTTP/2 session and its pinned socket once the request settles. */
function closeHttp2Session(client: ClientHttp2Session, activeSocket: Duplex | undefined): void {
  try {
    client.close()
  } catch {
    /* ignore */
  }
  try {
    if (!client.destroyed) client.destroy()
  } catch {
    /* ignore */
  }
  try {
    activeSocket?.destroy()
  } catch {
    /* ignore */
  }
}

/**
 * `EgressGateway` streaming pinned-IP HTTP/1.1 fetch (`egressFetchStream`) for SSE and
 * long-lived responses.
 */
import type { ClientRequest, IncomingMessage } from 'node:http'
import { pipeline } from 'node:stream'
import { isIpLiteralHost } from '../../public-suffix.ts'
import { createPinnedLookup, resolveAndValidateHost } from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  createResponseDecompressor,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  headersToRecord,
  isRedirectStatus,
  normalizeRequestBody,
  parseRawHeadersNullProto,
  responseHeadersFromRawHeaders,
} from './gateway-headers.ts'
import { EgressDeniedError } from './gateway-types.ts'
import type { EgressGatewayHost, PinnedAddress } from './gateway-types.ts'
import type { EgressPolicy } from './gateway.ts'

/** `egressFetchStream` transport (public contract documented on the `gateway.ts` export). */
export async function dialPinnedFetchStream(
  host: EgressGatewayHost,
  urlInput: string | URL,
  init: RequestInit,
  policy: EgressPolicy,
): Promise<Response> {
  host.warnIfEnvProxyEnabled()
  const { ks, tenantId } = host.resolveEgressKillSwitch(policy)
  ks.assertAllowed(tenantId)

  const timeoutMs = Math.max(250, policy.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const maxResponseBytes = Math.max(1024, policy.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES)
  const rejectUnauthorized = policy.rejectUnauthorized ?? true
  const method = (init.method ?? 'GET').toUpperCase()
  const headers = headersToRecord(init.headers)
  const body = await normalizeRequestBody(init.body)
  const ksBound = bindEgressKillSwitchSignal(ks, init.signal, tenantId)
  const signal = ksBound.signal

  let validated: { url: URL; hostname: string; addresses: PinnedAddress[] }
  try {
    validated = await resolveAndValidateHost(urlInput, policy, method)
    ks.assertAllowed(tenantId)
  } catch (err) {
    ksBound.release()
    throw err
  }
  const pinned = validated.addresses[0]!
  policy.onAllow?.({
    url: validated.url.href,
    origin: validated.url.origin,
    pinnedAddress: pinned.address,
  })

  const reqHeaders: Record<string, string> = { ...headers }
  if (!Object.keys(reqHeaders).some(k => k.toLowerCase() === 'host')) {
    reqHeaders.host = validated.url.host
  }
  if (body && !Object.keys(reqHeaders).some(k => k.toLowerCase() === 'content-length')) {
    reqHeaders['content-length'] = String(body.byteLength)
  }

  const requestFn = validated.url.protocol === 'https:' ? host.httpsRequest : host.httpRequest
  return await new Promise<Response>((resolve, reject) => {
    let headersSettled = false
    const finishHeaders = (err: unknown, value?: Response) => {
      if (headersSettled) return
      headersSettled = true
      if (err) {
        signal.removeEventListener('abort', onAbort)
        ksBound.release()
        reject(err)
      } else {
        resolve(value!)
      }
    }

    const req = requestFn(
      {
        protocol: validated.url.protocol,
        hostname: validated.hostname,
        port: validated.url.port || undefined,
        path: `${validated.url.pathname}${validated.url.search}`,
        method,
        headers: reqHeaders,
        agent: false,
        timeout: timeoutMs, // connect-phase deadline (see dialSinglePinnedHttp1)
        lookup: createPinnedLookup(validated.hostname, validated.addresses) as never,
        ...(validated.url.protocol === 'https:'
          ? {
              servername: !isIpLiteralHost(validated.hostname) ? validated.hostname : undefined,
              rejectUnauthorized,
            }
          : {}),
      },
      res => {
        try {
          const status = res.statusCode ?? 0
          if (init.redirect === 'error' && isRedirectStatus(status)) {
            const err = new EgressDeniedError(
              'redirect_blocked',
              `Egress streaming request refused HTTP ${status} redirect.`,
            )
            policy.onDenied?.({
              url: validated.url.href,
              origin: validated.url.origin,
              code: 'redirect_blocked',
              reason: err.message,
            })
            req.destroy(err)
            finishHeaders(err)
            return
          }

          const parsedHeaders = parseRawHeadersNullProto(res.rawHeaders)
          const decomp = createResponseDecompressor(parsedHeaders['content-encoding'])
          const decompressed = decomp !== null
          const source: NodeJS.ReadableStream = decomp ? decomp.decoder : res

          const respHeaders = responseHeadersFromRawHeaders(res.rawHeaders)
          if (decompressed) {
            respHeaders.delete('content-encoding')
            respHeaders.delete('content-length')
          }

          if (status === 204 || status === 304) {
            signal.removeEventListener('abort', onAbort)
            ksBound.release()
            res.resume()
            finishHeaders(
              null,
              new Response(null, {
                status,
                statusText: res.statusMessage ?? '',
                headers: respHeaders,
              }),
            )
            return
          }

          const readable = createPinnedBodyStream({
            req,
            res,
            decomp,
            source,
            signal,
            onAbort,
            ksBound,
            maxResponseBytes,
          })

          finishHeaders(
            null,
            new Response(readable, {
              status,
              statusText: res.statusMessage ?? '',
              headers: respHeaders,
            }),
          )
        } catch (err) {
          req.destroy()
          finishHeaders(err)
        }
      },
    )

    req.setTimeout(timeoutMs, () => {
      const err = new Error(`Egress streaming request timed out after ${timeoutMs}ms.`)
      req.destroy(err)
      finishHeaders(err)
    })
    req.on('error', err => finishHeaders(err))

    const onAbort = () => {
      const reason =
        signal.reason instanceof Error
          ? signal.reason
          : new Error('Egress streaming request aborted.')
      req.destroy(reason)
      finishHeaders(reason)
    }
    if (signal.aborted) {
      onAbort()
      return
    }
    signal.addEventListener('abort', onAbort, { once: true })

    if (body) req.write(body)
    req.end()
  })
}

/**
 * Response body stream for `dialPinnedFetchStream`: enforces `maxResponseBytes`, follows the
 * caller abort signal, and releases the kill-switch binding on every terminal path.
 */
function createPinnedBodyStream(flow: {
  req: ClientRequest
  res: IncomingMessage
  decomp: ReturnType<typeof createResponseDecompressor>
  source: NodeJS.ReadableStream
  signal: AbortSignal
  onAbort: () => void
  ksBound: ReturnType<typeof bindEgressKillSwitchSignal>
  maxResponseBytes: number
}): ReadableStream<Uint8Array> {
  const { req, res, decomp, source, signal, onAbort, ksBound, maxResponseBytes } = flow
  let streamClosed = false
  let totalBytes = 0
  return new ReadableStream<Uint8Array>({
    start(controller) {
      const cleanup = () => {
        signal.removeEventListener('abort', onStreamAbort)
        ksBound.release()
      }
      const failStream = (err: unknown) => {
        if (streamClosed) return
        streamClosed = true
        decomp?.decoder.destroy()
        req.destroy()
        try {
          controller.error(err)
        } catch {
          /* ignore */
        }
        cleanup()
      }
      const onStreamAbort = () => {
        const reason =
          signal.reason instanceof Error ? signal.reason : new Error('Egress stream aborted.')
        failStream(reason)
      }
      if (signal.aborted) {
        onStreamAbort()
        return
      }
      signal.removeEventListener('abort', onAbort)
      signal.addEventListener('abort', onStreamAbort, { once: true })

      if (decomp) {
        pipeline(res, decomp.decoder, err => {
          if (err && !streamClosed) failStream(err)
        })
      }

      source.on('data', (chunk: Buffer) => {
        try {
          if (streamClosed) return
          totalBytes += chunk.byteLength
          if (totalBytes > maxResponseBytes) {
            const err = new EgressDeniedError(
              'response_too_large',
              `Egress streaming response exceeded the ${maxResponseBytes}-byte size limit.`,
            )
            failStream(err)
            return
          }
          try {
            controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
          } catch {
            streamClosed = true
            decomp?.decoder.destroy()
            req.destroy()
            cleanup()
          }
        } catch (err) {
          failStream(err)
        }
      })
      source.once('end', () => {
        try {
          if (streamClosed) return
          streamClosed = true
          try {
            controller.close()
          } catch {
            /* ignore */
          }
          cleanup()
        } catch (err) {
          failStream(err)
        }
      })
      source.once('error', err => failStream(err))
      res.once('aborted', () =>
        failStream(new Error('Egress streaming response aborted mid-body.')),
      )
      res.once('close', () => {
        if (!streamClosed && !res.complete) {
          failStream(new Error('Egress streaming response closed prematurely mid-body.'))
        }
      })
      if (source !== res) {
        res.once('error', err => failStream(err))
      }
    },
    cancel() {
      streamClosed = true
      signal.removeEventListener('abort', onAbort)
      decomp?.decoder.destroy()
      req.destroy()
      ksBound.release()
    },
  })
}

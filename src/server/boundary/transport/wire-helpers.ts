/**
 * Pure wire helpers shared by the broker and the Section 3.2 protocol transports (W2-A).
 *
 * Moved verbatim out of `./broker.ts` so `./transports/{h1,h2,ws}.ts` and the
 * `websocket-exchange-normalization` projector (`./spi.ts`) can use them without a runtime import
 * cycle back into the broker. No transport, scope, or redaction logic lives here.
 */
import { createHash } from 'node:crypto'
import type { BrokerExchangeResult, BrokerWebsocketResult } from './broker.ts'
import type { ExchangeCtx, WireRequest } from './spi.ts'

/** Maximum `bodyPreview` length on every projected `BrokerExchangeResult`. */
export const bodyPreviewLimit = 8192

/** Race `promise` against `signal` so a hung wire call can never outlive its deadline. */
export async function withAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) throw signal.reason
  let cancel = () => {}
  try {
    const aborted = new Promise<never>((_resolve, reject) => {
      cancel = () => reject(signal.reason)
      signal.addEventListener('abort', cancel, { once: true })
    })
    return await Promise.race([aborted, promise])
  } finally {
    signal.removeEventListener('abort', cancel)
  }
}

/**
 * Shared wire preamble of every protocol transport, run immediately before bytes leave: re-assert the
 * tenant kill switch, honor the hop deadline, then audit the hop as `allowed`.
 */
export function openWire(ctx: ExchangeCtx, wire: WireRequest): void {
  const { grant } = ctx.request
  ctx.deps.killSwitch.assertAllowed(grant.tenantId ?? null)
  wire.deadline.throwIfAborted()
  grant.audit('allowed', wire.auditOrigin)
}

/** Adapts a WebSocket probe result into a BrokerExchangeResult so it can be logged as a `WS` broker exchange. */
export function websocketResultToExchange(result: BrokerWebsocketResult): BrokerExchangeResult {
  const received = result.frames.filter(f => f.direction === 'received').map(f => f.data).join('\n')
  const sent = result.frames.filter(f => f.direction === 'sent').map(f => f.data).join('\n')
  const body = received.slice(0, 64 * 1024)
  const status = result.upgradeStatus ?? 0
  return {
    origin: result.origin,
    finalOrigin: result.origin,
    redirectOrigins: [result.origin],
    finalPathAndQuery: result.pathAndQuery,
    redirectPaths: [],
    method: 'WS',
    pathAndQuery: result.pathAndQuery,
    personaHandle: result.personaHandle,
    status,
    mediaType: 'text/plain',
    reqHeaders: { origin: result.originHeader ?? '', ...(sent ? { 'x-kovo-ws-sent-frames': String(result.sentFrames) } : {}) },
    respHeaders: result.upgradeHeaders,
    setCookies: [],
    bodyPreview: body.slice(0, bodyPreviewLimit),
    body,
    bodySha256: createHash('sha256').update(body).digest('hex'),
    bodyBytes: Buffer.byteLength(body),
    bodyTruncated: received.length > body.length,
    durationMs: result.durationMs,
    observation: {
      origin: result.origin,
      finalOrigin: result.origin,
      status,
      mediaType: 'text/plain',
      transportMaxAge: null,
      includeSubDomains: false,
      source: 'public response',
    },
  }
}

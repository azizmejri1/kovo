/**
 * WebSocket `Transport` adapter for the Section 3.2 pipeline (W2-A).
 *
 * One-shot probes go through the broker's injected `WebsocketTransport` (`BrokerOptions.wsTransport`
 * or the default pinned RFC 6455 client). Multi-turn sessions (`wsSessionEnabled` + `turns`) run the
 * bounded turn loop below over `WebSocketSession`, connected to the DNS-pinned address. Frames are
 * returned pre-redaction; the `redaction-projection` stage redacts them. No `EgressGateway` use.
 */
import type { BrokerWebsocketFrame, BrokerWebsocketTurn, PublicAddress, WebsocketTransport } from '../broker.ts'
import type { ExchangeCtx, Transport, WebsocketWireOptions, WebsocketWireResult } from '../spi.ts'
import { WebSocketSession } from '../transport.ts'
import { openWire } from '../wire-helpers.ts'

export interface WsTransportDeps {
  /** Resolves the one-shot WebSocket wire transport per exchange. */
  readonly wire: () => WebsocketTransport
}

/** Bounded multi-turn WebSocket session (moved verbatim from `RequestBroker.probeWebsocket`). */
async function runWebsocketSession(
  url: URL,
  chosen: PublicAddress,
  options: WebsocketWireOptions,
  turns: readonly BrokerWebsocketTurn[],
): Promise<WebsocketWireResult> {
  const { headers, subprotocols, rejectUnauthorized, timeoutMs, maxFrames } = options
  const frames: BrokerWebsocketFrame[] = []
  let connected = false
  let upgradeStatus: number | null = null
  let upgradeHeaders: Record<string, string> = {}
  let subprotocol: string | null = null
  let closeCode: number | null = null
  let closeReason: string | null = null
  let errorMsg: string | null = null
  const session = await WebSocketSession.connect(url, chosen, {
    headers,
    subprotocols,
    rejectUnauthorized,
    timeoutMs,
  })
  try {
    upgradeStatus = session.handshake.status
    upgradeHeaders = session.handshake.headers
    subprotocol = session.handshake.subprotocol
    connected = session.handshake.accepted
    if (!connected) {
      errorMsg = `WebSocket upgrade rejected (status ${upgradeStatus}).`
    } else {
      for (const turn of turns) {
        if (frames.length >= maxFrames * 2) break
        if (turn.send !== undefined) {
          await session.sendText(turn.send)
          frames.push({
            direction: 'sent',
            opcode: 'text',
            data: turn.send,
            bytes: Buffer.byteLength(turn.send),
            timestamp: Date.now(),
          })
        }
        const wanted = Math.max(0, Math.min(turn.awaitMessages ?? 1, maxFrames * 2 - frames.length))
        for (let i = 0; i < wanted; i += 1) {
          const message = await session.nextMessage(Math.max(100, turn.timeoutMs ?? Math.min(timeoutMs, 5_000)))
          if (!message) break
          frames.push({
            direction: 'received',
            opcode: message.opcode,
            data: message.text,
            bytes: message.data.length,
            timestamp: message.timestamp,
          })
        }
      }
    }
  } finally {
    session.close()
  }
  return { connected, upgradeStatus, upgradeHeaders, subprotocol, frames, closeCode, closeReason, error: errorMsg }
}

export function createWsTransport(deps: WsTransportDeps): Transport {
  return Object.freeze<Transport>({
    protocol: 'ws',
    async send(ctx: ExchangeCtx): Promise<void> {
      const wire = ctx.hop.wire
      if (wire?.protocol !== 'ws') throw new Error('ws transport: no ws wire request staged')
      openWire(ctx, wire)
      const raw = wire.session
        ? await runWebsocketSession(wire.url, wire.address, wire.options, wire.session.turns)
        : await deps.wire()(wire.url, wire.address, wire.deadline, wire.options)
      ctx.response = { protocol: 'ws', raw }
    },
  })
}

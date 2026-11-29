/**
 * HTTP/1.1 (default broker wire) `Transport` adapter for the Section 3.2 pipeline (W2-A).
 *
 * Sends the hop staged by `rate-limit-lease` through the broker's injected HTTP wire transport
 * (`BrokerOptions.transport` or `createHttpTransport(...)`, which may negotiate HTTP/2 under the
 * hood); it never dials the network itself and never touches `EgressGateway`.
 */
import type { Transport as HttpWireTransport } from '../broker.ts'
import type { ExchangeCtx, Transport } from '../spi.ts'
import { openWire, withAbort } from '../wire-helpers.ts'

export interface H1TransportDeps {
  /** The broker's HTTP wire transport (DNS-pinned address, bounded body, kill-switch aware). */
  readonly wire: HttpWireTransport
}

export function createH1Transport(deps: H1TransportDeps): Transport {
  return Object.freeze<Transport>({
    protocol: 'h1',
    async send(ctx: ExchangeCtx): Promise<void> {
      const wire = ctx.hop.wire
      if (wire?.protocol !== 'h1') throw new Error('h1 transport: no h1 wire request staged')
      openWire(ctx, wire)
      // R2-H-19: Wrap transport in `withAbort(deadline)` so a hung transport can never leak slots.
      const raw = await withAbort(deps.wire(wire.url, wire.address, wire.deadline, wire.options), wire.deadline)
      ctx.response = { protocol: 'h1', raw }
    },
  })
}

/**
 * Brokered HTTP/2 `Transport` adapter for the Section 3.2 pipeline (W2-A, C-1 exchange).
 *
 * With a configured egress proxy or mTLS profile the hop goes through the broker's HTTP wire
 * transport (so proxy/mTLS are enforced); otherwise through the injected DNS-pinned HTTP/2 dialer
 * (`RequestBroker` supplies the canonical gateway dialer). This module never dials the network itself.
 */
import type { Transport as HttpWireTransport, RawHttpResponse } from '../broker.ts'
import type { EgressBoundary } from '../../egress/spi.ts'
import type { ExchangeCtx, Transport } from '../spi.ts'
import { openWire, withAbort } from '../wire-helpers.ts'

export interface H2TransportDeps {
  /** The broker's HTTP wire transport (used when a proxy or mTLS profile is configured). */
  readonly wire: HttpWireTransport
  /** DNS-pinned HTTP/2 dialer. */
  readonly http2: EgressBoundary['http2']
  /** True when the proxy / mTLS transport must carry the hop instead of the native dialer. */
  readonly useWireTransport: () => boolean
}

export function createH2Transport(deps: H2TransportDeps): Transport {
  return Object.freeze<Transport>({
    protocol: 'h2',
    async send(ctx: ExchangeCtx): Promise<void> {
      const wire = ctx.hop.wire
      if (wire?.protocol !== 'h2') throw new Error('h2 transport: no h2 wire request staged')
      openWire(ctx, wire)
      const { url, deadline, options } = wire
      let raw: RawHttpResponse
      if (deps.useWireTransport()) {
        // Enforce configured egress proxy / mTLS transport instead of dialing directly.
        raw = await withAbort(deps.wire(url, wire.address, deadline, options), deadline)
      } else {
        const h2 = await withAbort(
          deps.http2(
            url,
            { method: options.method, headers: options.headers, body: options.body, signal: deadline },
            {
              allowLocalLab: wire.allowLocalLab,
              allowedOrigins: [url.origin],
              pinnedAddresses: wire.addresses.map(a => a.address),
              timeoutMs: wire.timeoutMs,
              maxResponseBytes: wire.maxResponseBytes,
              ...(options.rejectUnauthorized !== undefined ? { rejectUnauthorized: options.rejectUnauthorized } : {}),
              ...(options.tenantId !== undefined ? { tenantId: options.tenantId } : {}),
              ...(options.killSwitch !== undefined ? { killSwitch: options.killSwitch } : {}),
            },
          ),
          deadline,
        )
        raw = {
          status: h2.status,
          headers: h2.headers,
          body: h2.body,
          bodyBytes: h2.bodyBytes,
          bodyTruncated: h2.bodyTruncated,
          ...(h2.egressIp ? { egressIp: h2.egressIp } : {}),
        }
      }
      ctx.response = { protocol: 'h2', raw }
    },
  })
}

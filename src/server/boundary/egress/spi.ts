/**
 * `EgressBoundary` SPI (Wave 1 W1-A, `boundary/egress`).
 *
 * The injectable seam over the canonical egress gateway (`./gateway.ts`). Boundary modules that
 * legitimately need target-facing transport (persona auth, browser-session auth, their adapters)
 * take an `EgressBoundary` (defaulting to `defaultEgressBoundary`) instead of reaching into the
 * `EgressGateway` namespace object, so tests and future transports inject one value rather than
 * monkey-patching module exports.
 *
 * Zero behavioral drift: every member of `defaultEgressBoundary` IS the gateway function itself
 * (DNS pinning, SSRF classification, loopback proxy, null-prototype HTTP/1 rawHeaders handling and
 * redirect re-validation all stay in `./gateway.ts`). This module adds no transport logic.
 *
 * Confinement: the WS-20 lint (`tests/boundaries.test.ts`) confines direct `EgressGateway.egress*`
 * use; `tests/arch-w1a-boundary-auth.test.ts` confines value imports of this SPI's runtime
 * exports to `src/server/boundary/{egress,auth}/**` so the seam cannot become a side door.
 */
import {
  classifyAddress,
  classifyDetailedAddress,
  createLoopbackProxy,
  createPinnedLookup,
  defaultResolveHost,
  egressFetch,
  egressFetchStream,
  egressHttp2,
  egressRawHttp1,
  isLoopbackLiteral,
  resolveAndValidateHost,
  warnIfEnvProxyEnabled,
} from './gateway.ts'

export interface EgressBoundary {
  /** Buffered, DNS-pinned, SSRF-checked HTTP(S) fetch with manual per-hop redirect validation. */
  readonly fetch: typeof egressFetch
  /** Streaming variant of `fetch` (bounded body, same pinning/validation). */
  readonly fetchStream: typeof egressFetchStream
  /** DNS-pinned HTTP/2 request. */
  readonly http2: typeof egressHttp2
  /** Raw HTTP/1.1 exchange with null-prototype rawHeaders parsing. */
  readonly rawHttp1: typeof egressRawHttp1
  /** Authenticated host-loopback proxy for Playwright Chromium contexts. */
  readonly createLoopbackProxy: typeof createLoopbackProxy
  /** Coarse SSRF address classification (`public` / `loopback` / `blocked`). */
  readonly classifyAddress: typeof classifyAddress
  /** Detailed SSRF address classification (metadata/link-local/private/...). */
  readonly classifyDetailedAddress: typeof classifyDetailedAddress
  /** Single-resolution pinned `lookup` for Node sockets. */
  readonly createPinnedLookup: typeof createPinnedLookup
  /** Resolve + SSRF-validate a hostname before dialing. */
  readonly resolveAndValidateHost: typeof resolveAndValidateHost
  /** Production DNS resolver used when no `resolveHost` override is supplied. */
  readonly resolveHost: typeof defaultResolveHost
  /** Loopback literal test (`127.0.0.0/8`, `::1`, `localhost`). */
  readonly isLoopbackLiteral: typeof isLoopbackLiteral
  /** Warn once when `HTTP(S)_PROXY` env vars are set (they are never honored). */
  readonly warnIfEnvProxyEnabled: typeof warnIfEnvProxyEnabled
}

/** Build a frozen `EgressBoundary`; overrides replace individual members (hermetic tests). */
export function createEgressBoundary(overrides: Partial<EgressBoundary> = {}): EgressBoundary {
  return Object.freeze({
    fetch: overrides.fetch ?? egressFetch,
    fetchStream: overrides.fetchStream ?? egressFetchStream,
    http2: overrides.http2 ?? egressHttp2,
    rawHttp1: overrides.rawHttp1 ?? egressRawHttp1,
    createLoopbackProxy: overrides.createLoopbackProxy ?? createLoopbackProxy,
    classifyAddress: overrides.classifyAddress ?? classifyAddress,
    classifyDetailedAddress: overrides.classifyDetailedAddress ?? classifyDetailedAddress,
    createPinnedLookup: overrides.createPinnedLookup ?? createPinnedLookup,
    resolveAndValidateHost: overrides.resolveAndValidateHost ?? resolveAndValidateHost,
    resolveHost: overrides.resolveHost ?? defaultResolveHost,
    isLoopbackLiteral: overrides.isLoopbackLiteral ?? isLoopbackLiteral,
    warnIfEnvProxyEnabled: overrides.warnIfEnvProxyEnabled ?? warnIfEnvProxyEnabled,
  })
}

/** Process-wide default boundary: every member is the canonical `./gateway.ts` function. */
export const defaultEgressBoundary: EgressBoundary = createEgressBoundary()

/**
 * Canonical outbound network egress gateway (`EgressGateway`).
 *
 * Single choke point for target-facing HTTP/1.1 (`egressFetch`), HTTP/2 (`egressHttp2`),
 * and Playwright Chromium host-loopback proxying (`createLoopbackProxy`).
 *
 * Security invariants enforced uniformly across all three paths:
 *  1. Scheme & userinfo validation (`http:`/`https:` only; userinfo always refused).
 *  2. Scope & denylist validation before DNS resolution.
 *  3. Single-resolution pinned DNS (`createPinnedLookup` / pinned-IP socket dial) so a
 *     hostname cannot rebind between check time and connect time; empty DNS always fails closed.
 *  4. IPv4 + IPv6 SSRF classification via `ipaddr.js` (including IPv4-mapped IPv6 unmapping):
 *     - Cloud metadata & link-local (`169.254.0.0/16`, `169.254.169.254`, `169.254.170.2`,
 *       `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`) are ALWAYS refused, even in local-lab.
 *     - Private/ULA/CGNAT/loopback/unspecified/multicast/reserved ranges are refused unless
 *       explicitly permitted by `allowLocalLab`, `allowedPrivateHosts`, or `allowedLoopbackOnlyHosts`.
 *  5. Manual redirect hopping (`redirect: 'manual'`) with per-hop re-validation and bounded
 *     hop count; sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) are
 *     stripped on cross-origin hops.
 *  6. Original `Host` header and TLS SNI (`servername`) preserved when dialing pinned IPs.
 *
 * Layout: this facade owns the public API, the policy/option input types, and every primitive
 * pinned to it (raw node dialers, env-proxy warning, kill-switch and loopback-policy resolvers,
 * redirect caps), handing them to the transports through `EgressGatewayHost`:
 * `gateway-address.ts` (classification, pinned DNS, pre-dial validation), `gateway-headers.ts`
 * (wire helpers), `gateway-http1.ts` / `gateway-stream.ts` / `gateway-http2.ts` (dialers),
 * `gateway-loopback-proxy.ts` + `gateway-loopback-handlers.ts` (Chromium loopback proxy).
 */
import { request as httpRequest } from 'node:http'
import type { IncomingHttpHeaders } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { connect as http2Connect } from 'node:http2'
import type { TLSSocket } from 'node:tls'
import { globalKillSwitch } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import {
  classifyAddress,
  classifyDetailedAddress,
  createPinnedLookup,
  defaultResolveHost,
  denyWithAudit,
  isMetadataOrLinkLocalAddress,
  isPublicIpAddress,
  resolveAndValidateHost,
} from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  CROSS_ORIGIN_STRIP_HEADERS,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  headersToRecord,
  isRedirectStatus,
  killSwitchAwareEgressError,
  normalizeRequestBody,
} from './gateway-headers.ts'
import { dialPinnedRawHttp1, dialSinglePinnedHttp1 } from './gateway-http1.ts'
import { dialPinnedHttp2 } from './gateway-http2.ts'
import { startLoopbackProxy } from './gateway-loopback-proxy.ts'
import { dialPinnedFetchStream } from './gateway-stream.ts'
import type {
  EgressDenyCode,
  EgressGatewayHost,
  EgressHttp2Init,
  EgressHttp2Response,
  EgressLoopbackProxy,
  EgressRawHttp1Response,
} from './gateway-types.ts'

export {
  classifyAddress,
  classifyDetailedAddress,
  createPinnedLookup,
  defaultResolveHost,
  isLoopbackLiteral,
  isMetadataOrLinkLocalAddress,
  isPublicIpAddress,
  resolveAndValidateHost,
}
export {
  cloneNullProtoHeaders,
  isReservedProtoHeaderKey,
  parseRawHeadersNullProto,
  responseHeadersFromRawHeaders,
} from './gateway-headers.ts'
export { EgressDeniedError, socketEgressIp } from './gateway-types.ts'
export type {
  AddressClass,
  DetailedAddressClass,
  EgressDenyCode,
  EgressHttp2Init,
  EgressHttp2Response,
  EgressLoopbackProxy,
  EgressRawHttp1Response,
  LoopbackProxyContextBinding,
  LoopbackProxyCredentials,
  PinnedAddress,
} from './gateway-types.ts'

// ---------------------------------------------------------------------------
// Policy & Option Input Types
// ---------------------------------------------------------------------------

export interface EgressPolicy {
  /** Permit loopback and non-metadata private/ULA addresses plus plaintext HTTP for local labs. */
  allowLocalLab?: boolean
  /** Explicit plaintext HTTP override. When omitted, HTTP is allowed only for local-lab or allowlisted loopback. */
  allowHttp?: boolean
  /** Optional origin allowlist (`https://host[:port]`). */
  allowedOrigins?: readonly string[]
  /** Optional dynamic scope gate evaluated for every hop/request before DNS resolution. */
  allowOrigin?: (
    origin: string,
    method: string,
    url: URL,
  ) => boolean | { allowed: boolean; reason?: string }
  /** Hostnames or origins permitted to resolve to loopback/private IPs (metadata/link-local still blocked). */
  allowedPrivateHosts?: readonly string[]
  /** Hostnames or origins permitted to resolve ONLY to loopback (RFC1918/ULA still blocked). */
  allowedLoopbackOnlyHosts?: readonly string[]
  /** Explicit denylist of hostnames or wildcard suffixes (`*.internal.example`). */
  deniedHosts?: readonly string[]
  /** Manual redirect following (default `false` — fail closed / return 3xx directly). */
  followRedirects?: boolean
  /** Bounded redirect hop limit when `followRedirects` is `true` (default 5, max 10). */
  maxRedirects?: number
  /** Per-request timeout in milliseconds (default 15_000). */
  timeoutMs?: number
  /** Maximum response body size in bytes (default 2 MiB). */
  maxResponseBytes?: number
  /** TLS certificate verification (default `true`). */
  rejectUnauthorized?: boolean
  /** Injectable DNS resolver for deterministic testing. */
  resolveHost?: (hostname: string) => Promise<string[]>
  /**
   * Optional pre-resolved addresses for the initial hop (still re-validated against SSRF rules).
   * Redirect hops ALWAYS perform fresh resolution and never reuse this list.
   */
  pinnedAddresses?: readonly string[]
  /** Optional audit callback invoked on every denial. */
  onDenied?: (event: { url: string; origin: string; code: EgressDenyCode; reason: string }) => void
  /** Optional audit callback invoked before dialing a validated pinned address. */
  onAllow?: (event: { url: string; origin: string; pinnedAddress: string }) => void
  /** H-2: Tenant namespace for per-tenant kill-switch checks (`null`/`undefined` checks global switch). */
  tenantId?: string | null
  /** H-2: Optional kill-switch instance (defaults to process-wide `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
}

export interface EgressRawHttp1Options<TTls = unknown> {
  method?: string
  headers?: Record<string, string>
  body?: string | Buffer
  maxBodyBytes?: number
  readBody?: boolean
  rejectUnauthorized?: boolean
  signal?: AbortSignal
  /** H-2: Tenant namespace for per-tenant kill-switch checks (`null`/`undefined` checks global switch). */
  tenantId?: string | null
  /** H-2: Optional kill-switch instance (defaults to process-wide `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
  /** Optional hook to extract TLS metadata from the underlying `TLSSocket` before the stream ends. */
  extractTls?: (socket: TLSSocket, hostname: string) => TTls
  /** Host-local IPC: dial this absolute Unix socket instead of the pinned IP (plain `http:` only). */
  socketPath?: string
}

export interface LoopbackProxyPolicy extends Omit<EgressPolicy, 'allowLocalLab' | 'allowOrigin' | 'allowedOrigins'> {
  /** Static or dynamically evaluated local-lab flag (supports pooled browser contexts). */
  allowLocalLab?: boolean | (() => boolean)
  /** Static or dynamically evaluated origin allowlist. */
  allowedOrigins?: readonly string[] | (() => readonly string[] | undefined)
  /** Optional ScopePolicy enforced on both proxied HTTP requests and CONNECT tunnels. */
  scopePolicy?: ScopePolicy | (() => ScopePolicy | undefined)
  /** Dynamic scope predicate (evaluated per HTTP request and per CONNECT tunnel). */
  allowOrigin?: (
    origin: string,
    method: string,
    url: URL,
  ) => boolean | { allowed: boolean; reason?: string }
  /** Optional CONNECT port predicate (defaults to 443, allowlisted origin ports, or any valid port in local-lab). */
  allowConnectPort?: (port: number, hostname: string) => boolean
  /** Optional hook to inject or strip headers on proxied plain-HTTP requests before forwarding. */
  transformRequestHeaders?: (url: URL, headers: Record<string, string>) => Record<string, string>
  /** Optional hook to inspect or strip headers on proxied plain-HTTP responses before returning to Chromium. */
  transformResponseHeaders?: (url: URL, headers: IncomingHttpHeaders) => IncomingHttpHeaders
  /** Keep the server unref'd so an idle pooled proxy cannot block process exit (default `true`). */
  unref?: boolean
}

// ---------------------------------------------------------------------------
// Facade-Pinned Primitives (redirect caps, env proxy, kill switch, loopback policy)
// ---------------------------------------------------------------------------

const DEFAULT_MAX_REDIRECTS = 5
const HARD_MAX_REDIRECTS = 10

let warnedEnvProxy = false
export function warnIfEnvProxyEnabled(): void {
  if (warnedEnvProxy) return
  const setting = process.env.NODE_USE_ENV_PROXY
  if (!setting || setting === '0' || setting.toLowerCase() === 'false') return
  warnedEnvProxy = true
  console.warn(
    'WARNING: NODE_USE_ENV_PROXY is set. Outbound pinned-IP flows are unsupported behind an environment proxy: ' +
    'the proxy re-resolves on Kovo\'s behalf, so pinned addresses cannot be guaranteed.',
  )
}

function resolveEgressKillSwitch(
  policy?: { killSwitch?: GlobalKillSwitch; tenantId?: string | null },
): { ks: GlobalKillSwitch; tenantId: string | null } {
  return {
    ks: policy?.killSwitch ?? globalKillSwitch,
    tenantId: policy?.tenantId ?? null,
  }
}

function collectAllowedPortsFromPolicy(policy: EgressPolicy, scopePolicy?: ScopePolicy): Set<number> {
  const ports = new Set<number>([443])
  const addOrigins = (origins: readonly string[] | undefined) => {
    for (const raw of origins ?? []) {
      try {
        const parsed = new URL(raw)
        const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80)
        if (Number.isInteger(port) && port >= 1 && port <= 65_535) ports.add(port)
      } catch {
        // Ignore malformed entries.
      }
    }
  }
  addOrigins(policy.allowedOrigins)
  if (scopePolicy) {
    addOrigins(scopePolicy.targetOrigins)
    addOrigins(scopePolicy.authOrigins)
    addOrigins(scopePolicy.assetOrigins)
  }
  return ports
}

function resolveDynamicLoopbackPolicy(state: LoopbackProxyPolicy): {
  egress: EgressPolicy
  scopePolicy?: ScopePolicy
} {
  const allowLocalLab = typeof state.allowLocalLab === 'function' ? state.allowLocalLab() : Boolean(state.allowLocalLab)
  const allowedOrigins = typeof state.allowedOrigins === 'function' ? state.allowedOrigins() : state.allowedOrigins
  const scopePolicy = typeof state.scopePolicy === 'function' ? state.scopePolicy() : state.scopePolicy
  return {
    egress: {
      allowLocalLab,
      ...(state.allowHttp !== undefined ? { allowHttp: state.allowHttp } : {}),
      ...(allowedOrigins !== undefined ? { allowedOrigins } : {}),
      ...(state.allowOrigin ? { allowOrigin: state.allowOrigin } : {}),
      ...(state.allowedPrivateHosts ? { allowedPrivateHosts: state.allowedPrivateHosts } : {}),
      ...(state.allowedLoopbackOnlyHosts ? { allowedLoopbackOnlyHosts: state.allowedLoopbackOnlyHosts } : {}),
      ...(state.deniedHosts ? { deniedHosts: state.deniedHosts } : {}),
      ...(state.timeoutMs !== undefined ? { timeoutMs: state.timeoutMs } : {}),
      ...(state.maxResponseBytes !== undefined ? { maxResponseBytes: state.maxResponseBytes } : {}),
      ...(state.rejectUnauthorized !== undefined ? { rejectUnauthorized: state.rejectUnauthorized } : {}),
      ...(state.resolveHost ? { resolveHost: state.resolveHost } : {}),
      ...(state.onDenied ? { onDenied: state.onDenied } : {}),
      ...(state.onAllow ? { onAllow: state.onAllow } : {}),
      ...(state.tenantId !== undefined ? { tenantId: state.tenantId } : {}),
      ...(state.killSwitch ? { killSwitch: state.killSwitch } : {}),
    },
    ...(scopePolicy ? { scopePolicy } : {}),
  }
}

/**
 * The facade's `EgressGatewayHost`: the transports reach the raw dialers and the facade-pinned
 * resolvers only through this object.
 */
const GATEWAY_HOST: EgressGatewayHost = Object.freeze({
  httpRequest,
  httpsRequest,
  http2Connect,
  warnIfEnvProxyEnabled,
  constantTimeStringEqual,
  resolveEgressKillSwitch,
  collectAllowedPortsFromPolicy,
  resolveDynamicLoopbackPolicy: (state: LoopbackProxyPolicy) => {
    const { egress, scopePolicy } = resolveDynamicLoopbackPolicy(state)
    return { egress, scopePolicy }
  },
})

// ---------------------------------------------------------------------------
// 1. Canonical HTTP/1.1 Outbound Dialer (`egressFetch`)
// ---------------------------------------------------------------------------

/**
 * Canonical outbound HTTP/1.1 fetch with single-resolution DNS pinning, IPv4+IPv6 SSRF
 * enforcement, preserved Host + TLS SNI, and manual per-hop redirect re-validation.
 */
export async function egressFetch(
  urlInput: string | URL,
  init: RequestInit = {},
  policy: EgressPolicy = {},
): Promise<Response> {
  warnIfEnvProxyEnabled()
  const { ks, tenantId } = resolveEgressKillSwitch(policy)
  ks.assertAllowed(tenantId)

  const timeoutMs = Math.max(250, policy.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const maxResponseBytes = Math.max(1024, policy.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES)
  const rejectUnauthorized = policy.rejectUnauthorized ?? true
  const followRedirects = Boolean(policy.followRedirects && init.redirect !== 'manual')
  const maxRedirects = Math.max(0, Math.min(policy.maxRedirects ?? DEFAULT_MAX_REDIRECTS, HARD_MAX_REDIRECTS))

  let currentUrl = urlInput instanceof URL ? urlInput.toString() : urlInput
  let method = (init.method ?? 'GET').toUpperCase()
  let headers = headersToRecord(init.headers)
  let body = await normalizeRequestBody(init.body)
  const ksBound = bindEgressKillSwitchSignal(ks, init.signal, tenantId)

  try {
    for (let hop = 0; ; hop += 1) {
      ks.assertAllowed(tenantId)
      // Only the initial hop may use caller-supplied `pinnedAddresses`; redirect hops MUST resolve fresh.
      const { pinnedAddresses: _initialHopPins, ...freshHopPolicy } = policy
      const hopPolicy: EgressPolicy = hop === 0 ? policy : freshHopPolicy
      const validated = await resolveAndValidateHost(currentUrl, hopPolicy, method)
      ks.assertAllowed(tenantId)
      policy.onAllow?.({
        url: validated.url.href,
        origin: validated.url.origin,
        pinnedAddress: validated.addresses[0]!.address,
      })

      const response = await dialSinglePinnedHttp1(GATEWAY_HOST, {
        url: validated.url,
        hostname: validated.hostname,
        addresses: validated.addresses,
        method,
        headers,
        body,
        timeoutMs,
        maxResponseBytes,
        rejectUnauthorized,
        signal: ksBound.signal,
      })

      if (!followRedirects || !isRedirectStatus(response.status)) {
        return response
      }

      const location = response.headers.get('location')
      if (!location) return response

      if (hop >= maxRedirects) {
        denyWithAudit(
          policy,
          validated.url.href,
          validated.url.origin,
          'redirect_limit',
          `Egress request exceeded maximum redirect hops (${maxRedirects}).`,
        )
      }

      let nextUrl: URL
      try {
        nextUrl = new URL(location, validated.url)
      } catch {
        denyWithAudit(
          policy,
          validated.url.href,
          validated.url.origin,
          'redirect_blocked',
          'Egress redirect contained a malformed Location header.',
        )
      }

      if (nextUrl.origin !== validated.url.origin) {
        const stripped: Record<string, string> = {}
        for (const [k, v] of Object.entries(headers)) {
          const lower = k.toLowerCase()
          if (CROSS_ORIGIN_STRIP_HEADERS.has(lower) || lower === 'host') continue
          stripped[k] = v
        }
        headers = stripped
      } else {
        // Drop stale Host header so the next hop computes it cleanly.
        const nextHeaders: Record<string, string> = {}
        for (const [k, v] of Object.entries(headers)) {
          if (k.toLowerCase() === 'host') continue
          nextHeaders[k] = v
        }
        headers = nextHeaders
      }

      if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === 'POST')) {
        method = 'GET'
        body = undefined
        for (const key of Object.keys(headers)) {
          const lower = key.toLowerCase()
          if (lower === 'content-length' || lower === 'content-type') delete headers[key]
        }
      }

      currentUrl = nextUrl.toString()
    }
  } catch (err) {
    throw killSwitchAwareEgressError(ks, tenantId, ksBound.signal, err)
  } finally {
    ksBound.release()
  }
}

/**
 * Streaming pinned-IP HTTP/1.1 fetch for SSE / long-lived responses (e.g., LLM providers in `provider.ts`).
 * Resolves DNS once, validates all IPs against SSRF/metadata/scope rules, dials ONLY the pinned IP
 * with preserved `Host` + TLS SNI, refuses redirects when `init.redirect === 'error'`, transparently
 * decompresses gzip/deflate/br, and streams response chunks while enforcing `maxResponseBytes`.
 */
export function egressFetchStream(
  urlInput: string | URL,
  init: RequestInit = {},
  policy: EgressPolicy = {},
): Promise<Response> {
  return dialPinnedFetchStream(GATEWAY_HOST, urlInput, init, policy)
}

/**
 * Canonical pinned-IP HTTP/1.1 raw transport hook for `RequestBroker` (`defaultTransport`).
 *
 * Preserves exact caller header ordering, optional body skipping (`readBody: false` / `HEAD`),
 * transparent gzip/deflate/br decompression via `stream.pipeline` (R2-H-19: truncated compressed
 * bodies always settle cleanly), bounded truncation at `maxBodyBytes`, TLS socket metadata
 * inspection, global/tenant kill-switch enforcement (H-2), and cloud-metadata/link-local refusal.
 */
export function egressRawHttp1<TTls = unknown>(
  url: URL,
  address: { address: string; family?: number },
  options: EgressRawHttp1Options<TTls> = {},
): Promise<EgressRawHttp1Response<TTls>> {
  return dialPinnedRawHttp1(GATEWAY_HOST, url, address, options)
}

// ---------------------------------------------------------------------------
// 2. Canonical HTTP/2 Outbound Dialer (`egressHttp2`)
// ---------------------------------------------------------------------------

/**
 * Pinned-IP HTTP/2 request helper (used by `RequestBroker.executeHttp2Exchange`).
 * Resolves DNS once, validates all IPs, enforces global/tenant kill-switch (`H-2`), strips
 * hop-by-hop headers (`C-1`), decompresses via `stream.pipeline` (`R2-H-19`), and dials the
 * pinned IP directly via `createConnection` with TLS SNI (`servername`) and `:authority` preserved.
 */
export function egressHttp2(
  urlInput: string | URL,
  init: EgressHttp2Init = {},
  policy: EgressPolicy = {},
): Promise<EgressHttp2Response> {
  return dialPinnedHttp2(GATEWAY_HOST, urlInput, init, policy)
}

// ---------------------------------------------------------------------------
// 3. Host Loopback HTTP + HTTPS CONNECT Proxy for Chromium (`createLoopbackProxy`)
// ---------------------------------------------------------------------------

/**
 * Lightweight host-loopback (`127.0.0.1:0`) HTTP + HTTPS `CONNECT` proxy for Chromium contexts.
 * Requires per-instance (or per-context) random `Proxy-Authorization` credentials, rejecting
 * unauthenticated local connections with `407 Proxy Authentication Required`.
 * Every plain HTTP request and every CONNECT tunnel passes through `resolveAndValidateHost`,
 * `allowConnectPort`, `scopePolicy`, `maxResponseBytes`, and dials ONLY the validated pinned IP.
 */
export function createLoopbackProxy(initialPolicy: LoopbackProxyPolicy = {}): Promise<EgressLoopbackProxy> {
  return startLoopbackProxy(GATEWAY_HOST, initialPolicy)
}

// ---------------------------------------------------------------------------
// Unified Namespace Export
// ---------------------------------------------------------------------------

export const EgressGateway = {
  egressFetch,
  egressFetchStream,
  egressRawHttp1,
  egressHttp2,
  createLoopbackProxy,
  resolveAndValidateHost,
  createPinnedLookup,
  defaultResolveHost,
  classifyAddress,
  classifyDetailedAddress,
  isPublicIpAddress,
  isLoopbackLiteral,
  isMetadataOrLinkLocalAddress,
  warnIfEnvProxyEnabled,
} as const

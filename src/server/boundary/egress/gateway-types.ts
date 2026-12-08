/**
 * Shared result/shape types, the typed `EgressDeniedError`, and the facade host port for the
 * `EgressGateway` sub-modules. Policy/option input types stay declared in `gateway.ts`.
 */
import type { IncomingHttpHeaders, request as httpRequest } from 'node:http'
import type { request as httpsRequest } from 'node:https'
import type { connect as http2Connect } from 'node:http2'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { EgressPolicy, EgressRawHttp1Options, LoopbackProxyPolicy } from './gateway.ts'

// ---------------------------------------------------------------------------
// Error & Classification Types
// ---------------------------------------------------------------------------

export type EgressDenyCode =
  | 'invalid_url'
  | 'scheme_blocked'
  | 'userinfo_blocked'
  | 'host_denied'
  | 'scope_denied'
  | 'dns_empty'
  | 'metadata_blocked'
  | 'private_ip_blocked'
  | 'loopback_blocked'
  | 'redirect_blocked'
  | 'redirect_limit'
  | 'response_too_large'
  | 'proxy_connect_denied'
  | 'proxy_auth_required'
  | 'kill_switch_active'
  | 'tunnel_lifetime_exceeded'

export class EgressDeniedError extends Error {
  readonly code: EgressDenyCode

  constructor(code: EgressDenyCode, message: string) {
    super(message)
    this.name = 'EgressDeniedError'
    this.code = code
  }
}

/** Coarse address class (compatible with legacy `persona-auth.ts` consumers). */
export type AddressClass = 'public' | 'loopback' | 'blocked'

/** Fine-grained IPv4/IPv6 classification used by `EgressGateway` policy decisions. */
export type DetailedAddressClass =
  | 'public'
  | 'loopback'
  | 'private'
  | 'metadata_or_link_local'
  | 'blocked'

export interface PinnedAddress {
  address: string
  family: 4 | 6
}

// ---------------------------------------------------------------------------
// Transport Result Types
// ---------------------------------------------------------------------------

/** Broker-attested egress IP: the real local address of the target-facing socket (IPv4-mapped prefix stripped); never a fallback. */
export const socketEgressIp = (sock: unknown): string | undefined => {
  const a = (sock as { localAddress?: unknown } | null | undefined)?.localAddress
  return typeof a === 'string' && a ? a.replace(/^::ffff:/i, '') : undefined
}
export interface EgressRawHttp1Response<TTls = unknown> {
  status: number
  headers: IncomingHttpHeaders
  body: string
  bodyBytes: number
  bodyTruncated: boolean
  tls?: TTls
  egressIp?: string | null
}

export interface EgressHttp2Init {
  method?: string | undefined
  headers?: Record<string, string> | undefined
  body?: string | Buffer | Uint8Array | null | undefined
  signal?: AbortSignal | undefined
}

export interface EgressHttp2Response {
  status: number
  headers: Record<string, string>
  rawHeaders: Record<string, string>
  body: string
  bodyBytes: number
  bodyTruncated: boolean
  pinnedAddress: string
  egressIp?: string
  durationMs: number
}

// ---------------------------------------------------------------------------
// Loopback Proxy Types
// ---------------------------------------------------------------------------

export interface LoopbackProxyCredentials {
  readonly username: string
  readonly password: string
}

export interface LoopbackProxyContextBinding {
  readonly credentials: LoopbackProxyCredentials
  readonly authorizationHeader: string
  readonly proxyConfig: { server: string; username: string; password: string }
  updatePolicy(patch: Partial<LoopbackProxyPolicy>): void
  /** Destroys every open client/upstream socket (incl. `CONNECT` tunnels) of this binding. */
  severAll(): void
  /** Revokes the binding's credentials and severs its open sockets. */
  unregister(): void
}

export interface EgressLoopbackProxy {
  readonly url: string
  readonly host: '127.0.0.1'
  readonly port: number
  readonly credentials: LoopbackProxyCredentials
  readonly authorizationHeader: string
  readonly proxyConfig: { server: string; username: string; password: string }
  registerContextPolicy(policy: LoopbackProxyPolicy): LoopbackProxyContextBinding
  updatePolicy(patch: Partial<LoopbackProxyPolicy>): void
  close(): Promise<void>
}

// ---------------------------------------------------------------------------
// Facade Host Port
// ---------------------------------------------------------------------------

/**
 * Capabilities the `gateway.ts` facade hands to the transport sub-modules on every call.
 * The facade stays the only `src/server` module importing the raw node dialers (the
 * contract-egress-gateway single-dialer rule) and the only home of the kill-switch, env-proxy,
 * and loopback-policy resolvers, so the sub-modules receive them explicitly instead of
 * importing them.
 */
export interface EgressGatewayHost {
  readonly httpRequest: typeof httpRequest
  readonly httpsRequest: typeof httpsRequest
  readonly http2Connect: typeof http2Connect
  readonly warnIfEnvProxyEnabled: () => void
  /** Timing-safe `Proxy-Authorization` credential compare (`safety-primitives.ts` single source). */
  readonly constantTimeStringEqual: (a: string, b: string) => boolean
  readonly resolveEgressKillSwitch: (policy: EgressPolicy | EgressRawHttp1Options) => {
    ks: GlobalKillSwitch
    tenantId: string | null
  }
  readonly collectAllowedPortsFromPolicy: (
    policy: EgressPolicy,
    scopePolicy: ScopePolicy | undefined,
  ) => Set<number>
  readonly resolveDynamicLoopbackPolicy: (state: LoopbackProxyPolicy) => {
    egress: EgressPolicy
    scopePolicy: ScopePolicy | undefined
  }
}

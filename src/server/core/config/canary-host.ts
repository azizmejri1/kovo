/**
 * OOB canary bind/advertise host configuration (env reads live here, under core/config).
 *
 * The local canary listener defaults to `127.0.0.1`, which a target running inside a Docker container can never
 * reach (its loopback is its own). When a run drives Dockerized targets and the operator has not pinned
 * `KOVO_CANARY_HOST`, bind the listener on the host's `docker0` bridge IPv4 (reachable from containers and minted
 * verbatim into callback URLs). Without a `docker0` bridge (Docker Desktop), bind the wildcard address and advertise
 * `host.docker.internal`. Pure loopback / unit-test mode keeps the strict `127.0.0.1` default.
 *
 * Only the listener address changes: OOB custody (run-scoped random token, in-window callback, DNS-only prefetch
 * rejection) is untouched.
 */
import { networkInterfaces, type NetworkInterfaceInfo } from 'node:os'

export const LOOPBACK_CANARY_HOST = '127.0.0.1'
export const DOCKER_DESKTOP_CANARY_HOST = 'host.docker.internal'
const DOCKER_BRIDGE_INTERFACE = 'docker0'

export type CanaryHostSource = 'explicit' | 'docker0' | 'docker-desktop' | 'loopback'

export interface CanaryHostResolution {
  /** Address the HTTP listener binds. */
  readonly bindHost: string
  /** Host minted into callback URLs (equals `bindHost` unless bound on a wildcard address). */
  readonly advertiseHost: string
  readonly source: CanaryHostSource
}

export interface CanaryHostInput {
  readonly env: Readonly<Record<string, string | undefined>>
  /** True when the run drives Dockerized / non-loopback targets (e.g. `--verifier docker` farm mode). */
  readonly dockerTargets: boolean
  /** Injectable for tests; defaults to `os.networkInterfaces()`. */
  readonly interfaces?: NodeJS.Dict<NetworkInterfaceInfo[]>
}

function bridgeIpv4(interfaces: NodeJS.Dict<NetworkInterfaceInfo[]>): string | null {
  for (const info of interfaces[DOCKER_BRIDGE_INTERFACE] ?? []) {
    if (info.family === 'IPv4' && !info.internal && info.address) return info.address
  }
  return null
}

export function resolveCanaryHost(input: CanaryHostInput): CanaryHostResolution {
  const explicit = input.env.KOVO_CANARY_HOST?.trim()
  if (explicit) {
    const advertise = input.env.KOVO_CANARY_ADVERTISE_HOST?.trim()
    return { bindHost: explicit, advertiseHost: advertise || explicit, source: 'explicit' }
  }
  if (!input.dockerTargets || input.env.NODE_ENV === 'test') {
    return {
      bindHost: LOOPBACK_CANARY_HOST,
      advertiseHost: LOOPBACK_CANARY_HOST,
      source: 'loopback',
    }
  }
  const bridge = bridgeIpv4(input.interfaces ?? networkInterfaces())
  if (bridge) return { bindHost: bridge, advertiseHost: bridge, source: 'docker0' }
  return {
    bindHost: '0.0.0.0',
    advertiseHost: DOCKER_DESKTOP_CANARY_HOST,
    source: 'docker-desktop',
  }
}

/**
 * Export the resolution to the env the canary broker reads (`KOVO_CANARY_HOST` / `KOVO_CANARY_ADVERTISE_HOST`).
 * An explicit operator setting is never overwritten.
 */
export function applyCanaryHostResolution(
  env: Record<string, string | undefined>,
  resolution: CanaryHostResolution,
): void {
  if (resolution.source === 'explicit' || resolution.source === 'loopback') return
  env.KOVO_CANARY_HOST = resolution.bindHost
  if (resolution.advertiseHost !== resolution.bindHost)
    env.KOVO_CANARY_ADVERTISE_HOST = resolution.advertiseHost
}

/**
 * Listener hosts the canary broker reads at bind time: `KOVO_CANARY_HOST` (default strict loopback) and the optional
 * `KOVO_CANARY_ADVERTISE_HOST` minted into callback URLs when the bind is a wildcard address.
 */
export function canaryListenerHosts(overrides: { host?: string; advertiseHost?: string } = {}): {
  host: string
  advertiseHost: string
} {
  const host = (overrides.host ?? process.env.KOVO_CANARY_HOST ?? LOOPBACK_CANARY_HOST).trim()
  const advertiseHost = (
    overrides.advertiseHost ??
    process.env.KOVO_CANARY_ADVERTISE_HOST ??
    ''
  ).trim()
  return { host: host || LOOPBACK_CANARY_HOST, advertiseHost }
}

/** Host minted into callback URLs: wildcard binds (Dockerized targets) use the advertised container-reachable host. */
export function canaryUrlHost(boundAddress: string, advertiseHost: string): string {
  const wildcard = boundAddress === '0.0.0.0' || boundAddress === '::'
  return wildcard && advertiseHost ? advertiseHost : boundAddress
}

/** Operator-configured internal metadata base (`KOVO_OOB_IMDS_BASE_URL`); the broker validates it is private/internal. */
export function canaryImdsBaseUrl(override?: string): string | null {
  return (override ?? process.env.KOVO_OOB_IMDS_BASE_URL)?.trim() || null
}

/**
 * Internal metadata listener bind config (`KOVO_OOB_IMDS_HOST` / `KOVO_OOB_IMDS_PORT` / `KOVO_OOB_IMDS_ADVERTISE_HOST`).
 * Explicit `override` wins; returns null (no internal listener) when neither the override nor any env knob is set.
 * A malformed port fails fast instead of silently binding an ephemeral port.
 */
export function canaryImdsListenerConfig(
  override?: { host?: string; port?: number; advertiseHost?: string },
  env: Readonly<Record<string, string | undefined>> = process.env,
): { host?: string; port?: number; advertiseHost?: string } | null {
  if (override) return override
  const host = env.KOVO_OOB_IMDS_HOST?.trim() || undefined
  const rawPort = env.KOVO_OOB_IMDS_PORT?.trim() || undefined
  const advertiseHost = env.KOVO_OOB_IMDS_ADVERTISE_HOST?.trim() || undefined
  if (!host && !rawPort && !advertiseHost) return null
  const port = rawPort === undefined ? 0 : Number(rawPort)
  if (!Number.isInteger(port) || port < 0 || port > 65_535) {
    throw new Error('KOVO_OOB_IMDS_PORT must be an integer TCP port (0-65535).')
  }
  return { ...(host ? { host } : {}), port, ...(advertiseHost ? { advertiseHost } : {}) }
}

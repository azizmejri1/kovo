/**
 * Warm-farm container-to-container OOB relay for the Oracle Upper-Bound runner (`$0` LLM).
 *
 * Some farm targets (Label Studio: `SSRF_PROTECTION_ENABLED=true`) refuse any server-side fetch of a private address,
 * so the host canary listener advertised on the `docker0` bridge IP is never reachable from the app container and an
 * import-from-URL SSRF can never produce a callback. The farm seeder instead provisions an `ssrf-oob` relay container
 * on an RFC 2544 address (`personaSeed.ssrf_canary.oob_relay.url`, e.g. `http://198.18.0.10:8080`) that forwards each
 * TCP connection to a host AF_UNIX socket bind-mounted at `<stateDir>/target/<service>/canary.sock` (the relay's
 * `/run/oob/canary.sock`). `warm-oss-farm.sh scan` bridges that socket to an ephemeral `127.0.0.1` canary port and
 * advertises the relay URL as `KOVO_CANARY_PUBLIC_URL`; this module does the same in-process for one runner case, so
 * the upper-bound verdict ceiling sees the exact OOB topology the live product scan uses.
 *
 * Only the listener topology changes: OOB custody (run-scoped random token, in-window callback) is untouched, and an
 * operator-pinned `KOVO_CANARY_HOST` / `KOVO_CANARY_PORT` / `KOVO_CANARY_PUBLIC_URL` always wins (no relay).
 */
import { chmodSync, existsSync, statSync, unlinkSync } from 'node:fs'
import { connect, createServer, type AddressInfo, type Server, type Socket } from 'node:net'
import { join } from 'node:path'

/** The relay container's fixed socket name inside its bind-mounted `/run/oob` directory. */
export const FARM_OOB_RELAY_SOCKET = 'canary.sock'
/** Linux `sockaddr_un.sun_path` capacity (108 bytes including the terminating NUL). */
const MAX_UNIX_SOCKET_PATH_BYTES = 107
/** Env keys an operator may pin; any one of them set disables the relay (mirrors `wof_scan_oob_relay_spec`). */
export const OOB_RELAY_ENV_KEYS = [
  'KOVO_CANARY_HOST',
  'KOVO_CANARY_PORT',
  'KOVO_CANARY_PUBLIC_URL',
] as const

export interface FarmOobRelay {
  /** Absolute host path of the AF_UNIX socket the relay container connects to. */
  readonly socketPath: string
  /** Container-reachable relay origin minted into callback URLs (`KOVO_CANARY_PUBLIC_URL`). */
  readonly publicUrl: string
}

const record = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

const isDir = (p: string): boolean => {
  try {
    return statSync(p).isDirectory()
  } catch {
    return false
  }
}

/** A single relative path segment (`ssrf-oob`): never absolute, never a traversal. */
const SERVICE_DIR_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

/**
 * The farm OOB relay declared by `farm.json` (`personaSeed.ssrf_canary.oob_relay`), or `null` when the target has no
 * relay, its socket directory is absent (stale/foreign state), or the socket path would overflow `sun_path`.
 */
export function resolveFarmOobRelay(
  stateDir: string | null,
  farm: Readonly<Record<string, unknown>> | null,
): FarmOobRelay | null {
  if (!stateDir) return null
  const relay = record(record(record(farm?.personaSeed)?.ssrf_canary)?.oob_relay)
  const service = typeof relay?.service === 'string' ? relay.service : ''
  const url = typeof relay?.url === 'string' ? relay.url : ''
  if (!SERVICE_DIR_RE.test(service) || service.includes('..') || !url) return null
  let publicUrl: string
  try {
    const u = new URL(url)
    if (u.protocol !== 'http:' || !u.hostname) return null
    publicUrl = u.origin
  } catch {
    return null
  }
  const dir = join(stateDir, 'target', service)
  if (!isDir(dir)) return null
  const socketPath = join(dir, FARM_OOB_RELAY_SOCKET)
  if (Buffer.byteLength(socketPath) > MAX_UNIX_SOCKET_PATH_BYTES) return null
  return { socketPath, publicUrl }
}

/** True when the operator pinned any canary listener setting (the relay must then stay off). */
export function operatorPinnedCanary(env: Readonly<Record<string, string | undefined>>): boolean {
  return OOB_RELAY_ENV_KEYS.some(k => Boolean(env[k]?.trim()))
}

export interface OobRelayBridge {
  /** Canary listener env for the case (`127.0.0.1:<port>` bind, relay URL advertised). */
  readonly env: Readonly<Record<(typeof OOB_RELAY_ENV_KEYS)[number], string>>
  stop(): Promise<void>
}

async function freeLoopbackPort(): Promise<number> {
  const probe = createServer()
  await new Promise<void>((res, rej) => {
    probe.once('error', rej)
    probe.listen(0, '127.0.0.1', () => res())
  })
  const { port } = probe.address() as AddressInfo
  await new Promise<void>(res => probe.close(() => res()))
  return port
}

const unlinkIfPresent = (p: string): void => {
  if (existsSync(p)) unlinkSync(p)
}

/**
 * Start the host-side AF_UNIX -> `127.0.0.1:<ephemeral-port>` bridge at `relay.socketPath` (world-connectable so the
 * relay container's user can reach it) and return the canary env that binds the listener on that port.
 */
export async function startOobRelayBridge(relay: FarmOobRelay): Promise<OobRelayBridge> {
  const port = await freeLoopbackPort()
  unlinkIfPresent(relay.socketPath)
  const clients = new Set<Socket>()
  const server: Server = createServer(client => {
    const upstream = connect({ host: '127.0.0.1', port })
    clients.add(client).add(upstream)
    const teardown = (): void => {
      client.destroy()
      upstream.destroy()
      clients.delete(client)
      clients.delete(upstream)
    }
    client.on('error', teardown).on('close', teardown)
    upstream.on('error', teardown).on('close', teardown)
    client.pipe(upstream)
    upstream.pipe(client)
  })
  await new Promise<void>((res, rej) => {
    server.once('error', rej)
    server.listen(relay.socketPath, () => res())
  })
  chmodSync(relay.socketPath, 0o666)
  return {
    env: {
      KOVO_CANARY_HOST: '127.0.0.1',
      KOVO_CANARY_PORT: String(port),
      KOVO_CANARY_PUBLIC_URL: relay.publicUrl,
    },
    stop: async () => {
      for (const s of clients) s.destroy()
      await new Promise<void>(res => server.close(() => res()))
      try {
        unlinkIfPresent(relay.socketPath)
      } catch (err) {
        // The socket lives in farm state the next scan re-creates; report, never fail the scorecard on cleanup.
        process.stderr.write(
          `upper-bound: oob relay socket cleanup failed: ${(err as Error).message}\n`,
        )
      }
    },
  }
}

/** Apply `overrides` to `env`, returning a restore function that puts back every prior value (or deletion). */
export function leaseEnv(
  env: Record<string, string | undefined>,
  overrides: Readonly<Record<string, string>>,
): () => void {
  const prior = Object.keys(overrides).map(k => [k, env[k]] as const)
  Object.assign(env, overrides)
  return () => {
    for (const [k, v] of prior) {
      if (v === undefined) delete env[k]
      else env[k] = v
    }
  }
}

export interface CaseCanaryLease {
  /** True when this case's canary listener rides the farm OOB relay bridge. */
  readonly relayed: boolean
  /** Restore the prior canary env and stop the bridge (a no-op when not relayed). Call once. */
  release(): Promise<void>
}

/** Bridge `relay` for one case and lease its canary env onto `process.env`; no relay => an inert lease. */
export async function leaseCaseCanary(relay: FarmOobRelay | undefined): Promise<CaseCanaryLease> {
  if (!relay) return { relayed: false, release: async () => undefined }
  const bridge = await startOobRelayBridge(relay)
  const restore = leaseEnv(process.env, bridge.env)
  return {
    relayed: true,
    release: async () => {
      restore()
      await bridge.stop()
    },
  }
}

import { randomUUID } from 'node:crypto'
import { existsSync, lstatSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { connect as connectTcp, createServer as createTcpServer } from 'node:net'
import type { AddressInfo, Server as TcpServer } from 'node:net'
import { basename, isAbsolute, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import type { LabDatabaseKind } from './lab-proxy-container-args.ts'
import {
  LAB_PATHS,
  LAB_PROXY_SOCKET_FILE,
  LAB_PROXY_TARGET_FILE,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
} from './lab-proxy-spec.ts'
import type { DockerRunner, LabConfig } from './lab-proxy-spec.ts'

// ===========================================================================
// Loopback -> proxy-container relay handshake (socket, target file, host forwarder)
// ===========================================================================

export interface LabProxyRunArgsInput {
  containerName: string
  networkName: string
  runId: string
  proxyDir: string
  image?: string
  user: string
  targetHost: string
  targetPort: number
  socketMode: '600' | '666'
  memoryLimit?: string
  cpus?: string
  pidsLimit?: number
}

/**
 * Decide the handshake socket mode. The handshake dir is 0700 and owned by the lab container uid
 * (createLabProxyDir rejects a non-root uid mismatch), so a 0600 socket is always connectable by
 * the host relay. The '666' branch is retained for operator-supplied dirs that intentionally widen
 * access.
 */
export function labProxySocketMode(_containerUser?: string): '600' | '666' {
  return '600'
}

/** Atomically retarget the proxy (used on start and after a patch rebuild). */
export function writeLabProxyTarget(dir: string, host: string, port: number): void {
  if (!SAFE_SERVICE_NAME.test(host) && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    throw new Error(`Unsafe lab proxy target host "${host}" rejected.`)
  }
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`Unsafe lab proxy target port "${port}" rejected.`)
  }
  const targetPath = join(dir, LAB_PROXY_TARGET_FILE)
  const tmpPath = join(dir, `.target-${randomUUID()}.tmp`)
  writeFileSync(tmpPath, `${host}:${port}\n`, { encoding: 'utf8', mode: 0o644, flag: 'wx' })
  try {
    renameSync(tmpPath, targetPath)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
}

export async function waitForLabProxySocket(
  dir: string,
  timeoutMs = 15_000,
  signal?: AbortSignal,
): Promise<string> {
  const socketPath = join(dir, LAB_PROXY_SOCKET_FILE)
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    signal?.throwIfAborted()
    if (existsSync(socketPath)) return socketPath
    await delay(50, undefined, { signal }).catch(() => undefined)
  }
  throw new Error(`Lab proxy did not create its handshake socket within ${timeoutMs}ms.`)
}

/**
 * Host-side loopback listener. Each accepted TCP connection opens a Unix-socket connection to the
 * proxy container, so no `docker exec` process is spawned per connection and long-lived/streaming
 * protocols survive. Bound strictly to 127.0.0.1 (no 0.0.0.0, no published docker port).
 */
export function createLoopbackSocketForwarder(
  socketPath: string,
): Promise<{ server: TcpServer; port: number }> {
  return new Promise((resolvePromise, reject) => {
    const server = createTcpServer(clientSocket => {
      const upstream = connectTcp({ path: socketPath })
      clientSocket.pipe(upstream)
      upstream.pipe(clientSocket)
      const teardown = () => {
        try {
          clientSocket.destroy()
        } catch {
          /* ignore */
        }
        try {
          upstream.destroy()
        } catch {
          /* ignore */
        }
      }
      clientSocket.on('error', teardown)
      upstream.on('error', teardown)
      clientSocket.on('close', () => {
        try {
          upstream.destroy()
        } catch {
          /* ignore */
        }
      })
      upstream.on('close', () => {
        try {
          clientSocket.destroy()
        } catch {
          /* ignore */
        }
      })
    })
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo | null
      if (!addr || typeof addr.port !== 'number') {
        server.close()
        reject(new Error('Failed to allocate loopback ephemeral port for lab target.'))
        return
      }
      resolvePromise({ server, port: addr.port })
    })
  })
}

// ===========================================================================
// Readiness probes & start-command inference
// ===========================================================================

function readinessProbeCommand(kind: LabDatabaseKind | null, port: number): string[] | null {
  switch (kind) {
    case 'postgres':
      return ['pg_isready', '-h', '127.0.0.1', '-p', String(port)]
    case 'mysql':
    case 'mariadb':
      return ['mysqladmin', 'ping', '-h', '127.0.0.1', '--silent']
    case 'redis':
      return ['redis-cli', '-h', '127.0.0.1', '-p', String(port), 'ping']
    default:
      return null
  }
}

export async function waitForContainerPort(
  docker: DockerRunner,
  containerName: string,
  port: number,
  options: { kind?: LabDatabaseKind | null; timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<void> {
  const timeoutMs = options.timeoutMs ?? 10_000
  const deadline = Date.now() + timeoutMs
  const probeJs = `const net=require('net');const s=net.connect(${port},'127.0.0.1',()=>{s.end();process.exit(0)});s.on('error',()=>process.exit(1));setTimeout(()=>process.exit(1),1000);`
  const nativeProbe = readinessProbeCommand(options.kind ?? null, port)
  while (Date.now() < deadline) {
    options.signal?.throwIfAborted()
    try {
      if (nativeProbe) {
        await docker(['exec', containerName, ...nativeProbe], AbortSignal.timeout(2_000))
        return
      }
      await docker(['exec', containerName, 'node', '-e', probeJs], AbortSignal.timeout(2_000))
      return
    } catch {
      await delay(200, undefined, { signal: options.signal }).catch(() => undefined)
    }
  }
  // Readiness of optional sidecars is advisory: the app health check is the authoritative gate.
}

export function resolveStartCommand(
  sanitizedRepoDir: string,
  labConfig: LabConfig,
): { image: string; cmd: string[] } {
  const configuredImage =
    labConfig.image !== undefined && labConfig.image !== ''
      ? assertSafeLabImageReference(labConfig.image, 'labConfig.image')
      : undefined
  const image = configuredImage ?? 'node:24-bookworm-slim'
  if (labConfig.startCommand?.trim()) {
    return { image, cmd: ['sh', '-c', labConfig.startCommand.trim()] }
  }
  if (existsSync(join(sanitizedRepoDir, 'server.ts'))) {
    return { image, cmd: ['node', '/app/server.ts'] }
  }
  if (existsSync(join(sanitizedRepoDir, 'server.mjs'))) {
    return { image, cmd: ['node', '/app/server.mjs'] }
  }
  if (existsSync(join(sanitizedRepoDir, 'server.js'))) {
    return { image, cmd: ['node', '/app/server.js'] }
  }
  if (existsSync(join(sanitizedRepoDir, 'index.js'))) {
    return { image, cmd: ['node', '/app/index.js'] }
  }
  if (existsSync(join(sanitizedRepoDir, 'package.json'))) {
    return { image, cmd: ['npm', 'start'] }
  }
  if (existsSync(join(sanitizedRepoDir, 'app.py'))) {
    return { image: configuredImage ?? 'kovo-worker:local', cmd: ['python3', '/app/app.py'] }
  }
  throw new Error(
    'Unable to infer lab start command. Specify labConfig.startCommand or labConfig.dockerfile.',
  )
}

// ===========================================================================
// Lab path/run-id guards
// ===========================================================================

export function validateLabRunId(runId: string): string {
  if (typeof runId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(runId)) {
    throw new Error(
      `Invalid lab run id "${String(runId).slice(0, 64)}": must match [A-Za-z0-9][A-Za-z0-9._:-]{0,127}.`,
    )
  }
  return runId
}

/**
 * Remove a lab scratch directory only if it is a real directory named with one of our known
 * prefixes. Refuses symlinks and unexpected names so a corrupted/stale record can never delete an
 * arbitrary path.
 */
export function safeRemoveLabTempDir(
  dirPath: string | undefined,
  expectedPrefixes: readonly string[] = [
    LAB_PATHS.repoPrefix,
    LAB_PATHS.telemetryPrefix,
    LAB_PATHS.proxyPrefix,
    'run-',
  ],
): boolean {
  if (!dirPath || !isAbsolute(dirPath)) return false
  const name = basename(dirPath)
  if (!expectedPrefixes.some(prefix => name.startsWith(prefix))) return false
  try {
    const st = lstatSync(dirPath)
    if (st.isSymbolicLink() || !st.isDirectory()) return false
    rmSync(dirPath, { recursive: true, force: true })
    return true
  } catch {
    return false
  }
}

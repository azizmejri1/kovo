/**
 * Race-free Kovo test servers.
 *
 * The copy-pasted `findFreePort()` pattern (bind :0, close, hand the number to a child, then poll
 * `/health`) has two failure modes under parallel suites: another process can bind the port in the
 * gap (our child then logs EADDRINUSE and keeps running unbound, because the host uncaught guard
 * treats it as isolated), and the `/health` poll then succeeds against ANOTHER suite's server.
 *
 * `spawnKovoServer` fixes both: readiness is the child's own `Kovo listening on ...:<port>` line on
 * stdout (proof that THIS process owns the port), an EADDRINUSE report triggers a retry on a fresh
 * port, and `/health` is only checked afterwards as a reachability confirmation.
 * `listenOnFreePort` is the in-process equivalent for `createKovoLocalServer` instances.
 */
import { spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { readFile } from 'node:fs/promises'
import type { Server } from 'node:http'
import { createServer } from 'node:net'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

export const HARDENED_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
] as const

const DEFAULT_PORT_ATTEMPTS = 5
const DEFAULT_READY_TIMEOUT_MS = 30_000
const STOP_GRACE_MS = 3_000

/** Ephemeral loopback port. Only a candidate: always bind through a retrying helper below. */
export async function allocatePort(host = '127.0.0.1'): Promise<number> {
  const probe = createServer().listen(0, host)
  await once(probe, 'listening')
  const address = probe.address()
  if (!address || typeof address === 'string') throw new Error('Could not allocate a test port.')
  await new Promise<void>(done => probe.close(() => done()))
  return address.port
}

function isAddressInUse(error: unknown): boolean {
  return (error as NodeJS.ErrnoException | undefined)?.code === 'EADDRINUSE'
}

/**
 * Build an in-process server for a candidate port (the port is baked into origin allowlists, so it
 * must be known before construction) and listen on it; on EADDRINUSE rebuild on a fresh port.
 */
export async function listenOnFreePort<T extends { server: Server }>(
  create: (port: number) => T,
  options: { host?: string; attempts?: number } = {},
): Promise<{ local: T; port: number; origin: string }> {
  const host = options.host ?? '127.0.0.1'
  const attempts = options.attempts ?? DEFAULT_PORT_ATTEMPTS
  for (let attempt = 1; ; attempt += 1) {
    const port = await allocatePort(host)
    const local = create(port)
    try {
      await new Promise<void>((resolveListen, rejectListen) => {
        local.server.once('error', rejectListen)
        local.server.listen(port, host, () => {
          local.server.off('error', rejectListen)
          resolveListen()
        })
      })
      return { local, port, origin: `http://${host}:${port}` }
    } catch (error) {
      local.server.close()
      if (!isAddressInUse(error) || attempt >= attempts) throw error
    }
  }
}

/** SIGTERM, then SIGKILL after a grace period. Resolves once the child has exited. */
export async function stopChild(
  child: ChildProcess,
  signal: NodeJS.Signals = 'SIGTERM',
  graceMs = STOP_GRACE_MS,
): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return
  const exited = once(child, 'exit')
  child.kill(signal)
  const timedOut = await Promise.race([
    exited.then(() => false),
    // unref: a pending kill-escalation timer must not keep the test process alive after exit.
    delay(graceMs, true, { ref: false }),
  ])
  if (timedOut && child.exitCode === null && child.signalCode === null) {
    child.kill('SIGKILL')
    await exited
  }
}

export interface SpawnKovoServerOptions {
  dataDir: string
  /** Merged over `process.env`; `PORT` and `KOVO_DATA_DIR` are always set by the helper. */
  env?: NodeJS.ProcessEnv
  /** Node flags placed before the entry (defaults to `HARDENED_NODE_FLAGS`). */
  nodeArgs?: readonly string[]
  entry?: string
  cwd?: string
  /** Pin the port (restarts keep their URL); EADDRINUSE then retries the same port. */
  port?: number
  portAttempts?: number
  readyTimeoutMs?: number
}

export interface KovoServerProcess {
  readonly child: ChildProcess
  readonly port: number
  readonly origin: string
  /** Combined stdout + stderr captured so far. */
  output(): string
  /** Read the single-use bootstrap secret (written before `listen`, so it exists once ready). */
  readBootstrapSecret(): Promise<string>
  stop(signal?: NodeJS.Signals): Promise<void>
}

type StartOutcome = { kind: 'ready' } | { kind: 'in-use' } | { kind: 'failed'; reason: string }

function awaitListening(
  child: ChildProcess,
  port: number,
  readOutput: () => string,
  timeoutMs: number,
): Promise<StartOutcome> {
  const listening = new RegExp(`Kovo listening on http://\\S+:${port}(?!\\d)`)
  return new Promise<StartOutcome>(settle => {
    const check = () => {
      const output = readOutput()
      if (listening.test(output)) finish({ kind: 'ready' })
      else if (output.includes('EADDRINUSE')) finish({ kind: 'in-use' })
    }
    const onExit = () =>
      finish({ kind: 'failed', reason: `exited (${child.exitCode ?? child.signalCode})` })
    const timer = setTimeout(
      () => finish({ kind: 'failed', reason: `not listening after ${timeoutMs}ms` }),
      timeoutMs,
    )
    function finish(outcome: StartOutcome) {
      clearTimeout(timer)
      child.stdout?.off('data', check)
      child.stderr?.off('data', check)
      child.off('exit', onExit)
      settle(outcome)
    }
    child.stdout?.on('data', check)
    child.stderr?.on('data', check)
    child.once('exit', onExit)
    check()
  })
}

/**
 * Spawn `scripts/serve.ts` and resolve once THIS child owns its port and answers `/health`.
 * Unpinned ports are re-allocated on EADDRINUSE; any other startup failure throws with the output.
 */
export async function spawnKovoServer(options: SpawnKovoServerOptions): Promise<KovoServerProcess> {
  const attempts = options.portAttempts ?? DEFAULT_PORT_ATTEMPTS
  const timeoutMs = options.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS
  let lastOutput = ''
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const port = options.port ?? (await allocatePort())
    const origin = `http://127.0.0.1:${port}`
    let output = ''
    const child = spawn(
      process.execPath,
      [...(options.nodeArgs ?? HARDENED_NODE_FLAGS), options.entry ?? 'scripts/serve.ts'],
      {
        cwd: options.cwd ?? process.cwd(),
        env: { ...process.env, ...options.env, PORT: String(port), KOVO_DATA_DIR: options.dataDir },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    child.stdout?.on('data', chunk => (output += String(chunk)))
    child.stderr?.on('data', chunk => (output += String(chunk)))
    const outcome = await awaitListening(child, port, () => output, timeoutMs)
    lastOutput = output
    if (outcome.kind === 'ready' && (await healthOk(origin))) {
      return {
        child,
        port,
        origin,
        output: () => output,
        readBootstrapSecret: async () =>
          (await readFile(join(options.dataDir, 'bootstrap'), 'utf8')).trim(),
        stop: signal => stopChild(child, signal),
      }
    }
    await stopChild(child)
    if (outcome.kind === 'failed') {
      throw new Error(`Kovo server failed to start on ${origin}: ${outcome.reason}.\n${output}`)
    }
    if (outcome.kind === 'ready') {
      throw new Error(`Kovo server on ${origin} announced listening but /health failed.\n${output}`)
    }
    // EADDRINUSE: a pinned port is usually still draining from the previous process.
    if (options.port !== undefined) await delay(100 * attempt)
  }
  throw new Error(`Kovo server could not bind a port after ${attempts} attempts.\n${lastOutput}`)
}

async function healthOk(origin: string): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      if ((await fetch(`${origin}/health`, { signal: AbortSignal.timeout(2_000) })).ok) return true
    } catch {
      // Listening was announced by our own child; retry transient connection resets only.
    }
  }
  return false
}

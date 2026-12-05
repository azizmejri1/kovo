import type { ChildProcess } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { chmodSync, chownSync, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { createConnection, createServer, type Server, type Socket } from 'node:net'
import { join } from 'node:path'
import { PassThrough, Writable } from 'node:stream'
import { registerRunDisposer } from '../../run-disposers.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../../core/ports/runtime-and-boundary.ts'

/** Container mount point for per-run warm `kovo_verify` RPC roots (readonly bind mount). */
export const VERIFY_ROOT_CONTAINER_DIR = '/kovo-verify-root'

/** Max in-flight `verify` requests multiplexed onto one per-run verify bridge (excess is refused). */
const MAX_VERIFY_MUX_INFLIGHT = 32
/** Upper bound for one NDJSON line from the shared verify bridge (spilled payloads arrive as refs). */
const MAX_VERIFY_MUX_LINE_BYTES = 64 * 1024

export interface RunVerifyResourceOptions { memoryMb?: number; cpus?: number; pidsLimit?: number; tmpfsMb?: number }

export interface RunVerifyAttemptLease {
  readonly runKey: string
  readonly containerName: string
  readonly attemptId: string
  readonly hostAttemptDir: string
  readonly containerSocketPath: string
  readonly containerTokenFile: string
  readonly containerContextFile: string
  readonly reusedContainer: boolean
  /** Host dir mounted at `/kovo-ipc` in the verify container (spilled responses are read here). */
  readonly ipcDir: string
  /** Open this attempt's channel on the shared attached bridge (throws when the bridge is gone). */
  spawnBridge(): ChildProcess
  release(): Promise<void>
}

export interface RunContainerPoolStats {
  readonly activeRuns: number
  readonly verifyContainersCreated: number
  readonly verifyAttemptsServed: number
  readonly verifyAttemptsReused: number
  readonly verifyContainersRemoved: number
}

export interface RunContainerPoolOptions {
  readonly maxRuns: number
  readonly docker: (args: string[], signal: AbortSignal, input?: string) => Promise<string>
  readonly buildVerifyCreateArgs: (input: { name: string; runKey: string; verifyRootHostDir: string; ipcDir: string; options?: RunVerifyResourceOptions }) => string[]
  /** `docker container start --attach --interactive <name>` (never `docker exec`). */
  readonly spawnAttached: (containerName: string) => ChildProcess
  readonly allocateVerifyRootDir: (runKey: string) => string
  readonly disposeVerifyRootDir: (dir: string) => void
  readonly allocateIpcDir: () => string
  readonly disposeIpcDir: (dir: string) => void
  readonly trackContainer: (name: string) => void
  readonly untrackContainer: (name: string) => void
  readonly onRunDisposed?: (runId: string) => void
}

interface RunVerifySlot {
  readonly key: string
  readonly runKey: string
  readonly containerName: string
  readonly verifyRootHostDir: string
  readonly ipcDir: string
  mux?: VerifyBridgeMux
  readyPromise: Promise<void>
  ready: boolean
  retired: boolean
  destroyed: boolean
  activeAttempts: number
  attemptsServed: number
}

const liveRunContainerPools = new Set<WeakRef<RunContainerPool>>()
registerRunDisposer('run-container-pool:run-verify', (runId: string) => {
  for (const ref of [...liveRunContainerPools]) {
    const pool = ref.deref()
    if (!pool) liveRunContainerPools.delete(ref)
    else pool.handleRunDisposed(runId)
  }
})

/** Extract a non-empty `runId` from a `VerifyRpcServer` `context.json` file when present. */
export function readVerifyContextRunId(rpcMountDir: string): string | undefined {
  try {
    const contextPath = join(rpcMountDir, VERIFY_RPC_CONTEXT_NAME)
    if (!existsSync(contextPath)) return undefined
    const parsed = JSON.parse(readFileSync(contextPath, 'utf8')) as { runId?: unknown }
    return typeof parsed.runId === 'string' && parsed.runId.trim() ? parsed.runId.trim() : undefined
  } catch { return undefined }
}

function setAttemptMode(targetPath: string, mode: number, hostUid: number): void {
  chmodSync(targetPath, mode)
  if (hostUid === 0) { try { chownSync(targetPath, 10001, 10001) } catch { /* ignore */ } }
}

async function startUnixSocketProxy(targetSocketPath: string, listenSocketPath: string, sockMode: number, hostUid: number): Promise<() => Promise<void>> {
  const openSockets = new Set<Socket>()
  const server: Server = createServer(client => {
    const upstream = createConnection(targetSocketPath)
    openSockets.add(client); openSockets.add(upstream)
    const tearDown = () => {
      openSockets.delete(client); openSockets.delete(upstream)
      if (!client.destroyed) client.destroy()
      if (!upstream.destroyed) upstream.destroy()
    }
    client.on('error', tearDown); upstream.on('error', tearDown)
    client.on('close', () => { openSockets.delete(client); if (!upstream.destroyed) upstream.end() })
    upstream.on('close', () => { openSockets.delete(upstream); if (!client.destroyed) client.end() })
    client.pipe(upstream); upstream.pipe(client)
  })
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => { server.off('listening', onListen); reject(err) }
    const onListen = () => { server.off('error', onError); resolve() }
    server.once('error', onError); server.once('listening', onListen); server.listen(listenSocketPath)
  })
  setAttemptMode(listenSocketPath, sockMode, hostUid)
  return async () => {
    for (const sock of [...openSockets]) { try { sock.destroy() } catch { /* ignore */ } }
    openSockets.clear()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
}

async function bridgeAttemptRpcDir(sourceRpcDir: string, hostAttemptDir: string): Promise<() => Promise<void>> {
  const hostUid = typeof process.getuid === 'function' ? process.getuid() : -1
  const ownerOnly = hostUid === 10001 || hostUid === 0
  const [dirMode, fileMode, sockMode] = ownerOnly ? [0o700, 0o600, 0o600] : [0o750, 0o640, 0o660]
  mkdirSync(hostAttemptDir, { recursive: true, mode: dirMode })
  setAttemptMode(hostAttemptDir, dirMode, hostUid)
  for (const fileName of [VERIFY_RPC_TOKEN_NAME, VERIFY_RPC_CONTEXT_NAME]) {
    const src = join(sourceRpcDir, fileName)
    if (!existsSync(src) || !lstatSync(src).isFile()) continue
    const dst = join(hostAttemptDir, fileName)
    copyFileSync(src, dst); setAttemptMode(dst, fileMode, hostUid)
  }
  let closeProxy: (() => Promise<void>) | undefined
  const srcSocket = join(sourceRpcDir, VERIFY_RPC_SOCKET_NAME)
  if (existsSync(srcSocket)) {
    const sockStat = lstatSync(srcSocket)
    const dstSocket = join(hostAttemptDir, VERIFY_RPC_SOCKET_NAME)
    if (sockStat.isSocket()) closeProxy = await startUnixSocketProxy(srcSocket, dstSocket, sockMode, hostUid)
    else if (sockStat.isFile()) { copyFileSync(srcSocket, dstSocket); setAttemptMode(dstSocket, sockMode, hostUid) }
  }
  let releasePromise: Promise<void> | undefined
  return () => (releasePromise ??= (async () => {
    if (closeProxy) await closeProxy().catch(() => undefined)
    try { rmSync(hostAttemptDir, { recursive: true, force: true }) } catch { /* ignore */ }
  })())
}

type MuxChannel = EventEmitter & { stdin: Writable; stdout: PassThrough; stderr: PassThrough; kill: () => boolean }

/**
 * Multiplexes concurrent `kovo_verify` attempts over ONE attached `bridge.ts --session` stdio stream.
 * Each attempt gets a virtual ChildProcess-shaped channel; requests are forwarded verbatim and replies
 * are routed strictly by their unique `msg.id`. Only `verify` ops cross the shared bridge (other ops
 * are refused locally) and a channel's `shutdown` never reaches the shared bridge. Closing a channel
 * with requests still in flight reports `onAbandon` so the pool retires the container (killing the
 * orphaned proof process) once the remaining attempts drain.
 */
export class VerifyBridgeMux {
  private readonly routes = new Map<string, MuxChannel & { inflight: Set<string> }>()
  private readonly channels = new Set<MuxChannel & { inflight: Set<string> }>()
  private readonly waiters = new Map<string, (alive: boolean) => void>()
  private stdoutBuf = ''
  private exitCode: number | null = null
  dead = false

  private readonly child: ChildProcess
  private readonly hooks: { onExit: () => void; onAbandon: () => void }

  constructor(child: ChildProcess, hooks: { onExit: () => void; onAbandon: () => void }) {
    this.child = child
    this.hooks = hooks
    // An idle warm bridge must never pin the host event loop (in-flight requests hold their own
    // timers; process-exit hooks remove tracked containers).
    for (const handle of [child, child.stdin, child.stdout, child.stderr] as Array<{ unref?: () => void } | null>) handle?.unref?.()
    child.stdin?.on('error', () => { /* EPIPE after exit is reported through `close`. */ })
    child.stdout?.setEncoding('utf8')
    child.stdout?.on('data', (chunk: string) => this.onStdout(chunk))
    child.stderr?.resume()
    child.once('close', code => this.onExit(typeof code === 'number' ? code : null))
    child.once('error', () => this.onExit(null))
  }

  /** Liveness handshake: any reply (even "unsupported op" from an older image) proves the bridge reads stdin. */
  ready(signal: AbortSignal): Promise<void> {
    const id = `ready-${randomUUID()}`
    return new Promise<void>((resolve, reject) => {
      const fail = () => { this.waiters.delete(id); reject(new Error('Per-run verify bridge did not become ready.')) }
      if (this.dead) return fail()
      signal.addEventListener('abort', fail, { once: true })
      this.waiters.set(id, alive => {
        signal.removeEventListener('abort', fail)
        if (alive) { this.waiters.delete(id); resolve() } else fail()
      })
      this.child.stdin?.write(JSON.stringify({ id, op: 'ping' }) + '\n')
    })
  }

  private onStdout(chunk: string): void {
    this.stdoutBuf += chunk
    let nl = this.stdoutBuf.indexOf('\n')
    while (nl !== -1) {
      const line = this.stdoutBuf.slice(0, nl)
      this.stdoutBuf = this.stdoutBuf.slice(nl + 1)
      this.route(line)
      nl = this.stdoutBuf.indexOf('\n')
    }
    if (Buffer.byteLength(this.stdoutBuf) > MAX_VERIFY_MUX_LINE_BYTES) {
      this.stdoutBuf = ''
      try { this.child.kill() } catch { /* ignore */ }
    }
  }

  private route(line: string): void {
    let id: unknown
    try { id = (JSON.parse(line) as { id?: unknown }).id } catch { return }
    if (typeof id !== 'string') return
    const waiter = this.waiters.get(id)
    if (waiter) return waiter(true)
    const channel = this.routes.get(id)
    if (!channel) return
    this.routes.delete(id)
    channel.inflight.delete(id)
    channel.stdout.write(line + '\n')
  }

  private onExit(code: number | null): void {
    if (this.dead) return
    this.dead = true
    this.exitCode = code
    for (const waiter of [...this.waiters.values()]) waiter(false)
    this.waiters.clear()
    for (const channel of [...this.channels]) this.closeChannel(channel, false)
    this.hooks.onExit()
  }

  private closeChannel(channel: MuxChannel & { inflight: Set<string> }, abandoned: boolean): void {
    if (!this.channels.delete(channel)) return
    for (const id of channel.inflight) this.routes.delete(id)
    const hadInflight = channel.inflight.size > 0
    channel.inflight.clear()
    channel.stdout.end()
    channel.stderr.end()
    process.nextTick(() => channel.emit('close', this.dead ? this.exitCode : 0, null))
    if (abandoned && hadInflight && !this.dead) this.hooks.onAbandon()
  }

  private forward(channel: MuxChannel & { inflight: Set<string> }, line: string): void {
    let msg: { id?: unknown; op?: unknown }
    try { msg = JSON.parse(line) as { id?: unknown; op?: unknown } } catch { return }
    if (!msg || typeof msg.id !== 'string' || !msg.id) return
    const reply = (payload: Record<string, unknown>) => channel.stdout.write(JSON.stringify({ id: msg.id, ...payload }) + '\n')
    if (msg.op === 'shutdown') { reply({ ok: true }); this.closeChannel(channel, true); return }
    if (msg.op !== 'verify') return void reply({ ok: false, error: 'Only kovo_verify runs on the shared per-run verify container.' })
    if (this.dead || this.routes.has(msg.id)) return void reply({ ok: false, error: 'Per-run verify container is unavailable.' })
    if (this.routes.size >= MAX_VERIFY_MUX_INFLIGHT) return void reply({ ok: false, error: 'Per-run verify container is saturated.' })
    this.routes.set(msg.id, channel)
    channel.inflight.add(msg.id)
    this.child.stdin?.write(line + '\n')
  }

  /** Open a virtual ChildProcess-shaped channel for one attempt. */
  open(): ChildProcess {
    if (this.dead || !this.child.stdin || this.child.stdin.destroyed) throw new Error('Per-run verify bridge exited.')
    const channel = Object.assign(new EventEmitter(), {
      stdout: new PassThrough(), stderr: new PassThrough(), inflight: new Set<string>(),
    }) as unknown as MuxChannel & { inflight: Set<string> }
    let pending = ''
    channel.stdin = new Writable({
      write: (chunk: Buffer | string, _enc, cb) => {
        pending += chunk.toString()
        for (let nl = pending.indexOf('\n'); nl !== -1; nl = pending.indexOf('\n')) {
          const line = pending.slice(0, nl).trim()
          pending = pending.slice(nl + 1)
          if (line && this.channels.has(channel)) this.forward(channel, line)
        }
        cb()
      },
    })
    channel.kill = () => { this.closeChannel(channel, true); return true }
    this.channels.add(channel)
    return channel as unknown as ChildProcess
  }

  kill(): void { try { this.child.kill() } catch { /* ignore */ } }
}

/**
 * Per-run long-lived warm container pool for Layer-3 `kovo_verify` attempts.
 * Each run owns at most one hardened `--network none` verify container with `/kovo-verify-root/rpc`
 * mounted readonly, running `bridge.ts --session` attached over stdio (zero `docker exec`, so it
 * works behind a socket proxy with `EXEC: "0"`); each attempt gets a fresh disjoint `<attemptId>`
 * RPC dir and a multiplexed channel, and the bridge forks an isolated child per `verify` op.
 */
export class RunContainerPool {
  private readonly opts: RunContainerPoolOptions
  private readonly runSlots = new Map<string, RunVerifySlot>()
  private verifyContainersCreated = 0
  private verifyAttemptsServed = 0
  private verifyAttemptsReused = 0
  private verifyContainersRemoved = 0

  constructor(opts: RunContainerPoolOptions) {
    this.opts = opts
    liveRunContainerPools.add(new WeakRef(this))
  }

  get stats(): RunContainerPoolStats {
    return {
      activeRuns: this.runSlots.size, verifyContainersCreated: this.verifyContainersCreated,
      verifyAttemptsServed: this.verifyAttemptsServed, verifyAttemptsReused: this.verifyAttemptsReused,
      verifyContainersRemoved: this.verifyContainersRemoved,
    }
  }

  ownsContainer(name: string): boolean {
    for (const slot of this.runSlots.values()) if (slot.containerName === name) return true
    return false
  }

  private async destroySlotResources(slot: RunVerifySlot): Promise<void> {
    if (slot.destroyed) return
    slot.destroyed = true
    this.opts.untrackContainer(slot.containerName)
    slot.mux?.kill()
    await this.opts.docker(['container', 'rm', '--force', slot.containerName], AbortSignal.timeout(5_000)).catch(() => undefined)
    this.verifyContainersRemoved += 1
    this.opts.disposeVerifyRootDir(slot.verifyRootHostDir)
    this.opts.disposeIpcDir(slot.ipcDir)
  }

  private retireSlot(slot: RunVerifySlot, force = false): Promise<void> {
    slot.retired = true
    if (this.runSlots.get(slot.key) === slot) this.runSlots.delete(slot.key)
    return !force && slot.activeAttempts > 0 ? Promise.resolve() : this.destroySlotResources(slot)
  }

  private evictExcessIdleRuns(): void {
    if (this.runSlots.size <= this.opts.maxRuns) return
    for (const candidate of [...this.runSlots.values()]) {
      if (this.runSlots.size <= this.opts.maxRuns) break
      // An unsettled slot (docker create/start in flight) is never an idle victim.
      if (candidate.activeAttempts === 0 && candidate.ready) void this.retireSlot(candidate)
    }
  }

  private createSlot(key: string, runKey: string, options?: RunVerifyResourceOptions): RunVerifySlot {
    while (this.runSlots.size >= this.opts.maxRuns) {
      const idle = [...this.runSlots.values()].find(s => s.activeAttempts === 0 && s.ready)
      if (!idle) break
      void this.retireSlot(idle)
    }
    const containerName = 'kovo-' + randomUUID()
    const verifyRootHostDir = this.opts.allocateVerifyRootDir(runKey)
    let ipcDir: string
    try { ipcDir = this.opts.allocateIpcDir() } catch (error) { this.opts.disposeVerifyRootDir(verifyRootHostDir); throw error }
    const slot: RunVerifySlot = {
      key, runKey, containerName, verifyRootHostDir, ipcDir,
      readyPromise: Promise.resolve(), ready: false, retired: false, destroyed: false, activeAttempts: 0, attemptsServed: 0,
    }
    this.runSlots.set(key, slot)
    this.opts.trackContainer(containerName)
    // Only resource limits shape the shared container: a per-attempt `rpcMountDir` must never be baked in.
    const resources: RunVerifyResourceOptions = { memoryMb: options?.memoryMb, cpus: options?.cpus, pidsLimit: options?.pidsLimit, tmpfsMb: options?.tmpfsMb }
    // A slot retired mid-init (evictRun/closeAll) may have run `rm --force` before the container existed: remove it again.
    const failIfRetired = async (): Promise<void> => {
      if (!slot.retired && !slot.destroyed) return
      slot.mux?.kill()
      const rmArgs = ['container', 'rm', '--force', containerName]
      await this.opts.docker(rmArgs, AbortSignal.timeout(5_000)).catch(() => undefined)
      throw new Error('Per-run verify slot was retired during container init.')
    }
    slot.readyPromise = (async () => {
      await this.opts.docker(this.opts.buildVerifyCreateArgs({ name: containerName, runKey, verifyRootHostDir, ipcDir, options: resources }), AbortSignal.timeout(15_000))
      this.verifyContainersCreated += 1
      await failIfRetired()
      // `container start --attach --interactive` runs `bridge.ts --session` on stdio; the bridge exiting
      // (crash/OOM/kill) retires the slot so the next attempt gets a fresh container or a cold fallback.
      slot.mux = new VerifyBridgeMux(this.opts.spawnAttached(containerName), {
        onExit: () => { void this.retireSlot(slot, true) },
        onAbandon: () => { void this.retireSlot(slot) },
      })
      await slot.mux.ready(AbortSignal.timeout(15_000))
      await failIfRetired()
      slot.ready = true
    })().catch(async err => { await this.retireSlot(slot, true); throw err })
    return slot
  }

  async acquireVerifyAttempt(input: { runKey: string; rpcMountDir: string; signal: AbortSignal; options?: RunVerifyResourceOptions }): Promise<RunVerifyAttemptLease | null> {
    const cleanRunKey = input.runKey.trim()
    if (!cleanRunKey) return null
    input.signal.throwIfAborted()
    const o = input.options
    const key = `${cleanRunKey}\0${o?.memoryMb ?? ''}:${o?.cpus ?? ''}:${o?.pidsLimit ?? ''}:${o?.tmpfsMb ?? ''}`
    let slot = this.runSlots.get(key)
    if (slot && !slot.retired) { this.runSlots.delete(key); this.runSlots.set(key, slot) }
    else slot = this.createSlot(key, cleanRunKey, o)

    try { await slot.readyPromise } catch { return null }
    input.signal.throwIfAborted()
    if (slot.retired || !slot.ready) return null

    slot.activeAttempts += 1
    const attemptId = randomBytes(8).toString('hex')
    const hostAttemptDir = join(slot.verifyRootHostDir, attemptId)
    let releaseBridge: () => Promise<void>
    try { releaseBridge = await bridgeAttemptRpcDir(input.rpcMountDir, hostAttemptDir) }
    catch (error) {
      slot.activeAttempts = Math.max(0, slot.activeAttempts - 1)
      if (slot.retired && slot.activeAttempts === 0) void this.destroySlotResources(slot)
      throw error
    }

    const reusedContainer = slot.attemptsServed > 0
    slot.attemptsServed += 1; this.verifyAttemptsServed += 1
    if (reusedContainer) this.verifyAttemptsReused += 1

    const base = `${VERIFY_ROOT_CONTAINER_DIR}/rpc/${attemptId}`
    const containerSocketPath = `${base}/${VERIFY_RPC_SOCKET_NAME}`
    const containerTokenFile = `${base}/${VERIFY_RPC_TOKEN_NAME}`
    const containerContextFile = `${base}/${VERIFY_RPC_CONTEXT_NAME}`
    let releasePromise: Promise<void> | undefined
    const activeSlot = slot
    return {
      runKey: cleanRunKey, containerName: activeSlot.containerName, attemptId, hostAttemptDir,
      containerSocketPath, containerTokenFile, containerContextFile, reusedContainer, ipcDir: activeSlot.ipcDir,
      spawnBridge: () => {
        if (!activeSlot.mux || activeSlot.retired) throw new Error('Per-run verify container is unavailable.')
        return activeSlot.mux.open()
      },
      release: () => (releasePromise ??= (async () => {
        await releaseBridge()
        activeSlot.activeAttempts = Math.max(0, activeSlot.activeAttempts - 1)
        if (activeSlot.retired && activeSlot.activeAttempts === 0) await this.destroySlotResources(activeSlot)
        else this.evictExcessIdleRuns()
      })()),
    }
  }

  async evictContainer(containerName: string): Promise<void> {
    for (const slot of [...this.runSlots.values()]) if (slot.containerName === containerName) await this.retireSlot(slot, true)
  }

  async evictRun(runId: string): Promise<void> {
    const normalized = runId.trim()
    if (!normalized) return
    await Promise.all([...this.runSlots.values()].filter(s => s.runKey === normalized).map(s => this.retireSlot(s, true)))
  }

  handleRunDisposed(runId: string): void { void this.evictRun(runId); this.opts.onRunDisposed?.(runId) }

  async closeAll(): Promise<void> {
    const slots = [...this.runSlots.values()]
    this.runSlots.clear()
    await Promise.all(slots.map(slot => this.retireSlot(slot, true)))
  }
}

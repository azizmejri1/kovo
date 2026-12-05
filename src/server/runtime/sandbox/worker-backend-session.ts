/**
 * Worker sessions (Council 15 split of `worker-backend.ts`): long-lived `--session` containers acquired from the
 * per-run verify pool, the run's warm pool, or a cold create, driven over a bounded NDJSON stdio channel.
 */
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { ptcExecRequestSchema, ptcExecResultSchema, readPtcClientSource } from '../tools/ptc-rpc.ts'
import { readArchivedIpcRef, readMountedIpcRef } from './worker-ipc.ts'
import { readVerifyContextRunId, type RunVerifyAttemptLease } from './run-container-pool.ts'
import type { WorkerSession } from './worker-backend.ts'
import {
  allocatePtcHostDir,
  allocateSessionIpcDir,
  disposePtcHostDir,
  formatWorkerFailure,
} from './worker-backend-docker.ts'
import { WorkerBackendCore } from './worker-backend-exec.ts'
import type { WarmWorkerPoolCore } from './worker-backend-helpers.ts'
import {
  BoundedLineDecoder,
  astVerifyRequestSchema,
  astVerifyResultSchema,
  callGraphRequestSchema,
  callGraphResultSchema,
  maxDockerStderrBytes,
  normalizeReposDirKey,
  offlineScriptRequestSchema,
  offlineScriptResultSchema,
  outputNameSchema,
  pathSchema,
  resultSchema,
  sastScanRequestSchema,
  sastScanResultSchema,
  verifyScriptRequestSchema,
  verifyScriptResultSchema,
  type DockerRunner,
  type RunRepoSnapshotLease,
  type WarmPoolSlot,
  type WorkerHost,
  type WorkerSessionOptions,
} from './worker-backend-types.ts'

/**
 * Warm-recycle scratch contract: the bridge wipes every `/tmp` entry in-band on `shutdown{resetScratch}`
 * (never `/repos`, `/kovo-rpc` or `/kovo-ipc`) and `container stop` discards the tmpfs. It is never run
 * via `docker exec` (`EXEC: "0"` socket proxies answer 403). Bound on the in-band reply; a silent older
 * bridge still gets its tmpfs discarded by `stop`.
 */
const IN_BAND_RESET_TIMEOUT_MS = 1_500

/**
 * Warm-recycle scratch reset over the already-attached NDJSON stdio. Resolves `false` (container is
 * discarded) when the bridge reports failure or exits without replying.
 */
function requestInBandScratchReset(
  cli: ChildProcess,
  pending: Map<
    string,
    { resolve: (value: Record<string, unknown>) => void; reject: (err: Error) => void }
  >,
): Promise<boolean> {
  return new Promise<boolean>(resolve => {
    const id = `shutdown-${randomUUID()}`
    const settle = (ok: boolean) => {
      clearTimeout(timer)
      pending.delete(id)
      resolve(ok)
    }
    const timer = setTimeout(() => settle(true), IN_BAND_RESET_TIMEOUT_MS)
    pending.set(id, { resolve: () => settle(true), reject: () => settle(false) })
    try {
      if (!cli.stdin || cli.stdin.writableEnded || cli.stdin.destroyed) return settle(false)
      cli.stdin.write(JSON.stringify({ id, op: 'shutdown', resetScratch: true }) + '\n')
    } catch {
      settle(false)
    }
  })
}

/** Interactive session layer over the container core; `LinuxWorkerBackend` adds the host reaping policy. */
export abstract class WorkerSessionBackend extends WorkerBackendCore {
  async openSession(
    assignmentId: string,
    signal: AbortSignal,
    options?: WorkerSessionOptions,
  ): Promise<WorkerSession> {
    signal.throwIfAborted()
    await this.host.ensureWorkerImageAvailable(this.image, this.docker, signal)
    await this.reclaimInactive()
    signal.throwIfAborted()
    const releaseVerify = options?.rpcMountDir
      ? await this.verifySemaphore.acquire(signal)
      : undefined
    const verifyRunKey =
      options?.rpcMountDir && !options.reposDir && this.host.warmWorkersEnabled()
        ? (this.resolveRunKeyForOptions(options) ?? readVerifyContextRunId(options.rpcMountDir))
        : undefined
    let verifyLease: RunVerifyAttemptLease | null = null
    if (verifyRunKey && options?.rpcMountDir) {
      try {
        verifyLease = await this.runVerifyPool.acquireVerifyAttempt({
          runKey: verifyRunKey,
          rpcMountDir: options.rpcMountDir,
          signal,
          options,
        })
      } catch (err) {
        releaseVerify?.()
        throw err
      }
    }
    // Warm work-pool lookup: strictly scoped to caller's explicit `warmPoolPolicy` or `runId`
    // (never mutable backend-global state) so concurrent runs never steal each other's containers.
    const requestedPolicy = options?.warmPoolPolicy?.trim()
    const effectiveRunKey = this.resolveRunKeyForOptions(options)
    let candidateSlot: WarmPoolSlot | undefined
    if (!verifyLease && requestedPolicy) {
      const exactSlot = this.warmPools.get(requestedPolicy)
      if (
        exactSlot &&
        !exactSlot.retired &&
        Boolean(effectiveRunKey) &&
        exactSlot.runKey === effectiveRunKey
      ) {
        candidateSlot = exactSlot
      }
    } else if (!verifyLease && effectiveRunKey) {
      const defaultPolicy = this.defaultWarmPolicy()
      for (const slot of this.warmPools.values()) {
        if (!slot.retired && slot.runKey === effectiveRunKey && slot.policy !== defaultPolicy) {
          candidateSlot = slot
          break
        }
      }
    }
    const activeSlot =
      candidateSlot &&
      !candidateSlot.retired &&
      Boolean(effectiveRunKey) &&
      candidateSlot.runKey === effectiveRunKey
        ? candidateSlot
        : undefined
    let heldSlot: WarmPoolSlot | undefined
    let releasedSlot = false
    const releaseSlot = () => {
      if (releasedSlot) return
      releasedSlot = true
      const slot = heldSlot
      heldSlot = undefined
      if (slot) this.releaseWarmSlot(slot)
    }
    if (activeSlot) {
      this.touchWarmSlot(activeSlot)
      this.acquireWarmSlot(activeSlot)
      heldSlot = activeSlot
    }
    const activePool = activeSlot?.pool
    const warmRepos = activeSlot?.preparedRepos
    const matchesWarmRepos = Boolean(
      activeSlot &&
      activePool &&
      !options?.rpcMountDir &&
      warmRepos &&
      effectiveRunKey &&
      activeSlot.runKey === effectiveRunKey &&
      warmRepos.runKey === effectiveRunKey &&
      options?.reposDir &&
      normalizeReposDirKey(options.reposDir) === warmRepos.sourceDir,
    )
    let heldWarmRepos: RunRepoSnapshotLease | undefined
    let releasedWarmRepos = false
    const releaseWarmRepos = () => {
      if (releasedWarmRepos) return
      releasedWarmRepos = true
      const lease = heldWarmRepos
      heldWarmRepos = undefined
      this.releaseRunRepoSnapshotLease(lease)
    }
    const takeOptions =
      matchesWarmRepos && warmRepos
        ? { ...options, reposDir: warmRepos.prepared.mountDir }
        : options
    if (matchesWarmRepos && warmRepos) {
      warmRepos.activeLeases += 1
      heldWarmRepos = warmRepos
    }
    let warm: string | null = null
    try {
      warm =
        !verifyLease && activePool && !options?.rpcMountDir
          ? await activePool.take(signal, takeOptions)
          : null
    } catch (error) {
      releaseWarmRepos()
      releaseSlot()
      throw error
    }
    if (warm === null) {
      releaseWarmRepos()
      releaseSlot()
    }
    let pooled = warm !== null
    let name = verifyLease?.containerName ?? warm ?? 'kovo-' + randomUUID()
    this.sessionsServed += 1
    if (pooled && activePool) this.pooled.set(name, activePool)
    else if (!verifyLease) this.coldSessionCreates += 1
    if (!verifyLease) {
      this.activeContainers.add(name)
      this.host.trackLiveContainer(name)
    }
    let repoAcquisition: { mountDir: string; release: () => void } | null = null
    let coldPtcHostDir: string | undefined
    let coldIpcDir: string | undefined
    let sessionPtcHostDir: string | undefined = pooled ? activePool?.ptcHostDirFor(name) : undefined
    const cleanupRepos = () => {
      const current = repoAcquisition
      repoAcquisition = null
      current?.release()
      disposePtcHostDir(this.host, coldPtcHostDir)
      disposePtcHostDir(this.host, coldIpcDir)
      coldPtcHostDir = undefined
      coldIpcDir = undefined
    }
    const createColdSessionContainer = async (targetName: string) => {
      repoAcquisition = this.acquireReposForCall(options, `sess-${randomUUID()}`)
      const effectiveOptions = repoAcquisition
        ? { ...options, reposDir: repoAcquisition.mountDir }
        : options
      coldPtcHostDir = !options?.rpcMountDir
        ? allocatePtcHostDir(this.host, `ptc-${randomUUID()}`)
        : undefined
      sessionPtcHostDir = coldPtcHostDir
      coldIpcDir = allocateSessionIpcDir(this.host, 'sess-ipc')
      await this.docker(
        this.containerCreateArgs(
          targetName,
          assignmentId,
          ['--session'],
          effectiveOptions,
          coldIpcDir,
          coldPtcHostDir,
        ),
        AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
      )
    }
    if (!pooled && !verifyLease) {
      try {
        await createColdSessionContainer(name)
      } catch (error) {
        await this.removeContainer(name)
        cleanupRepos()
        releaseWarmRepos()
        releaseSlot()
        releaseVerify?.()
        this.activeContainers.delete(name)
        this.host.liveContainers.delete(name)
        throw error
      }
    }

    let cli: ChildProcess
    try {
      cli = verifyLease ? verifyLease.spawnBridge() : this.spawnSession(name)
    } catch (error) {
      const failedVerify = verifyLease
      verifyLease = null
      if (failedVerify) {
        await failedVerify.release().catch(() => undefined)
        await this.runVerifyPool.evictContainer(name)
      } else {
        await this.removeContainer(name)
        cleanupRepos()
        releaseWarmRepos()
        releaseSlot()
        this.activeContainers.delete(name)
        this.host.liveContainers.delete(name)
      }
      if (!pooled && !failedVerify) {
        releaseVerify?.()
        throw error
      }
      pooled = false
      name = 'kovo-' + randomUUID()
      this.coldSessionCreates += 1
      this.activeContainers.add(name)
      this.host.trackLiveContainer(name)
      try {
        await createColdSessionContainer(name)
        cli = this.spawnSession(name)
      } catch (coldError) {
        await this.removeContainer(name)
        cleanupRepos()
        releaseVerify?.()
        this.activeContainers.delete(name)
        this.host.liveContainers.delete(name)
        throw coldError
      }
    }
    return new WorkerSessionChannel({
      cli,
      name,
      pooled,
      activePool,
      activeSlot,
      verifyLease,
      signal,
      coldIpcDir: () => coldIpcDir,
      ptcHostDir: () => sessionPtcHostDir,
      cleanupRepos,
      releaseWarmRepos,
      releaseSlot,
      releaseVerify,
      host: this.host,
      docker: this.docker,
      activeContainers: this.activeContainers,
      pooledContainers: this.pooled,
      removeContainer: containerName => this.removeContainer(containerName),
      isCurrentSlot: slot => this.warmPools.get(slot.policy) === slot,
    }).session()
  }
}

type SessionWaiter = {
  resolve: (value: Record<string, unknown>) => void
  reject: (err: Error) => void
}
type SessionMessage = { id?: string; ok?: boolean; error?: string } & Record<string, unknown>

/** An acquired session container (verify lease, warm pooled, or cold) plus its teardown hooks. */
interface SessionChannelInput {
  cli: ChildProcess
  name: string
  pooled: boolean
  activePool: WarmWorkerPoolCore | undefined
  activeSlot: WarmPoolSlot | undefined
  verifyLease: RunVerifyAttemptLease | null
  signal: AbortSignal
  /** Read lazily: the cold-session dirs are cleared once the session releases its repos/dirs. */
  coldIpcDir(): string | undefined
  ptcHostDir(): string | undefined
  cleanupRepos(): void
  releaseWarmRepos(): void
  releaseSlot(): void
  releaseVerify: (() => void) | undefined
  host: WorkerHost
  docker: DockerRunner
  activeContainers: Set<string>
  pooledContainers: Map<string, WarmWorkerPoolCore>
  removeContainer(name: string): Promise<void>
  /** True while `slot` is still the backend's live slot for its policy (a retired slot never recycles). */
  isCurrentSlot(slot: WarmPoolSlot): boolean
}

/**
 * NDJSON request/response channel over an attached session container's stdio: serialized requests with
 * per-op timeouts, bounded stdout decoding, `/kovo-ipc` spill hydration, and idempotent teardown that either
 * recycles a pooled container (in-band scratch reset + stop) or removes it.
 */
class WorkerSessionChannel {
  private readonly s: SessionChannelInput
  private readonly sessionStderr: Buffer[] = []
  private sessionStderrBytes = 0
  private readonly pending = new Map<string, SessionWaiter>()
  private closed = false
  private closing: Promise<void> | undefined
  private exited = false
  private resolveExit: (() => void) | undefined
  private readonly exitPromise: Promise<void>
  // Set while a pooled container is being handed back: the child `close` handler must not
  // remove a container the pool is about to reuse.
  private preserveOnExit = false
  private readonly decoder = new BoundedLineDecoder()
  private chain: Promise<unknown> = Promise.resolve()
  private readonly onAbort = () => {
    void this.close()
  }

  constructor(input: SessionChannelInput) {
    this.s = input
    const { cli, signal } = input
    cli.stderr?.on('data', (chunk: Buffer) => {
      if (this.sessionStderrBytes >= maxDockerStderrBytes) return
      const remaining = maxDockerStderrBytes - this.sessionStderrBytes
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
      this.sessionStderr.push(slice)
      this.sessionStderrBytes += slice.length
    })
    cli.stdin?.on('error', () => {
      /* Ignore EPIPE or write-after-end during shutdown. */
    })
    this.exitPromise = new Promise<void>(resolve => {
      this.resolveExit = resolve
    })
    cli.stdout?.on('data', (chunk: Buffer) => {
      let lines: string[]
      try {
        lines = this.decoder.push(chunk)
      } catch (err) {
        // Flood / oversized line: terminate the session rather than buffering unbounded output.
        this.failAll(err instanceof Error ? err : new Error(String(err)))
        void this.close()
        return
      }
      for (const line of lines) this.handleLine(line)
    })
    cli.once('close', code => {
      this.closed = true
      this.exited = true
      this.resolveExit?.()
      this.failAll(
        new Error(
          formatWorkerFailure(Buffer.concat(this.sessionStderr).toString('utf8'), code).replace(
            /^The isolated worker failed/,
            'Isolated worker session exited unexpectedly',
          ),
        ),
      )
      if (input.verifyLease) {
        void input.verifyLease.release().finally(() => input.releaseVerify?.())
        return
      }
      input.activeContainers.delete(input.name)
      if (!this.preserveOnExit) {
        input.host.liveContainers.delete(input.name)
        void input.removeContainer(input.name).finally(() => this.releaseAll())
      }
    })
    cli.once('error', error => {
      this.closed = true
      this.exited = true
      this.resolveExit?.()
      this.failAll(error)
      if (input.verifyLease) {
        void input.verifyLease.release().finally(() => input.releaseVerify?.())
        return
      }
      this.preserveOnExit = false
      input.activeContainers.delete(input.name)
      input.host.liveContainers.delete(input.name)
      void input.removeContainer(input.name).finally(() => this.releaseAll())
    })
    signal.addEventListener('abort', this.onAbort, { once: true })
    if (signal.aborted) void this.close()
  }

  private releaseAll(): void {
    this.s.cleanupRepos()
    this.s.releaseWarmRepos()
    this.s.releaseSlot()
    this.s.releaseVerify?.()
  }

  private failAll(err: Error): void {
    for (const [, waiter] of this.pending) waiter.reject(err)
    this.pending.clear()
  }

  private settleLine(msg: SessionMessage, waiter: SessionWaiter): void {
    if (!msg.resultRef) {
      this.pending.delete(msg.id!)
      if (msg.ok) waiter.resolve(msg)
      else waiter.reject(new Error(msg.error ?? 'Worker session operation failed.'))
      return
    }
    // Oversized payload: read the /kovo-ipc spill from the host mount, validate size + sha256, then settle.
    const { verifyLease, pooled, activePool, name } = this.s
    const ipcDir =
      verifyLease?.ipcDir ?? (pooled ? activePool?.ipcHostDirFor(name) : this.s.coldIpcDir())
    void (
      ipcDir
        ? Promise.resolve().then(() => readMountedIpcRef(ipcDir, msg.resultRef))
        : readArchivedIpcRef(name, msg.resultRef, AbortSignal.timeout(30_000), this.s.docker)
    ).then(
      hydrated => {
        this.pending.delete(msg.id!)
        if (hydrated.ok === false)
          waiter.reject(
            new Error(
              typeof hydrated.error === 'string'
                ? hydrated.error
                : 'Worker session operation failed.',
            ),
          )
        else waiter.resolve({ ...hydrated, id: msg.id, ok: true })
      },
      error => {
        this.pending.delete(msg.id!)
        waiter.reject(error instanceof Error ? error : new Error(String(error)))
        // A broken pointer indicates a tampered/truncated worker response: end the session.
        this.failAll(new Error('Worker result pointer could not be verified.'))
        void this.close()
      },
    )
  }

  private handleLine(line: string): void {
    const trimmed = line.trim()
    if (!trimmed) return
    try {
      const msg = JSON.parse(trimmed) as SessionMessage
      const waiter = msg.id ? this.pending.get(msg.id) : undefined
      if (!waiter) return
      this.settleLine(msg, waiter)
    } catch {
      // Ignore malformed noise
    }
  }

  close(): Promise<void> {
    if (this.closing) return this.closing
    this.closing = this.closeOnce()
    return this.closing
  }

  private async closeOnce(): Promise<void> {
    this.closed = true
    const { cli, name, verifyLease, activePool, activeSlot } = this.s
    if (verifyLease) {
      try {
        if (cli.stdin && !cli.stdin.writableEnded && !cli.stdin.destroyed)
          cli.stdin.end(JSON.stringify({ id: 'shutdown', op: 'shutdown' }) + '\n')
      } catch {
        /* ignore */
      }
      try {
        cli.kill()
      } catch {
        /* ignore */
      }
      this.failAll(new Error('Isolated worker session closed.'))
      cli.stdout?.removeAllListeners('data')
      await verifyLease.release().finally(() => this.s.releaseVerify?.())
      return
    }
    const reusable =
      this.s.pooled &&
      activePool?.enabled === true &&
      activeSlot !== undefined &&
      !activeSlot.retired &&
      this.s.isCurrentSlot(activeSlot) &&
      this.pending.size === 0 &&
      !this.exited
    let recycled = false
    if (reusable) {
      // 1) In-band `shutdown{resetScratch}` over the attached stdio (zero `docker exec`); 2) stop the
      // container, which also discards the /tmp tmpfs; the pool verifies the state before reuse.
      this.preserveOnExit = true
      const reset = await requestInBandScratchReset(cli, this.pending)
      if (reset) {
        try {
          await this.s.docker(
            ['container', 'stop', '--time', '1', name],
            AbortSignal.timeout(10_000),
          )
        } catch {
          /* fall through: release() verifies the state and removes a live container */
        }
        let timer: NodeJS.Timeout | undefined
        await Promise.race([
          this.exitPromise,
          new Promise<void>(resolve => {
            timer = setTimeout(resolve, 2_000)
            timer.unref?.()
          }),
        ])
        if (timer) clearTimeout(timer)
        recycled = true
      }
    }
    try {
      if (cli.stdin && !cli.stdin.writableEnded && !cli.stdin.destroyed) {
        cli.stdin.end(JSON.stringify({ id: 'shutdown', op: 'shutdown' }) + '\n')
      }
    } catch {
      /* ignore */
    }
    try {
      cli.kill()
    } catch {
      /* ignore */
    }
    this.failAll(new Error('Isolated worker session closed.'))
    cli.stdout?.removeAllListeners('data')
    if (recycled && activePool) {
      const kept = await activePool.release(name)
      if (kept) {
        this.s.pooledContainers.delete(name)
        this.s.activeContainers.delete(name)
        this.s.releaseWarmRepos()
        this.s.releaseSlot()
        // release() re-tracks the container as live: the pool (not this session) owns it now.
        return
      }
    }
    this.preserveOnExit = false
    await this.s.removeContainer(name)
    this.releaseAll()
    this.s.pooledContainers.delete(name)
    this.s.activeContainers.delete(name)
    this.s.host.liveContainers.delete(name)
  }

  private request(
    payload: Record<string, unknown>,
    opSignal: AbortSignal,
    timeoutMs = 70_000,
  ): Promise<Record<string, unknown>> {
    const cli = this.s.cli
    const run = () =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        if (this.closed || !cli.stdin || cli.stdin.writableEnded || cli.stdin.destroyed) {
          return reject(new Error('Worker session is closed.'))
        }
        if (opSignal.aborted)
          return reject(opSignal.reason instanceof Error ? opSignal.reason : new Error('Aborted'))
        const id = randomUUID()
        const timer = setTimeout(() => {
          this.pending.delete(id)
          void this.close()
          reject(new Error('Worker session operation timed out.'))
        }, timeoutMs)
        const abortHandler = () => {
          clearTimeout(timer)
          this.pending.delete(id)
          void this.close()
          reject(opSignal.reason instanceof Error ? opSignal.reason : new Error('Aborted'))
        }
        opSignal.addEventListener('abort', abortHandler, { once: true })
        this.pending.set(id, {
          resolve: value => {
            clearTimeout(timer)
            opSignal.removeEventListener('abort', abortHandler)
            resolve(value)
          },
          reject: err => {
            clearTimeout(timer)
            opSignal.removeEventListener('abort', abortHandler)
            reject(err)
          },
        })
        cli.stdin.write(JSON.stringify({ ...payload, id }) + '\n')
      })
    const next = this.chain.then(run, run)
    this.chain = next.catch(() => undefined)
    return next
  }

  /** The public `WorkerSession` surface over this channel. */
  session(): WorkerSession {
    const { signal, verifyLease, host } = this.s
    const onAbort = this.onAbort
    const close = () => this.close()
    const request = (payload: Record<string, unknown>, opSignal: AbortSignal, timeoutMs?: number) =>
      this.request(payload, opSignal, timeoutMs)
    const ptcHostDir = () => this.s.ptcHostDir()
    return {
      get ptcHostDir() {
        return ptcHostDir()
      },
      async stage(fileName, content, opSignal) {
        const clean = pathSchema.parse(fileName)
        const res = await request({ op: 'stage', name: clean, content }, opSignal, 15_000)
        return String(res.path ?? '/evidence/' + clean)
      },
      async exec(command: string, outputs, opSignal, timeoutMs = 60_000) {
        const validOutputs = z.array(outputNameSchema).max(16).parse(outputs)
        const res = await request(
          { op: 'exec', command: command.slice(0, 16 * 1024), outputs: validOutputs, timeoutMs },
          opSignal,
          timeoutMs + 10_000,
        )
        return resultSchema.parse(res.result)
      },
      async analyze(tool, args, opSignal) {
        const res = await request({ op: 'analyze', tool, args }, opSignal, 30_000)
        return (res.result as Record<string, unknown>) ?? {}
      },
      async sast(rawReq, opSignal) {
        const parsed = sastScanRequestSchema.parse(rawReq)
        const timeoutMs = (parsed.timeoutMs ?? 60_000) + 15_000
        const res = await request({ op: 'sast', ...parsed }, opSignal, timeoutMs)
        return sastScanResultSchema.parse(res.result)
      },
      async runScript(rawReq, opSignal) {
        const parsed = offlineScriptRequestSchema.parse(rawReq)
        const timeoutMs = (parsed.timeoutMs ?? 30_000) + 10_000
        const res = await request({ op: 'script', ...parsed }, opSignal, timeoutMs)
        return offlineScriptResultSchema.parse(res.result)
      },
      async verifyScript(rawReq, opSignal) {
        const parsed = verifyScriptRequestSchema.parse(rawReq)
        const preparedCode = host.prepareVerifyScript(parsed.code, parsed.runtime, parsed.title)
        const timeoutMs = (parsed.timeoutMs ?? 90_000) + 15_000
        const rpcPaths = verifyLease
          ? {
              rpcSocket: verifyLease.containerSocketPath,
              rpcTokenFile: verifyLease.containerTokenFile,
              rpcContextFile: verifyLease.containerContextFile,
            }
          : {}
        const res = await request(
          {
            op: 'verify',
            runtime: parsed.runtime,
            code: preparedCode,
            nonce: parsed.nonce,
            ...(parsed.timeoutMs !== undefined ? { timeoutMs: parsed.timeoutMs } : {}),
            ...rpcPaths,
            sdkFiles: host.readVerifySdkFiles(),
          },
          opSignal,
          timeoutMs,
        )
        return verifyScriptResultSchema.parse(res.result)
      },
      async ptcExec(rawReq, opSignal) {
        const parsed = ptcExecRequestSchema.parse(rawReq)
        const res = await request(
          {
            op: 'ptc',
            code: parsed.code,
            clientCode: readPtcClientSource(),
            ...(parsed.timeoutMs !== undefined ? { timeoutMs: parsed.timeoutMs } : {}),
            ...(parsed.maxOutputBytes !== undefined
              ? { maxOutputBytes: parsed.maxOutputBytes }
              : {}),
          },
          opSignal,
          (parsed.timeoutMs ?? 60_000) + 15_000,
        )
        return ptcExecResultSchema.parse(res.result)
      },
      async verifyStaticAst(rawReq, opSignal) {
        const parsed = astVerifyRequestSchema.parse(rawReq)
        const timeoutMs = (parsed.timeoutMs ?? 30_000) + 10_000
        const res = await request({ op: 'ast_verify', ...parsed }, opSignal, timeoutMs)
        return astVerifyResultSchema.parse(res.result)
      },
      async callGraph(rawReq, opSignal) {
        const parsed = callGraphRequestSchema.parse(rawReq)
        const timeoutMs = (parsed.timeoutMs ?? 45_000) + 15_000
        const res = await request({ op: 'call_graph', ...parsed }, opSignal, timeoutMs)
        return callGraphResultSchema.parse(res.result)
      },
      // `RunScope.use` / `await using` reaping: `[Symbol.asyncDispose]` is the same idempotent teardown as
      // `close()` (the inner `close` is memoized), so a leased session is reaped LIFO with the rest of the run.
      async close() {
        signal.removeEventListener('abort', onAbort)
        await close()
      },
      async [Symbol.asyncDispose]() {
        signal.removeEventListener('abort', onAbort)
        await close()
      },
    }
  }
}

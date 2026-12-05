/**
 * Worker backend core (Council 15 split of `worker-backend.ts`): per-backend container accounting, per-run
 * immutable `/repos` snapshot leases, per-policy warm-pool slots (bounded LRU across concurrent runs), and the
 * one-shot `run` / `verifyStaticAst` containers. Host policy (env, reaping, image identity, create args) is
 * injected through `WorkerHost`; `LinuxWorkerBackend` in `worker-backend.ts` is the public entry point.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, realpathSync } from 'node:fs'
import { readMountedIpcRef } from './worker-ipc.ts'
import { RunContainerPool, type RunContainerPoolStats } from './run-container-pool.ts'
import {
  DockerVerifySemaphore,
  allocateSessionIpcDir,
  allocateVerifyRootDir,
  clamp,
  cleanupSessionSubdir,
  disposePtcHostDir,
} from './worker-backend-docker.ts'
import type { WarmWorkerPoolCore } from './worker-backend-helpers.ts'
import {
  astVerifyRequestSchema,
  astVerifyResultSchema,
  jobSchema,
  normalizeReposDirKey,
  policyRunKey,
  resultSchema,
  type AstVerifyRequest,
  type AstVerifyResult,
  type DockerRunner,
  type RunRepoSnapshotLease,
  type WarmPoolSlot,
  type WorkerContainerStats,
  type WorkerHost,
  type WorkerJob,
  type WorkerResult,
  type WorkerSessionOptions,
} from './worker-backend-types.ts'

// kovo-cap: physical:WARM_POOL_OOM_GUARD — per-backend retained warm pools / run snapshots (idle containers + staged disk).
export const MAX_ACTIVE_WARM_POOLS = 16

export interface LinuxWorkerBackendInput {
  image?: string
  imageId?: string | null
  sourceHash?: string | null
  workspace?: { id: string; directory: string }
  runId?: string
  dockerRunner?: DockerRunner
  sessionSpawner?: (name: string) => ChildProcess
  /** Attached spawner for per-run verify containers (defaults to `sessionSpawner`). */
  verifyBridgeSpawner?: (containerName: string) => ChildProcess
  staleCreatedMs?: number
  foreignOwnerTtlMs?: number
  ownerPidNs?: string | null
  cell?: string
  isPidAlive?: (pid: number) => boolean
  readPidStartTime?: (pid: number) => string | null
  maxWarmPools?: number
  maxConcurrentVerifyContainers?: number
}

/** Container lifecycle core shared by `WorkerSessionBackend` and the public `LinuxWorkerBackend`. */
export abstract class WorkerBackendCore {
  protected readonly host: WorkerHost

  protected readonly instanceId = randomUUID()
  protected readonly image: string
  private readonly customDockerRunner: boolean
  private readonly explicitImageId: string | null | undefined
  private readonly explicitSourceHash: string | null | undefined
  get workerImage(): string {
    return this.image
  }
  get workerImageId(): string | null {
    return this.explicitImageId !== undefined
      ? this.explicitImageId
      : this.customDockerRunner
        ? null
        : this.host.inspectWorkerImageIdentity(this.image).imageId
  }
  get workerSourceHash(): string | null {
    return this.explicitSourceHash !== undefined
      ? this.explicitSourceHash
      : this.customDockerRunner
        ? null
        : this.host.inspectWorkerImageIdentity(this.image).sourceHash
  }
  protected readonly owner?: string
  private readonly runId?: string
  private readonly cell?: string
  protected readonly docker: DockerRunner
  protected readonly spawnSession: (name: string) => ChildProcess
  protected readonly warmPools = new Map<string, WarmPoolSlot>()
  private readonly runRepoSnapshots = new Map<string, RunRepoSnapshotLease>()
  protected readonly runVerifyPool: RunContainerPool
  protected readonly verifySemaphore: DockerVerifySemaphore
  private activeWarmPoolPolicy?: string
  private readonly maxWarmPools: number
  private desiredWarmCapacity?: number
  private retiredPoolStats = { created: 0, reused: 0, failures: 0 }
  protected readonly pooled = new Map<string, WarmWorkerPoolCore>()
  protected readonly activeContainers = new Set<string>()
  private readonly removals = new Map<string, Promise<void>>()
  protected sessionsServed = 0
  protected coldSessionCreates = 0
  get dockerVerifyHardwareCap(): number {
    return this.verifySemaphore.maxConcurrent
  }
  get verifySemaphoreStats() {
    return {
      maxConcurrent: this.verifySemaphore.maxConcurrent,
      activeCount: this.verifySemaphore.activeCount,
      queuedCount: this.verifySemaphore.queuedCount,
      peakActiveCount: this.verifySemaphore.peakActiveCount,
    }
  }

  constructor(input: LinuxWorkerBackendInput, host: WorkerHost) {
    this.host = host
    const {
      imageId,
      sourceHash,
      workspace,
      runId,
      dockerRunner,
      sessionSpawner,
      verifyBridgeSpawner,
      cell,
      maxWarmPools,
      maxConcurrentVerifyContainers,
    } = input
    this.verifySemaphore = new DockerVerifySemaphore(
      maxConcurrentVerifyContainers !== undefined
        ? Math.max(1, Math.floor(maxConcurrentVerifyContainers))
        : host.dockerVerifyHardwareCap(),
    )
    this.image = host.resolveWorkerImage(input.image)
    this.customDockerRunner = dockerRunner !== undefined
    this.explicitImageId = imageId !== undefined ? imageId?.trim() || null : undefined
    this.explicitSourceHash = sourceHash !== undefined ? sourceHash?.trim() || null : undefined
    this.runId = runId
    this.docker = dockerRunner ?? host.dockerCliRunner
    this.spawnSession =
      sessionSpawner ??
      (name =>
        spawn('docker', ['container', 'start', '--attach', '--interactive', name], {
          env: host.dockerEnv(),
          stdio: ['pipe', 'pipe', 'pipe'],
        }))
    const envMaxPools = Number(host.env.KOVO_MAX_WARM_POOLS)
    this.maxWarmPools = Math.round(
      clamp(
        maxWarmPools ?? (Number.isFinite(envMaxPools) && envMaxPools > 0 ? envMaxPools : undefined),
        MAX_ACTIVE_WARM_POOLS,
        1,
        64,
      ),
    )
    const cellId = cell ?? host.env.KOVO_CELL_ID
    this.cell = cellId && cellId.trim() ? cellId.trim() : undefined
    if (workspace) {
      this.owner = createHash('sha256')
        .update(workspace.id)
        .update('\0')
        .update(realpathSync(workspace.directory))
        .digest('hex')
    }
    this.runVerifyPool = new RunContainerPool({
      maxRuns: this.maxWarmPools,
      docker: this.docker,
      buildVerifyCreateArgs: ({ name, runKey, verifyRootHostDir, ipcDir, options: resOpts }) =>
        host.workerContainerCreateArgs({
          image: this.image,
          name,
          assignmentId: `verify-pool-${randomUUID()}`,
          extraArgs: ['--session'],
          runLabel: runKey,
          ...(this.owner ? { owner: this.owner } : {}),
          ...(this.cell ? { cell: this.cell } : {}),
          warm: true,
          ownerPid: process.pid,
          poolInstanceId: this.instanceId,
          options: resOpts,
          verifyRootHostDir,
          ipcDir,
        }),
      spawnAttached: verifyBridgeSpawner ?? this.spawnSession,
      allocateVerifyRootDir: () => allocateVerifyRootDir(host),
      disposeVerifyRootDir: dir => disposePtcHostDir(host, dir),
      allocateIpcDir: () => allocateSessionIpcDir(host, 'verify-ipc'),
      disposeIpcDir: dir => disposePtcHostDir(host, dir),
      trackContainer: name => host.trackLiveContainer(name),
      untrackContainer: name => {
        host.liveContainers.delete(name)
      },
      onRunDisposed: disposedRunId => {
        void this.evictRunWorkSlots(disposedRunId)
      },
    })
    this.installWarmPool(this.defaultWarmPolicy(), false)
  }

  private runSnapshotKey(runKey: string, sourceDir: string): string {
    return `${runKey}\0${sourceDir}`
  }

  protected resolveRunKeyForOptions(options?: WorkerSessionOptions): string | undefined {
    const explicitRunId = options?.runId?.trim()
    if (explicitRunId) return explicitRunId
    const requestedPolicy = options?.warmPoolPolicy?.trim()
    if (requestedPolicy) return policyRunKey(requestedPolicy)
    // R4-H-8: NEVER infer run identity from mutable backend-global `activeWarmPoolPolicy`.
    // When callers omit both `runId` and `warmPoolPolicy` (and this backend is not scoped to a
    // single immutable `this.runId`), return undefined so `acquireReposForCall` fails closed by
    // staging a private single-call snapshot instead of attaching to another run's lease.
    const backendRunId = this.runId?.trim()
    return backendRunId || undefined
  }

  private evictExcessIdleRunSnapshots(): void {
    const maxCached = Math.max(this.maxWarmPools, MAX_ACTIVE_WARM_POOLS)
    if (this.runRepoSnapshots.size < maxCached) return
    for (const candidate of [...this.runRepoSnapshots.values()]) {
      if (this.runRepoSnapshots.size < maxCached) break
      if (candidate.activeLeases > 0) continue
      this.retireRunRepoSnapshot(candidate)
    }
  }

  private acquireRunRepoSnapshot(
    runKey: string,
    reposDir: string,
    sessionPrefix: string,
  ): RunRepoSnapshotLease | null {
    const sourceDir = normalizeReposDirKey(reposDir)
    if (!sourceDir) return null
    const key = this.runSnapshotKey(runKey, sourceDir)
    const existing = this.runRepoSnapshots.get(key)
    if (existing && !existing.retired && existsSync(existing.prepared.mountDir)) {
      this.runRepoSnapshots.delete(key)
      this.runRepoSnapshots.set(key, existing)
      existing.activeLeases += 1
      return existing
    }
    if (existing) {
      this.retireRunRepoSnapshot(existing)
    }
    this.evictExcessIdleRunSnapshots()
    const prepared = this.host.prepareReposMount(reposDir, {
      sessionId: `${sessionPrefix}-${this.instanceId.slice(0, 8)}-${randomUUID().slice(0, 8)}`,
    })
    if (!prepared) return null
    const lease: RunRepoSnapshotLease = {
      key,
      runKey,
      sourceDir,
      prepared,
      activeLeases: 1,
      retired: false,
    }
    this.runRepoSnapshots.set(key, lease)
    return lease
  }

  private retireRunRepoSnapshot(lease?: RunRepoSnapshotLease | null): void {
    if (!lease) return
    if (this.runRepoSnapshots.get(lease.key) === lease) {
      this.runRepoSnapshots.delete(lease.key)
    }
    lease.retired = true
    if (lease.activeLeases === 0) {
      lease.prepared.cleanup()
    }
  }

  protected releaseRunRepoSnapshotLease(lease?: RunRepoSnapshotLease | null): void {
    if (!lease) return
    lease.activeLeases = Math.max(0, lease.activeLeases - 1)
    if (lease.retired && lease.activeLeases === 0) {
      lease.prepared.cleanup()
    } else if (lease.activeLeases === 0) {
      this.evictExcessIdleRunSnapshots()
    }
  }

  protected acquireReposForCall(
    options: WorkerSessionOptions | undefined,
    fallbackSessionId: string,
  ): { mountDir: string; release: () => void } | null {
    if (!options?.reposDir) return null
    const runKey = this.resolveRunKeyForOptions(options)
    if (runKey) {
      const lease = this.acquireRunRepoSnapshot(runKey, options.reposDir, 'runsnap')
      if (!lease) return null
      let released = false
      return {
        mountDir: lease.prepared.mountDir,
        release: () => {
          if (released) return
          released = true
          this.releaseRunRepoSnapshotLease(lease)
        },
      }
    }
    const prepared = this.host.prepareReposMount(options.reposDir, {
      sessionId: fallbackSessionId,
    })
    if (!prepared) return null
    let released = false
    return {
      mountDir: prepared.mountDir,
      release: () => {
        if (released) return
        released = true
        prepared.cleanup()
      },
    }
  }

  /** Pool key: an explicit cell, else the workspace. A bare test backend never prewarms. */
  private poolCell(): string | undefined {
    return this.cell ?? (this.owner ? `ws-${this.owner.slice(0, 12)}` : undefined)
  }

  protected defaultWarmPolicy(): string {
    const processSessionId: string = this.host.processSessionId
    return (
      this.runId ??
      (this.owner
        ? `workspace-${this.owner.slice(0, 12)}`
        : `adhoc-${processSessionId.slice(0, 8)}`)
    )
  }

  private currentWarmSlot(): WarmPoolSlot | undefined {
    if (!this.activeWarmPoolPolicy) return undefined
    return this.warmPools.get(this.activeWarmPoolPolicy)
  }

  protected touchWarmSlot(slot: WarmPoolSlot): void {
    if (this.warmPools.get(slot.policy) !== slot) return
    this.warmPools.delete(slot.policy)
    this.warmPools.set(slot.policy, slot)
  }

  protected acquireWarmSlot(slot: WarmPoolSlot): void {
    slot.activeSessions += 1
  }

  protected releaseWarmSlot(slot: WarmPoolSlot): void {
    slot.activeSessions = Math.max(0, slot.activeSessions - 1)
    if (slot.activeSessions === 0) {
      this.evictExcessIdlePools()
    }
  }

  private evictExcessIdlePools(): void {
    if (this.warmPools.size <= this.maxWarmPools) return
    for (const candidate of [...this.warmPools.values()]) {
      if (this.warmPools.size <= this.maxWarmPools) break
      if (candidate.activeSessions > 0 || candidate.pool.outstandingCount > 0) continue
      void this.retireSlot(candidate)
    }
  }

  private retireSlot(slot: WarmPoolSlot, awaitClose = false): Promise<void> {
    slot.retired = true
    if (this.warmPools.get(slot.policy) === slot) {
      this.warmPools.delete(slot.policy)
    }
    if (this.activeWarmPoolPolicy === slot.policy) {
      let lastPolicy: string | undefined
      for (const key of this.warmPools.keys()) lastPolicy = key
      this.activeWarmPoolPolicy = lastPolicy
    }
    for (const [containerName, ownerPool] of this.pooled) {
      if (ownerPool === slot.pool) this.pooled.delete(containerName)
    }
    const stats = slot.pool.stats
    this.retiredPoolStats.created += stats.created
    this.retiredPoolStats.reused += stats.reused
    this.retiredPoolStats.failures += stats.failures
    // Close removes idle containers; a session still holding one releases into a closed pool,
    // which discards instead of reusing. Never carry an old-generation container forward.
    const closing = slot.pool.close().catch(() => undefined)
    const repoLease = slot.preparedRepos
    slot.preparedRepos = undefined
    if (repoLease) {
      this.retireRunRepoSnapshot(repoLease)
      this.releaseRunRepoSnapshotLease(repoLease)
    }
    return awaitClose ? closing : Promise.resolve()
  }

  private installWarmPool(policy: string, warmNow = true, options?: { reposDir?: string }): void {
    const poolCell = this.poolCell()
    if (!poolCell || !this.host.warmWorkersEnabled()) return
    const nextReposSource = normalizeReposDirKey(options?.reposDir)
    const existing = this.warmPools.get(policy)
    if (
      existing &&
      !existing.retired &&
      existing.reposSource === nextReposSource &&
      existing.pool.state !== 'closed'
    ) {
      this.touchWarmSlot(existing)
      this.activeWarmPoolPolicy = policy
      if (warmNow && !existing.warmed) {
        existing.warmed = true
        void existing.pool.warm()
      }
      return
    }
    // Retire any unused lazy placeholder installed at construction time before the first run policy.
    const defaultPolicy = this.defaultWarmPolicy()
    const placeholder = this.warmPools.get(defaultPolicy)
    if (
      placeholder &&
      !placeholder.warmed &&
      placeholder.policy !== policy &&
      placeholder.pool.stats.created === 0 &&
      placeholder.activeSessions === 0
    ) {
      void this.retireSlot(placeholder)
    }
    // Retire any existing pool for the SAME run (e.g. reposDir/mount policy change), while
    // leaving every other concurrent run's pool intact. Never clobber a matching-policy slot
    // that still has concurrent workers mid-`openSession`.
    const runKey = policyRunKey(policy)
    for (const slot of [...this.warmPools.values()]) {
      if (
        slot.policy === policy &&
        slot.reposSource === nextReposSource &&
        !slot.retired &&
        slot.pool.state !== 'closed'
      ) {
        continue
      }
      if (slot.runKey === runKey || slot.policy === policy) {
        void this.retireSlot(slot)
      }
    }
    // Enforce bounded LRU across distinct runs so long-lived servers never leak idle pools,
    // NEVER evicting a slot that currently has concurrent workers mid-`openSession` or active
    // sessions; if all slots are active, excess pools are reclaimed as soon as sessions close.
    while (this.warmPools.size >= this.maxWarmPools) {
      let evictCandidate: WarmPoolSlot | undefined
      for (const candidate of this.warmPools.values()) {
        if (candidate.activeSessions === 0 && candidate.pool.outstandingCount === 0) {
          evictCandidate = candidate
          break
        }
      }
      if (!evictCandidate) break
      void this.retireSlot(evictCandidate)
    }
    let preparedRepos: RunRepoSnapshotLease | undefined
    let poolOptions: WorkerSessionOptions | undefined
    if (options?.reposDir) {
      const lease = this.acquireRunRepoSnapshot(runKey, options.reposDir, 'pool')
      if (lease) {
        preparedRepos = lease
        poolOptions = { reposDir: lease.prepared.mountDir }
      }
    }
    const pool = this.host.sharedWarmPool({
      cell: poolCell,
      image: this.image,
      dockerRunner: this.docker,
      runLabel: `${this.defaultWarmPolicy()}#${policy}`,
      ...(this.owner ? { owner: this.owner } : {}),
      ...(poolOptions ? { options: poolOptions, reposDirPreStaged: true } : {}),
      ...(this.desiredWarmCapacity !== undefined ? { capacity: this.desiredWarmCapacity } : {}),
    })
    const slot: WarmPoolSlot = {
      policy,
      runKey,
      pool,
      reposSource: nextReposSource,
      preparedRepos,
      warmed: warmNow,
      activeSessions: 0,
      retired: false,
    }
    this.warmPools.set(policy, slot)
    this.activeWarmPoolPolicy = policy
    // Kick the first create early; failure only disables the pool (cold path remains).
    if (warmNow) void pool.warm()
  }

  /**
   * Install a run's warm-pool policy: run identity + credential generation (`${runId}:${secretEpoch}`),
   * plus optional read-only `reposDir`. Concurrent runs retain isolated pools keyed by policy;
   * a rotation or repo-mount change within the same run retires only that run's prior pool.
   */
  setWarmPoolPolicy(policy: string, options?: { reposDir?: string }): void {
    const normalized = policy.trim()
    if (!normalized) return
    this.installWarmPool(normalized, true, options)
  }

  private async evictRunWorkSlots(runId: string): Promise<void> {
    const normalized = runId.trim()
    if (!normalized) return
    const targets = [...this.warmPools.values()].filter(
      slot => slot.runKey === normalized || slot.policy === normalized,
    )
    await Promise.all(targets.map(slot => this.retireSlot(slot, true)))
    for (const lease of [...this.runRepoSnapshots.values()]) {
      if (lease.runKey === normalized) this.retireRunRepoSnapshot(lease)
    }
  }

  /** Evict and close all warm-pool containers, verify pool containers, and per-run repo snapshots owned by `runId`. */
  async evictRunWarmPool(runId: string): Promise<void> {
    await Promise.all([this.evictRunWorkSlots(runId), this.runVerifyPool.evictRun(runId)])
  }

  /** Shutdown seam: remove idle work/verify containers and staged per-run repo snapshots across all run pools. */
  async closeWarmPool(): Promise<void> {
    const slots = [...this.warmPools.values()]
    this.activeWarmPoolPolicy = undefined
    await Promise.all([
      ...slots.map(slot => this.retireSlot(slot, true)),
      this.runVerifyPool.closeAll(),
    ])
    for (const lease of [...this.runRepoSnapshots.values()]) this.retireRunRepoSnapshot(lease)
  }

  /** Close all warm pools and retire all cached per-run repo snapshots. */
  async close(): Promise<void> {
    await this.closeWarmPool()
  }
  /** Active warm-pool state (test/diagnostic seam; never contains secrets). */
  get warmPoolStats(): WarmWorkerPoolCore['stats'] | undefined {
    return this.currentWarmSlot()?.pool.stats
  }
  /** Per-policy warm-pool stats (test/diagnostic seam; never contains secrets). */
  getWarmPoolStats(policy: string): WarmWorkerPoolCore['stats'] | undefined {
    return this.warmPools.get(policy.trim())?.pool.stats
  }
  /** Per-run warm verify container pool stats (diagnostic seam; never contains secrets). */
  get runVerifyPoolStats(): RunContainerPoolStats {
    return this.runVerifyPool.stats
  }
  /** Number of per-policy warm pools currently retained in this backend. */
  get activeWarmPoolCount(): number {
    return this.warmPools.size
  }

  /** Container-reuse counters for the run's diagnostics event. */
  containerStats(): WorkerContainerStats {
    const v = this.runVerifyPool.stats
    let created =
      this.retiredPoolStats.created + this.coldSessionCreates + v.verifyContainersCreated
    let reused = this.retiredPoolStats.reused + v.verifyAttemptsReused
    let idle = v.activeRuns
    let capacity = v.activeRuns
    for (const slot of this.warmPools.values()) {
      const s = slot.pool.stats
      created += s.created
      reused += s.reused
      idle += s.idle
      capacity += s.capacity
    }
    return {
      created,
      reused,
      sessions: this.sessionsServed,
      coldSessions: this.coldSessionCreates,
      idle,
      capacity,
    }
  }

  /** One warm idle container per worker slot (called by Execution after slot planning). */
  setWarmCapacity(slots: number): void {
    this.desiredWarmCapacity = slots
    for (const slot of this.warmPools.values()) {
      slot.pool.setCapacity(slots, slot.warmed)
    }
  }

  /**
   * Reclaim leftovers from earlier workers. This runs on every operation and also from
   * Execution's 30 s sweep. Ownerless backends (preflight probes, benchmark clients) must
   * sweep too: they were the ones accumulating unattributed `created` containers.
   *
   * Housekeeping is strictly best-effort: a 404/409 from a concurrent removal must never
   * fail the worker operation that happened to trigger the sweep (that surfaced as a false
   * "Verification container failed" during inline replay verification).

  /** Reap leftovers from earlier workers (implemented by the host-policy layer, `LinuxWorkerBackend`). */
  abstract reclaimInactive(): Promise<void>

  protected removeContainer(name: string) {
    if (this.runVerifyPool.ownsContainer(name)) return Promise.resolve()
    for (const slot of this.warmPools.values()) {
      if (slot.pool.owns(name)) return Promise.resolve()
    }
    const ownerPool = this.pooled.get(name)
    if (ownerPool) {
      this.pooled.delete(name)
      ownerPool.forget(name)
    }
    const existing = this.removals.get(name)
    if (existing) return existing
    const removal = this.docker(['container', 'rm', '--force', name], AbortSignal.timeout(5_000))
      .then(
        () => undefined,
        () => undefined,
      )
      .then(() => {
        this.pooled.delete(name)
      })
      .finally(() => {
        this.removals.delete(name)
      })
    this.removals.set(name, removal)
    return removal
  }

  protected containerCreateArgs(
    name: string,
    assignmentId: string,
    extraArgs: string[] = [],
    options?: WorkerSessionOptions,
    ipcDir?: string,
    ptcHostDir?: string,
  ) {
    // Every container is attributable even when the caller did not supply a run id:
    // `run` falls back to the workspace hash or this process's ad-hoc session.
    const processSessionId: string = this.host.processSessionId
    const runLabelValue =
      this.runId ??
      (this.owner
        ? `workspace-${this.owner.slice(0, 12)}`
        : `adhoc-${processSessionId.slice(0, 8)}`)
    return this.host.workerContainerCreateArgs({
      image: this.image,
      name,
      assignmentId,
      extraArgs,
      runLabel: runLabelValue,
      ...(this.owner ? { owner: this.owner } : {}),
      ...(this.cell ? { cell: this.cell } : {}),
      ownerPid: process.pid,
      poolInstanceId: this.instanceId,
      ...(options ? { options } : {}),
      ...(ipcDir ? { ipcDir } : {}),
      ...(ptcHostDir ? { ptcHostDir } : {}),
    })
  }

  async run(
    rawJob: WorkerJob,
    signal: AbortSignal,
    options?: WorkerSessionOptions,
  ): Promise<WorkerResult> {
    signal.throwIfAborted()
    const job = jobSchema.parse(rawJob)
    const payload = JSON.stringify(job)
    if (Buffer.byteLength(payload) > 16 * 1024 * 1024)
      throw new Error('Worker inputs exceeded their limit.')
    await this.host.ensureWorkerImageAvailable(this.image, this.docker, signal)
    await this.reclaimInactive()
    signal.throwIfAborted()
    const name = 'kovo-' + randomUUID()
    const timeoutMs = (job.timeoutMs ?? 60_000) + 10_000
    const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
    // Spilled payloads are read from the host dir mounted at /kovo-ipc (never `docker exec`).
    const scratchSessionId = `run-${randomUUID()}`
    let cleanupDir: string | undefined
    let repoAcquisition: { mountDir: string; release: () => void } | null = null
    this.activeContainers.add(name)
    this.host.trackLiveContainer(name)
    try {
      const ipc = this.host.makeOneShotIpcDir(scratchSessionId)
      cleanupDir = ipc.cleanupDir
      repoAcquisition = this.acquireReposForCall(options, scratchSessionId)
      const effectiveOptions = repoAcquisition
        ? { ...options, reposDir: repoAcquisition.mountDir }
        : options
      await this.docker(
        this.containerCreateArgs(name, job.assignmentId, [], effectiveOptions, ipc.ipcDir),
        deadline,
      )
      const result = await this.docker(
        ['container', 'start', '--attach', '--interactive', name],
        deadline,
        payload,
      )
      const parsed = JSON.parse(result) as Record<string, unknown>
      if (parsed.resultRef) {
        return resultSchema.parse(readMountedIpcRef(ipc.ipcDir, parsed.resultRef))
      }
      return resultSchema.parse(parsed)
    } finally {
      if (cleanupDir) cleanupSessionSubdir(cleanupDir, this.host.env)
      await this.removeContainer(name)
      repoAcquisition?.release()
      this.activeContainers.delete(name)
      this.host.liveContainers.delete(name)
    }
  }

  async verifyStaticAst(
    assignmentId: string,
    rawReq: AstVerifyRequest,
    signal: AbortSignal,
    options?: WorkerSessionOptions,
  ): Promise<AstVerifyResult> {
    signal.throwIfAborted()
    const req = astVerifyRequestSchema.parse(rawReq)
    const payload = JSON.stringify({ op: 'ast_verify', ...req })
    await this.host.ensureWorkerImageAvailable(this.image, this.docker, signal)
    await this.reclaimInactive()
    signal.throwIfAborted()
    const releaseVerify = await this.verifySemaphore.acquire(signal) // released in `finally` below
    const name = 'kovo-' + randomUUID()
    let repoAcquisition: { mountDir: string; release: () => void } | null = null
    try {
      this.activeContainers.add(name)
      this.host.trackLiveContainer(name)
      const timeoutMs = (req.timeoutMs ?? 30_000) + 15_000
      const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
      repoAcquisition = this.acquireReposForCall(options, `ast-${randomUUID()}`)
      const effectiveOptions = repoAcquisition
        ? { ...options, reposDir: repoAcquisition.mountDir }
        : options
      await this.docker(
        this.containerCreateArgs(name, assignmentId, [], effectiveOptions),
        deadline,
      )
      const result = await this.docker(
        ['container', 'start', '--attach', '--interactive', name],
        deadline,
        payload,
      )
      return astVerifyResultSchema.parse(JSON.parse(result))
    } finally {
      await this.removeContainer(name)
      repoAcquisition?.release()
      this.activeContainers.delete(name)
      this.host.liveContainers.delete(name)
      releaseVerify()
    }
  }
}

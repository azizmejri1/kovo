/**
 * Worker backend host helpers (Council 15 split of `worker-backend.ts`): bounded read-only `/repos` staging
 * (quota-enforced, secret-stripping snapshot copies) and the warm `--session` container pool core. Config-free:
 * callers pass `env` / `WorkerHost` explicitly (the facade binds the host environment and live-resource ledger).
 */
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
} from 'node:fs'
import { isAbsolute, join, posix, relative, sep } from 'node:path'
import { tmpdir } from 'node:os'
import { emptyIpcDir } from './worker-ipc.ts'
import {
  DEFAULT_WORKER_PULL_TIMEOUT_MS,
  allocatePtcHostDir,
  allocateSessionIpcDir,
  disposePtcHostDir,
  isContainerUid10001,
} from './worker-backend-docker.ts'
import {
  DEFAULT_FOREIGN_OWNER_TTL_MS,
  WORKER_POOL_INSTANCE_LABEL,
  workerOptionsSignature,
  type DockerRunner,
  type PreparedReposMount,
  type StageReposLimits,
  type WorkerHost,
  type WorkerSessionOptions,
} from './worker-backend-types.ts'

export const DEFAULT_MAX_STAGE_BYTES = 1024 * 1024 * 1024
const MAX_STAGE_BYTES_ENV_CEILING = 1024 * 1024 * 1024
// kovo-cap: physical:REPO_STAGING_INODE_GUARD — staged file count bounds scratch-disk inodes per snapshot.
export const DEFAULT_MAX_STAGE_FILES = 50_000
export const DEFAULT_MAX_STAGE_DEPTH = 32

export class RepoStagingQuotaExceededError extends Error {
  readonly code:
    | 'REPO_STAGING_BYTES_EXCEEDED'
    | 'REPO_STAGING_FILES_EXCEEDED'
    | 'REPO_STAGING_DEPTH_EXCEEDED'
  readonly status = 413
  readonly limitKind: 'bytes' | 'files' | 'depth'
  readonly actual: number
  readonly limit: number
  readonly offendingPath?: string

  constructor(
    limitKind: 'bytes' | 'files' | 'depth',
    actual: number,
    limit: number,
    offendingPath?: string,
  ) {
    const code =
      limitKind === 'bytes'
        ? 'REPO_STAGING_BYTES_EXCEEDED'
        : limitKind === 'files'
          ? 'REPO_STAGING_FILES_EXCEEDED'
          : 'REPO_STAGING_DEPTH_EXCEEDED'
    const label =
      limitKind === 'bytes'
        ? 'staging byte cap'
        : limitKind === 'files'
          ? 'staging file/inode cap'
          : 'staging directory depth cap'
    super(
      `Repository staging exceeded the ${label} (${actual} > ${limit} limit${offendingPath ? ` at "${offendingPath}"` : ''}).`,
    )
    this.name = 'RepoStagingQuotaExceededError'
    this.code = code
    this.limitKind = limitKind
    this.actual = actual
    this.limit = limit
    this.offendingPath = offendingPath
  }
}

function parsePositiveStageEnvInt(env: NodeJS.ProcessEnv, name: string): number | undefined {
  const raw = env[name]?.trim()
  if (!raw) return undefined
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.floor(parsed)
}

export function resolveStageLimits(options: StageReposLimits & { env: NodeJS.ProcessEnv }): {
  maxBytes: number
  maxFiles: number
  maxInodes: number
  maxDepth: number
} {
  const env = options.env
  const envMaxBytes = parsePositiveStageEnvInt(env, 'KOVO_MAX_STAGE_REPO_BYTES')
  const cappedEnvMaxBytes =
    envMaxBytes !== undefined ? Math.min(envMaxBytes, MAX_STAGE_BYTES_ENV_CEILING) : undefined
  const maxBytes = Math.max(
    1,
    Math.floor(options.maxBytes ?? cappedEnvMaxBytes ?? DEFAULT_MAX_STAGE_BYTES),
  )
  const maxFiles = Math.max(
    1,
    Math.floor(
      options.maxFiles ??
        parsePositiveStageEnvInt(env, 'KOVO_MAX_STAGE_REPO_FILES') ??
        DEFAULT_MAX_STAGE_FILES,
    ),
  )
  const maxInodes = Math.max(maxFiles, Math.floor(options.maxInodes ?? maxFiles * 2))
  const maxDepth = Math.max(
    0,
    Math.floor(
      options.maxDepth ??
        parsePositiveStageEnvInt(env, 'KOVO_MAX_STAGE_REPO_DEPTH') ??
        DEFAULT_MAX_STAGE_DEPTH,
    ),
  )
  return { maxBytes, maxFiles, maxInodes, maxDepth }
}

function resolveStageReposBaseDir(stageDirMode: number, env: NodeJS.ProcessEnv): string {
  const containerScratch = env.KOVO_CONTAINER_SCRATCH_DIR?.trim()
  if (
    containerScratch &&
    isAbsolute(containerScratch) &&
    !/[\0,\r\n]/.test(containerScratch) &&
    posix.resolve(containerScratch) !== '/'
  ) {
    mkdirSync(containerScratch, { recursive: true, mode: stageDirMode })
    return containerScratch
  }
  const dataDir = env.KOVO_DATA_DIR?.trim()
  if (dataDir && !/[\0,\r\n]/.test(dataDir)) {
    const scratchBase = join(dataDir, 'scratch')
    mkdirSync(scratchBase, { recursive: true, mode: stageDirMode })
    return scratchBase
  }
  return tmpdir()
}

export function stageReadableReposTree(
  host: WorkerHost,
  resolvedRoot: string,
  targetDir?: string,
  options?: StageReposLimits & {
    env?: NodeJS.ProcessEnv
    onTargetResolved?: (mountDir: string) => void
  },
): { mountDir: string; excludedCount: number; stagedBytes: number; stagedFiles: number } {
  const sameContainerUid = isContainerUid10001()
  const stageDirMode = sameContainerUid ? 0o700 : 0o755
  const stageFileMode = sameContainerUid ? 0o600 : 0o644
  const env = options?.env ?? host.env
  const { maxBytes, maxFiles, maxInodes, maxDepth } = resolveStageLimits({ ...options, env })
  let mountDir: string
  let createdTargetDir = false
  if (targetDir) {
    if (existsSync(targetDir)) {
      const targetStat = lstatSync(targetDir)
      if (targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
        throw new Error('Staging target path must be a directory.')
      }
      if (readdirSync(targetDir).length > 0) {
        throw new Error('Refusing to stage repository into non-empty target directory.')
      }
      mountDir = realpathSync(targetDir)
      createdTargetDir = false
    } else {
      mkdirSync(targetDir, { recursive: false, mode: stageDirMode })
      chmodSync(targetDir, stageDirMode)
      mountDir = realpathSync(targetDir)
      createdTargetDir = true
    }
  } else {
    const stageBase = resolveStageReposBaseDir(stageDirMode, env)
    const rawStageDir = mkdtempSync(join(stageBase, 'kovo-repos-'))
    chmodSync(rawStageDir, stageDirMode)
    mountDir = realpathSync(rawStageDir)
    createdTargetDir = true
  }

  options?.onTargetResolved?.(mountDir)
  let excludedCount = 0
  let stagedBytes = 0
  let stagedFiles = 0
  let stagedInodes = 0
  const createdChildren: string[] = []

  const copyDir = (srcDir: string, dstDir: string, depth: number) => {
    if (depth > maxDepth) {
      throw new RepoStagingQuotaExceededError(
        'depth',
        depth,
        maxDepth,
        relative(resolvedRoot, srcDir).split(sep).join('/'),
      )
    }
    for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
      const srcChild = join(srcDir, entry.name)
      const st = lstatSync(srcChild)
      if (st.isSymbolicLink()) {
        excludedCount += 1
        continue
      }
      const relPosix = relative(resolvedRoot, srcChild).split(sep).join('/')
      if (st.isDirectory()) {
        const nameLower = entry.name.toLowerCase()
        if (nameLower === 'node_modules') {
          excludedCount += 1
          continue
        }
        if (nameLower === '.git') {
          // Skip `.git` directories so multi-hundred-MB git object stores never exhaust scratch disk/inodes.
          let gitSensitiveCount = 0
          if (existsSync(join(srcChild, 'hooks'))) gitSensitiveCount += 1
          if (existsSync(join(srcChild, 'config'))) gitSensitiveCount += 1
          excludedCount += Math.max(1, gitSensitiveCount)
          continue
        }
        if (host.isSensitiveRepoEntry(relPosix, entry.name, true)) {
          excludedCount += 1
          continue
        }
        const nextDepth = depth + 1
        if (nextDepth > maxDepth) {
          throw new RepoStagingQuotaExceededError('depth', nextDepth, maxDepth, relPosix)
        }
        stagedInodes += 1
        if (stagedInodes > maxInodes) {
          throw new RepoStagingQuotaExceededError('files', stagedInodes, maxInodes, relPosix)
        }
        const dstChild = join(dstDir, entry.name)
        mkdirSync(dstChild)
        if (dstDir === mountDir) createdChildren.push(dstChild)
        chmodSync(dstChild, stageDirMode)
        copyDir(srcChild, dstChild, nextDepth)
      } else if (st.isFile()) {
        if (host.isSensitiveRepoEntry(relPosix, entry.name, false)) {
          excludedCount += 1
          continue
        }
        if (stagedFiles + 1 > maxFiles) {
          throw new RepoStagingQuotaExceededError('files', stagedFiles + 1, maxFiles, relPosix)
        }
        if (stagedInodes + 1 > maxInodes) {
          throw new RepoStagingQuotaExceededError('files', stagedInodes + 1, maxInodes, relPosix)
        }
        if (stagedBytes + st.size > maxBytes) {
          throw new RepoStagingQuotaExceededError(
            'bytes',
            stagedBytes + st.size,
            maxBytes,
            relPosix,
          )
        }
        const dstChild = join(dstDir, entry.name)
        if (dstDir === mountDir) createdChildren.push(dstChild)
        copyFileSync(srcChild, dstChild)
        chmodSync(dstChild, stageFileMode)
        const copiedStat = lstatSync(dstChild)
        stagedFiles += 1
        stagedInodes += 1
        stagedBytes += copiedStat.size
        if (stagedBytes > maxBytes) {
          throw new RepoStagingQuotaExceededError('bytes', stagedBytes, maxBytes, relPosix)
        }
      }
    }
  }

  try {
    copyDir(resolvedRoot, mountDir, 0)
  } catch (error) {
    if (createdTargetDir) {
      host.liveStagedRepoDirs.delete(mountDir)
      try {
        rmSync(mountDir, { recursive: true, force: true })
      } catch {
        /* ignore */
      }
    } else {
      // Never delete a pre-existing directory this call did not create; clean only our partial children.
      for (const child of createdChildren) {
        try {
          rmSync(child, { recursive: true, force: true })
        } catch {
          /* ignore */
        }
      }
    }
    throw error
  }
  return { mountDir, excludedCount, stagedBytes, stagedFiles }
}

/** Hard upper bound on idle warm containers per cell (matches dynamic concurrency ceiling). */
// kovo-cap: physical:WARM_POOL_CONTAINER_GUARD — idle warm containers per cell (host RAM/PID pressure).
export const MAX_WARM_POOL_CAPACITY = 12

export interface WarmWorkerPoolInput {
  cell: string
  image: string
  dockerRunner: DockerRunner
  runLabel: string
  owner?: string
  options?: WorkerSessionOptions
  reposDirPreStaged?: boolean
  capacity?: number
  idleMaxAgeMs?: number
  registryKey?: string
}

/**
 * Best-effort warm session pool: pre-created `--session` containers, one per worker slot
 * (`setCapacity`), reused across assignments inside a run. A container is never started until a
 * session takes it; when the session ends cleanly the bridge resets `/tmp` in-band and the backend returns the
 * stopped container to the pool, so the next assignment pays only a `container start` instead of
 * a cold `create`. Any create/reuse failure permanently disables the pool and callers fall back to
 * the cold create path unchanged.
 */
export class WarmWorkerPoolCore {
  readonly cell: string
  readonly instanceId: string = randomUUID()
  private readonly image: string
  private readonly docker: DockerRunner
  private readonly runLabel: string
  private readonly owner?: string
  private readonly options: WorkerSessionOptions
  private readonly reposDirPreStaged: boolean
  private readonly signature: string
  protected readonly registryKey?: string
  private readonly host: WorkerHost
  private preparedRepos?: PreparedReposMount | null
  private preparedReposRetired = false
  private capacity: number
  private readonly idle: string[] = []
  private readonly createdAtByName = new Map<string, number>()
  private readonly ptcHostDirs = new Map<string, string>()
  private readonly ipcHostDirs = new Map<string, string>()
  private readonly idleMaxAgeMs: number
  private readonly inflight = new Set<Promise<void>>()
  private readonly used = new Set<string>()
  /** Containers currently held by a session (excluding idle and in-flight creates). */
  private readonly outstanding = new Set<string>()
  private disabled = false
  private closed = false
  private created = 0
  private failures = 0
  private reused = 0
  private returned = 0
  private discarded = 0
  private removed = 0

  constructor(input: WarmWorkerPoolInput, host: WorkerHost) {
    this.host = host
    this.cell = input.cell
    this.image = input.image
    this.docker = input.dockerRunner
    this.runLabel = input.runLabel
    this.owner = input.owner
    this.registryKey = input.registryKey
    this.reposDirPreStaged = Boolean(input.reposDirPreStaged)
    this.options = { ...(input.options ?? {}) }
    delete this.options.rpcMountDir
    delete this.options.warmPoolPolicy
    delete this.options.runId
    this.signature = workerOptionsSignature(this.options)
    this.capacity = Math.max(
      1,
      Math.min(MAX_WARM_POOL_CAPACITY, Math.floor(input.capacity ?? host.warmPoolCapacity())),
    )
    this.idleMaxAgeMs = Math.max(
      1_000,
      input.idleMaxAgeMs ?? Math.floor(DEFAULT_FOREIGN_OWNER_TTL_MS / 2),
    )
  }

  get enabled(): boolean {
    return !this.disabled && !this.closed
  }
  get outstandingCount(): number {
    return this.outstanding.size
  }
  get state(): 'warming' | 'ready' | 'disabled' | 'closed' {
    if (this.closed) return 'closed'
    if (this.disabled) return 'disabled'
    return this.idle.length ? 'ready' : 'warming'
  }
  get stats(): {
    state: string
    capacity: number
    idle: number
    prewarmed: number
    failures: number
    created: number
    reused: number
    returned: number
    discarded: number
    removed: number
  } {
    return {
      state: this.state,
      capacity: this.capacity,
      idle: this.idle.length,
      prewarmed: this.created,
      failures: this.failures,
      created: this.created,
      reused: this.reused,
      returned: this.returned,
      discarded: this.discarded,
      removed: this.removed,
    }
  }

  /** Resize the idle pool to one container per worker slot; never shrinks below `idle.length`. */
  setCapacity(slots: number, prefill = true): void {
    const next = Math.max(1, Math.min(MAX_WARM_POOL_CAPACITY, Math.floor(slots)))
    if (next === this.capacity) return
    this.capacity = next
    if (prefill) this.fill()
  }

  /** True when the pool currently owns an idle container with this name. */
  owns(name: string): boolean {
    return this.idle.includes(name)
  }
  ptcHostDirFor(name: string): string | undefined {
    return this.ptcHostDirs.get(name)
  }
  /** Host dir bind-mounted at `/kovo-ipc` in this pooled container (spilled session responses). */
  ipcHostDirFor(name: string): string | undefined {
    return this.ipcHostDirs.get(name)
  }
  private cleanupPtcDir(name: string): void {
    const dir = this.ptcHostDirs.get(name)
    const ipcDir = this.ipcHostDirs.get(name)
    this.ptcHostDirs.delete(name)
    this.ipcHostDirs.delete(name)
    if (dir) disposePtcHostDir(this.host, dir)
    disposePtcHostDir(this.host, ipcDir)
  }

  private cleanupRetiredPreparedRepos(): void {
    if (!this.preparedReposRetired || this.outstanding.size > 0) return
    const staged = this.preparedRepos
    this.preparedRepos = undefined
    staged?.cleanup()
  }

  /** A pooled container died or was removed mid-session: stop accounting for it and refill. */
  forget(name: string): void {
    this.outstanding.delete(name)
    this.used.delete(name)
    this.cleanupPtcDir(name)
    this.cleanupRetiredPreparedRepos()
    this.fill()
  }

  private fill(): void {
    if (!this.enabled) return
    // Total live pool containers (idle + in a session + being created) never exceeds capacity.
    // A container returning from a session therefore becomes the next assignment's spare, instead
    // of racing a speculative prewarm that would be discarded.
    while (this.idle.length + this.outstanding.size + this.inflight.size < this.capacity) {
      let pending: Promise<void>
      pending = this.create().finally(() => {
        this.inflight.delete(pending)
      })
      this.inflight.add(pending)
    }
  }

  private effectiveCreateOptions(): WorkerSessionOptions {
    if (!this.options.reposDir || this.reposDirPreStaged) return this.options
    if (this.preparedRepos === undefined) {
      this.preparedRepos = this.host.prepareReposMount(this.options.reposDir, {
        sessionId: `warm-${this.instanceId}-${randomUUID().slice(0, 8)}`,
      })
    }
    return this.preparedRepos
      ? { ...this.options, reposDir: this.preparedRepos.mountDir }
      : this.options
  }

  private async create(): Promise<void> {
    const name = 'kovo-' + randomUUID()
    const ptcHostDir = allocatePtcHostDir(this.host, `warm-ptc-${randomUUID()}`)
    this.ptcHostDirs.set(name, ptcHostDir)
    try {
      const ipcDir = allocateSessionIpcDir(this.host, 'warm-ipc')
      this.ipcHostDirs.set(name, ipcDir)
      await this.host.ensureWorkerImageAvailable(
        this.image,
        this.docker,
        AbortSignal.timeout(DEFAULT_WORKER_PULL_TIMEOUT_MS),
      )
      await this.docker(
        this.host.workerContainerCreateArgs({
          image: this.image,
          name,
          assignmentId: `warm-${randomUUID()}`,
          extraArgs: ['--session'],
          runLabel: this.runLabel,
          ...(this.owner ? { owner: this.owner } : {}),
          cell: this.cell,
          warm: true,
          ownerPid: process.pid,
          poolInstanceId: this.instanceId,
          options: this.effectiveCreateOptions(),
          ptcHostDir,
          ipcDir,
        }),
        AbortSignal.timeout(15_000),
      )
      if (this.closed) {
        await this.docker(['container', 'rm', '--force', name], AbortSignal.timeout(5_000)).catch(
          () => undefined,
        )
        this.cleanupPtcDir(name)
        this.removed += 1
        return
      }
      this.created += 1
      if (this.idle.length >= this.capacity) {
        this.discarded += 1
        await this.removeIdle(name)
        return
      }
      this.idle.push(name)
      this.createdAtByName.set(name, Date.now())
      this.host.trackLiveContainer(name)
    } catch (error) {
      this.cleanupPtcDir(name)
      this.failures += 1
      this.disabled = true
      if (this.idle.length === 0 && this.outstanding.size === 0) {
        const staged = this.preparedRepos
        this.preparedRepos = undefined
        staged?.cleanup()
      }
      if (this.host.env.KOVO_WORKER_DEBUG === '1') {
        console.error(
          '[worker-pool] prewarm failed; falling back to cold create:',
          // kovo-cap: render:debug log excerpt of the prewarm failure message
          error instanceof Error ? error.message.slice(0, 160) : String(error),
        )
      }
    }
  }

  /** Ensure an idle session container exists; resolves to its name or null. */
  async warm(): Promise<string | null> {
    if (!this.enabled) return null
    if (this.idle.length) return this.idle[0]
    this.fill()
    while (this.inflight.size) {
      await Promise.all([...this.inflight])
      if (this.idle.length) break
    }
    return this.idle[0] ?? null
  }

  private async inspectIdleContainer(name: string): Promise<boolean> {
    const createdAt = this.createdAtByName.get(name)
    if (createdAt !== undefined && Date.now() - createdAt >= this.idleMaxAgeMs) {
      return false
    }
    let raw: string
    try {
      raw = await this.docker(
        [
          'container',
          'inspect',
          '-f',
          `{{.State.Status}}\t{{index .Config.Labels "${WORKER_POOL_INSTANCE_LABEL}"}}`,
          name,
        ],
        AbortSignal.timeout(5_000),
      )
    } catch {
      return false
    }
    const trimmed = raw.trim()
    if (!trimmed) return true
    const [status = '', instance = ''] = trimmed.split('\t')
    if (status !== 'created' && status !== 'exited') return false
    if (instance && instance !== '<no value>' && instance !== this.instanceId) return false
    return true
  }

  /** Take an idle container when it matches the caller's session shape; null means cold create. */
  async take(signal: AbortSignal, options?: WorkerSessionOptions): Promise<string | null> {
    if (!this.enabled) return null
    if (options?.rpcMountDir) return null
    if (workerOptionsSignature(options) !== this.signature) return null
    const startedEmpty = this.idle.length === 0
    if (startedEmpty) await this.warm()
    signal.throwIfAborted()
    while (this.idle.length > 0) {
      const name = this.idle.shift()!
      this.host.liveContainers.delete(name)
      const healthy = await this.inspectIdleContainer(name)
      if (signal.aborted) {
        // The container already left `idle`/`liveContainers`: park or remove it before throwing.
        await this.parkOrRemoveAfterAbort(name, healthy)
        signal.throwIfAborted()
      }
      if (!healthy) {
        this.discarded += 1
        this.used.delete(name)
        await this.removeIdle(name)
        continue
      }
      this.outstanding.add(name)
      if (this.used.has(name)) this.reused += 1
      else this.used.add(name)
      return name
    }
    return null
  }

  /** An abort landed mid-take: return a healthy container to the idle head, otherwise remove it. */
  private async parkOrRemoveAfterAbort(name: string, healthy: boolean): Promise<void> {
    if (healthy && this.enabled && this.idle.length < this.capacity) {
      this.idle.unshift(name)
      this.host.trackLiveContainer(name)
      return
    }
    this.discarded += 1
    this.used.delete(name)
    await this.removeIdle(name)
  }

  /** Remove one idle container (pool disabled, oversized, or failed reuse). */
  private async removeIdle(name: string): Promise<void> {
    this.host.liveContainers.delete(name)
    this.createdAtByName.delete(name)
    await this.docker(['container', 'rm', '--force', name], AbortSignal.timeout(5_000)).catch(
      () => undefined,
    )
    this.cleanupPtcDir(name)
    this.removed += 1
  }

  /**
   * Return a cleanly stopped container to the pool (its `/tmp` tmpfs is recreated on the next start
   * and the host `/kovo-ipc` dir is emptied); a running container or a full/disabled pool is removed.
   */
  async release(name: string): Promise<boolean> {
    this.outstanding.delete(name)
    if (!this.enabled) {
      this.discarded += 1
      await this.removeIdle(name)
      this.cleanupRetiredPreparedRepos()
      return false
    }
    let status = ''
    try {
      status = (
        await this.docker(
          ['container', 'inspect', '-f', '{{.State.Status}}', name],
          AbortSignal.timeout(5_000),
        )
      ).trim()
    } catch {
      status = ''
    }
    if (status !== 'exited' && status !== 'created') {
      this.discarded += 1
      await this.removeIdle(name)
      return false
    }
    if (this.idle.length >= this.capacity) {
      this.discarded += 1
      await this.removeIdle(name)
      return false
    }
    emptyIpcDir(this.ipcHostDirs.get(name))
    this.idle.push(name)
    this.createdAtByName.set(name, Date.now())
    this.returned += 1
    this.host.trackLiveContainer(name)
    return true
  }

  async close(): Promise<void> {
    this.closed = true
    const idle = this.idle.splice(0)
    this.createdAtByName.clear()
    await Promise.all(idle.map(name => this.removeIdle(name)))
    this.preparedReposRetired = true
    this.cleanupRetiredPreparedRepos()
  }
}

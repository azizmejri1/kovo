/**
 * Docker host plumbing for the worker backend (Council 15 split of `worker-backend.ts`): Docker endpoint
 * allow-listing, sibling-container (DooD) scratch mounts, worker image auto-pull, per-container IPC / PTC /
 * verify-root host dirs, the `kovo_verify` SDK mount, and the Docker verification concurrency gate.
 * Config-free: callers pass `env` / `WorkerHost` explicitly (the facade binds `process.env`).
 */
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  chownSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
} from 'node:fs'
import { dirname, isAbsolute, join, posix } from 'node:path'
import { cpus as osCpus, freemem as osFreemem, tmpdir } from 'node:os'
import ipaddr from 'ipaddr.js'
import { preparePtcHostDir } from '../tools/ptc-rpc.ts'
import type {
  DockerRunner,
  DoodScratchConfig,
  PreparedReadableMount,
  WorkerHost,
} from './worker-backend-types.ts'

export const DOCKER_VERIFY_RAM_GB_PER_SLOT = 1.0
export const DOCKER_VERIFY_MAX_CEILING = 8

function readHostAvailMemBytes(): number {
  try {
    const m = /^MemAvailable:\s+(\d+)\s+kB$/m.exec(readFileSync('/proc/meminfo', 'utf8'))
    if (m) {
      const kb = Number(m[1])
      if (Number.isFinite(kb) && kb > 0) return kb * 1024
    }
  } catch {
    /* non-Linux fallback */
  }
  return osFreemem()
}

/** Hardware concurrency cap for CPU/RAM-bound Docker verification containers (`max(1, min(cpu, floor(availGb / 1.0)))`). */
export function computeDockerVerifyHardwareCap(input: {
  cpuCount?: number
  availMemBytes?: number
  ceiling?: number
  env: NodeJS.ProcessEnv
}): number {
  const envRaw = input.env.KOVO_DOCKER_VERIFY_CONCURRENCY?.trim()
  if (envRaw) {
    const parsed = Number(envRaw)
    if (Number.isFinite(parsed) && parsed > 0)
      return Math.max(1, Math.min(DOCKER_VERIFY_MAX_CEILING, Math.floor(parsed)))
  }
  const hardCeiling = Math.max(1, Math.floor(input.ceiling ?? DOCKER_VERIFY_MAX_CEILING))
  const cpuCount = Math.max(1, Math.floor(input.cpuCount ?? osCpus().length))
  const availGb = Math.max(0, input.availMemBytes ?? readHostAvailMemBytes()) / 1024 ** 3
  const ramCap = Math.max(1, Math.floor(availGb / DOCKER_VERIFY_RAM_GB_PER_SLOT))
  return Math.max(1, Math.min(hardCeiling, cpuCount, ramCap))
}

/** Race-free FIFO bounded semaphore gating concurrent Docker verification container executions. */
export class DockerVerifySemaphore {
  readonly maxConcurrent: number
  private active = 0
  private peak = 0
  private readonly waiters: Array<() => void> = []
  constructor(maxConcurrent: number) {
    this.maxConcurrent = Math.max(1, Math.floor(maxConcurrent))
  }
  get activeCount(): number {
    return this.active
  }
  get queuedCount(): number {
    return this.waiters.length
  }
  get peakActiveCount(): number {
    return this.peak
  }
  private releasePermit(): void {
    const next = this.waiters.shift()
    if (next) {
      next()
      return
    }
    this.active = Math.max(0, this.active - 1)
  }
  async acquire(signal?: AbortSignal): Promise<() => void> {
    signal?.throwIfAborted()
    if (this.active < this.maxConcurrent && this.waiters.length === 0) {
      this.active += 1
      if (this.active > this.peak) this.peak = this.active
    } else {
      await new Promise<void>((resolve, reject) => {
        let settled = false
        const onAbort = () => {
          if (settled) return
          settled = true
          const idx = this.waiters.indexOf(grant)
          if (idx >= 0) this.waiters.splice(idx, 1)
          reject(signal?.reason instanceof Error ? signal.reason : new Error('Aborted'))
        }
        const grant = () => {
          if (settled) {
            this.releasePermit()
            return
          }
          settled = true
          signal?.removeEventListener('abort', onAbort)
          if (signal?.aborted) {
            this.releasePermit()
            reject(signal.reason instanceof Error ? signal.reason : new Error('Aborted'))
            return
          }
          resolve()
        }
        signal?.addEventListener('abort', onAbort, { once: true })
        this.waiters.push(grant)
      })
    }
    let released = false
    return () => {
      if (!released) {
        released = true
        this.releasePermit()
      }
    }
  }
}

export function clamp(val: number | undefined, fallback: number, min: number, max: number): number {
  if (val === undefined || !Number.isFinite(val)) return fallback
  return Math.max(min, Math.min(max, val))
}

export function isContainerUid10001(): boolean {
  return typeof process.getuid === 'function' && process.getuid() === 10001
}

function isDoodScratchConfigured(env: NodeJS.ProcessEnv): boolean {
  return Boolean(env.KOVO_HOST_SCRATCH_DIR?.trim() || env.KOVO_WORKER_SCRATCH_VOLUME?.trim())
}

function parseDockerTcpHost(host: string): { hostname: string; port: number } | null {
  if (/[\0\r\n\s]/.test(host)) return null
  const m = /^tcp:\/\/(\[[^\]]+\]|[^:/?#\r\n]+):(\d{1,5})$/.exec(host)
  if (!m) return null
  const port = Number(m[2])
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  return { hostname: m[1].toLowerCase(), port }
}

const COMPOSE_SERVICE_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i
const BLOCKED_COMPOSE_HOSTNAMES = new Set(['metadata', 'metadata.google.internal'])

function isAllowedDockerTcpHost(host: string, env: NodeJS.ProcessEnv): boolean {
  const parsed = parseDockerTcpHost(host)
  if (!parsed) return false
  if (env.KOVO_ALLOW_REMOTE_DOCKER_HOST === '1') return true
  const bare =
    parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname
  if (bare === 'docker-proxy' || bare === 'localhost') return true
  if (ipaddr.isValid(bare)) {
    const range = ipaddr.process(bare).range()
    if (range === 'loopback') return true
    if (isDoodScratchConfigured(env) && (range === 'private' || range === 'uniqueLocal'))
      return true
    return false
  }
  if (!isDoodScratchConfigured(env)) return false
  if (BLOCKED_COMPOSE_HOSTNAMES.has(bare)) return false
  // Allow single-label Docker Compose DNS proxy names (e.g. `docker-proxy`, `custom-socket-proxy`),
  // `host.docker.internal`, or explicit `.local` compose suffixes — never arbitrary public/metadata domains.
  if (COMPOSE_SERVICE_LABEL_RE.test(bare)) return true
  if (bare === 'host.docker.internal') return true
  if (
    bare.endsWith('.local') &&
    /^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.local$/i.test(bare) &&
    !bare.includes('metadata')
  )
    return true
  return false
}

export function dockerHost(env: NodeJS.ProcessEnv): string {
  const host = env.DOCKER_HOST?.trim() || 'unix:///var/run/docker.sock'
  if (/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(host)) {
    return host
  }
  if (isAllowedDockerTcpHost(host, env)) {
    return host
  }
  throw new Error('Kovo requires a local Docker Unix socket.')
}

const DOCKER_VOLUME_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/
const SCRATCH_SESSION_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/

function hasDotDotSegment(rawPath: string): boolean {
  return rawPath.split(/[\\/]+/).includes('..')
}

function resolveWithExistingAncestor(targetPath: string): string {
  const normalized = posix.resolve(targetPath)
  if (existsSync(normalized)) {
    return realpathSync(normalized)
  }
  const tail: string[] = []
  let cursor = normalized
  while (cursor !== '/' && !existsSync(cursor)) {
    tail.unshift(posix.basename(cursor))
    cursor = posix.dirname(cursor)
  }
  const base = existsSync(cursor) ? realpathSync(cursor) : cursor
  return posix.join(base, ...tail)
}

function normalizeHostScratchRoot(rawHostPath: string): string {
  if (/[\0,\r\n]/.test(rawHostPath) || hasDotDotSegment(rawHostPath)) {
    throw new Error('Invalid KOVO_HOST_SCRATCH_DIR path.')
  }
  if (!/^(?:\/|[A-Za-z]:[\\/])/.test(rawHostPath)) {
    throw new Error('KOVO_HOST_SCRATCH_DIR must be an absolute host path.')
  }
  if (/^[A-Za-z]:[\\/]/.test(rawHostPath)) {
    const trimmed = rawHostPath.replace(/[\\/]+$/, '')
    return trimmed.length === 2 ? `${trimmed}/` : trimmed.replace(/\\/g, '/')
  }
  const normalized = posix.resolve(rawHostPath)
  if (normalized === '/') {
    throw new Error('KOVO_HOST_SCRATCH_DIR must not be root "/".')
  }
  return normalized
}

export function resolveDoodScratchConfig(env: NodeJS.ProcessEnv): DoodScratchConfig | null {
  const hostScratchRaw = env.KOVO_HOST_SCRATCH_DIR?.trim() || ''
  const volumeRaw = env.KOVO_WORKER_SCRATCH_VOLUME?.trim() || ''
  if (!hostScratchRaw && !volumeRaw) {
    return null
  }
  const containerRaw = env.KOVO_CONTAINER_SCRATCH_DIR?.trim() || '/scratch'
  if (
    /[\0,\r\n]/.test(containerRaw) ||
    !containerRaw.startsWith('/') ||
    hasDotDotSegment(containerRaw)
  ) {
    throw new Error('Invalid KOVO_CONTAINER_SCRATCH_DIR path.')
  }
  const containerScratchDir = posix.resolve(containerRaw)
  if (containerScratchDir === '/') {
    throw new Error('KOVO_CONTAINER_SCRATCH_DIR must not be root "/".')
  }
  if (hostScratchRaw) {
    return {
      mode: 'host_bind',
      containerScratchDir,
      hostScratchDir: normalizeHostScratchRoot(hostScratchRaw),
    }
  }
  if (!DOCKER_VOLUME_NAME_RE.test(volumeRaw)) {
    throw new Error('Invalid KOVO_WORKER_SCRATCH_VOLUME name.')
  }
  return {
    mode: 'volume_subpath',
    containerScratchDir,
    volumeName: volumeRaw,
  }
}

function assertValidScratchSessionId(sessionId: string): string {
  if (!SCRATCH_SESSION_ID_RE.test(sessionId) || sessionId === '.' || sessionId === '..') {
    throw new Error('Invalid worker scratch session identifier.')
  }
  return sessionId
}

function relativeScratchSubpath(containerBase: string, containerPath: string): string {
  if (
    /[\0,\r\n]/.test(containerPath) ||
    !containerPath.startsWith('/') ||
    hasDotDotSegment(containerPath)
  ) {
    throw new Error('Invalid worker scratch mount path.')
  }
  const resolvedBase = resolveWithExistingAncestor(containerBase)
  const resolvedTarget = resolveWithExistingAncestor(containerPath)
  const rel = posix.relative(resolvedBase, resolvedTarget)
  if (
    !rel ||
    rel === '.' ||
    rel === '..' ||
    rel.startsWith('../') ||
    isAbsolute(rel) ||
    hasDotDotSegment(rel)
  ) {
    throw new Error(
      'Worker scratch mount must target a per-session subdirectory within KOVO_CONTAINER_SCRATCH_DIR.',
    )
  }
  return rel
}

export function prepareSessionScratchDir(
  sessionId: string,
  subdir: string | undefined,
  env: NodeJS.ProcessEnv,
): string {
  const config = resolveDoodScratchConfig(env)
  if (!config) {
    throw new Error('Sibling-container scratch mode is not configured.')
  }
  const safeSession = assertValidScratchSessionId(sessionId)
  const baseDir = config.containerScratchDir
  const dirMode = isContainerUid10001() ? 0o700 : 0o755
  mkdirSync(baseDir, { recursive: true, mode: dirMode })
  const sessionDir = join(baseDir, safeSession)
  mkdirSync(sessionDir, { recursive: true, mode: dirMode })
  chmodSync(sessionDir, dirMode)
  let targetDir = sessionDir
  if (subdir !== undefined) {
    if (
      /[\0,\r\n]/.test(subdir) ||
      subdir.startsWith('/') ||
      subdir.startsWith('\\') ||
      hasDotDotSegment(subdir)
    ) {
      throw new Error('Invalid worker scratch subdirectory.')
    }
    const parts = subdir.split(/[\\/]+/).filter(Boolean)
    if (parts.length === 0) {
      throw new Error('Invalid worker scratch subdirectory.')
    }
    targetDir = join(sessionDir, ...parts)
    mkdirSync(targetDir, { recursive: true, mode: dirMode })
    chmodSync(targetDir, dirMode)
  }
  relativeScratchSubpath(baseDir, targetDir)
  return targetDir
}

export function resolveDoodMountArg(
  containerPath: string,
  targetPath: string,
  options: { readonly?: boolean; env: NodeJS.ProcessEnv },
): string {
  if (/[\0,\r\n]/.test(targetPath) || !targetPath.startsWith('/')) {
    throw new Error('Invalid worker container mount target.')
  }
  const readonlySuffix = options.readonly ? ',readonly' : ''
  const config = resolveDoodScratchConfig(options.env)
  if (!config) {
    if (/[\0,\r\n]/.test(containerPath)) {
      throw new Error('Invalid host mount path.')
    }
    return `type=bind,source=${realpathSync(containerPath)},target=${targetPath}${readonlySuffix}`
  }
  const rel = relativeScratchSubpath(config.containerScratchDir, containerPath)
  if (config.mode === 'host_bind') {
    const hostPath = posix.join(config.hostScratchDir, rel)
    return `type=bind,source=${hostPath},target=${targetPath}${readonlySuffix}`
  }
  return `type=volume,source=${config.volumeName},target=${targetPath},volume-subpath=${rel}${readonlySuffix}`
}

export const DEFAULT_WORKER_PULL_TIMEOUT_MS = 300_000
const inflightImagePulls = new WeakMap<DockerRunner, Map<string, Promise<void>>>()

function workerPullTimeoutMs(explicit: number | undefined, env: NodeJS.ProcessEnv): number {
  if (explicit !== undefined && Number.isFinite(explicit)) {
    return clamp(explicit, DEFAULT_WORKER_PULL_TIMEOUT_MS, 1_000, 900_000)
  }
  const fromEnv = Number(env.KOVO_WORKER_PULL_TIMEOUT_MS)
  if (Number.isFinite(fromEnv) && fromEnv > 0) {
    return clamp(fromEnv, DEFAULT_WORKER_PULL_TIMEOUT_MS, 1_000, 900_000)
  }
  return DEFAULT_WORKER_PULL_TIMEOUT_MS
}

function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(signal.reason instanceof Error ? signal.reason : new Error('Aborted'))
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(signal.reason instanceof Error ? signal.reason : new Error('Aborted'))
    }
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      value => {
        signal.removeEventListener('abort', onAbort)
        resolve(value)
      },
      err => {
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

/** Bounded, de-duplicated worker image pull when the image is missing locally (auto-pull already opted in). */
export async function pullWorkerImageIfMissing(
  image: string,
  dockerRunner: DockerRunner,
  signal: AbortSignal,
  options: { env: NodeJS.ProcessEnv; pullTimeoutMs?: number },
): Promise<void> {
  const env = options.env
  signal.throwIfAborted()
  if (!image || /[\s\0\r\n]/.test(image) || image.startsWith('-')) {
    throw new Error('Invalid worker container image reference.')
  }
  let perRunner = inflightImagePulls.get(dockerRunner)
  if (!perRunner) {
    perRunner = new Map<string, Promise<void>>()
    inflightImagePulls.set(dockerRunner, perRunner)
  }
  const existing = perRunner.get(image)
  if (existing) {
    await raceWithAbort(existing, signal)
    return
  }
  const timeoutMs = workerPullTimeoutMs(options.pullTimeoutMs, env)
  const task = (async () => {
    try {
      await dockerRunner(['image', 'inspect', image], AbortSignal.timeout(10_000))
      return
    } catch {
      // Missing locally (or inspect failed): attempt bounded pull once.
    }
    try {
      await dockerRunner(['pull', image], AbortSignal.timeout(timeoutMs))
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error)
      throw new Error(`Failed to pull worker image "${image}": ${detail}`)
    }
  })().finally(() => {
    perRunner?.delete(image)
  })
  perRunner.set(image, task)
  await raceWithAbort(task, signal)
}

const workerFailureGuidance = 'Build the local worker image and check Docker availability.'

/**
 * Build an operator-actionable worker failure message. Docker CLI stderr holds the real cause
 * (missing image, daemon socket, OOM, conflict); the old generic message hid it and made worker
 * failures indistinguishable from a missing image.
 */
export function formatWorkerFailure(stderr: string, exitCode: number | null): string {
  // kovo-cap: render:operator-facing failure summary keeps the first stderr lines of a Docker CLI error
  const detail = stderr
    .replace(/\u001b\[[0-9;]*m/g, '')
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(Boolean)
    .slice(0, 3)
    .join(' ')
    .slice(0, 400)
  const code = typeof exitCode === 'number' ? `exit ${exitCode}` : 'terminated'
  return detail
    ? `The isolated worker failed (${code}): ${detail}. ${workerFailureGuidance}`
    : `The isolated worker failed (${code}). ${workerFailureGuidance}`
}

/**
 * Resolve the supplementary host GID passed to `--group-add` so non-root container UID `10001`
 * can access group-scoped (`0o750`/`0o770`/`0o640`/`0o660`) RPC/IPC mounts without world bits.
 * Returns `null` when host runs as UID `10001` (owner-only `0o700`/`0o600`), root (`uid=0`),
 * or when no positive non-root GID is available (never emits `--group-add 0`).
 */
export function resolveWorkerSharedGid(env: NodeJS.ProcessEnv): number | null {
  if (isContainerUid10001()) return null
  if (typeof process.getuid === 'function' && process.getuid() === 0) return null
  const override = env.KOVO_WORKER_SHARED_GID?.trim()
  if (override) {
    const parsed = Number(override)
    if (Number.isInteger(parsed) && parsed > 0) return parsed
  }
  if (typeof process.getgid === 'function') {
    const gid = process.getgid()
    if (Number.isInteger(gid) && gid > 0) return gid
  }
  return null
}

/** Session-lifetime `/kovo-ipc` dir (cold, warm, verify containers), tracked for process-exit cleanup. */
export function allocateSessionIpcDir(host: WorkerHost, prefix: string): string {
  const { ipcDir } = host.makeOneShotIpcDir(`${prefix}-${randomUUID()}`)
  host.trackLiveStagedRepoDir(ipcDir)
  return ipcDir
}
export function allocatePtcHostDir(host: WorkerHost, sessionId: string): string {
  const env = host.env
  const dir = resolveDoodScratchConfig(env)
    ? preparePtcHostDir(prepareSessionScratchDir(sessionId, 'ptc', env))
    : preparePtcHostDir()
  host.trackLiveStagedRepoDir(dir)
  return dir
}
export function allocateVerifyRootDir(host: WorkerHost): string {
  const env = host.env
  const hostUid = typeof process.getuid === 'function' ? process.getuid() : -1
  const dirMode = isContainerUid10001() || hostUid === 0 ? 0o700 : 0o750
  const raw = resolveDoodScratchConfig(env)
    ? prepareSessionScratchDir(`vr-${randomUUID().slice(0, 12)}`, 'rpc', env)
    : (() => {
        const base = existsSync('/dev/shm') ? '/dev/shm' : tmpdir()
        try {
          return mkdtempSync(join(base, 'kovo-vr-'))
        } catch {
          return mkdtempSync(join(tmpdir(), 'kovo-vr-'))
        }
      })()
  const dir = realpathSync(raw)
  chmodSync(dir, dirMode)
  if (hostUid === 0) {
    try {
      chownSync(dir, 10001, 10001)
    } catch {
      /* non-fatal */
    }
  }
  host.trackLiveStagedRepoDir(dir)
  return dir
}
export function disposePtcHostDir(host: WorkerHost, dir: string | undefined): void {
  if (!dir) return
  host.liveStagedRepoDirs.delete(dir)
  cleanupSessionSubdir(dir, host.env)
}

export function cleanupSessionSubdir(dir: string, env: NodeJS.ProcessEnv): void {
  try {
    rmSync(dir, { recursive: true, force: true })
  } catch {
    /* ignore */
  }
  const dood = resolveDoodScratchConfig(env)
  if (!dood) return
  const parent = dirname(dir)
  try {
    if (
      parent !== dood.containerScratchDir &&
      existsSync(parent) &&
      readdirSync(parent).length === 0
    ) {
      rmSync(parent, { recursive: true, force: true })
    }
  } catch {
    /* ignore */
  }
}

const verifySdkFiles = ['kovo_verify.ts'] as const

/**
 * Validate and prepare the `kovo_verify` SDK directory for container UID `10001` readability.
 * Under restrictive host `umask 0077` (e.g. `0o700` dir / `0o600` `kovo_verify.ts`), stages a
 * clean copy in `tmpdir()` with explicit `0o755` directory and `0o644` file permissions without
 * modifying host file modes, and tracks it for process-exit cleanup.
 */
export function prepareVerifySdkMount(host: WorkerHost, dir: string): PreparedReadableMount {
  if (/[\0,\r\n]/.test(dir)) {
    throw new Error('Invalid kovo_verify SDK path.')
  }
  if (!existsSync(dir)) {
    throw new Error('kovo_verify SDK files are unavailable on this host.')
  }
  const rootStat = statSync(dir)
  if (!rootStat.isDirectory()) {
    throw new Error('kovo_verify SDK path must be a directory.')
  }
  const resolved = realpathSync(dir)
  if (/[\0,\r\n]/.test(resolved)) {
    throw new Error('Invalid resolved kovo_verify SDK path.')
  }

  const available: Array<{ name: string; fullPath: string; mode: number }> = []
  let needsStaging = (rootStat.mode & 0o005) !== 0o005
  for (const name of verifySdkFiles) {
    const fullPath = join(resolved, name)
    if (!existsSync(fullPath)) continue
    const st = statSync(fullPath)
    if (!st.isFile()) continue
    if (st.size > 256 * 1024) throw new Error('kovo_verify SDK file exceeds the size limit.')
    if ((st.mode & 0o004) !== 0o004) needsStaging = true
    available.push({ name, fullPath, mode: st.mode })
  }
  if (available.length === 0) {
    throw new Error('kovo_verify SDK files are unavailable on this host.')
  }
  if (!needsStaging) {
    return {
      mountDir: resolved,
      staged: false,
      cleanup() {
        /* direct host dir: never remove caller's directory */
      },
    }
  }

  const sameContainerUid = isContainerUid10001()
  const stageDirMode = sameContainerUid ? 0o700 : 0o755
  const stageFileMode = sameContainerUid ? 0o600 : 0o644
  const rawStageDir = mkdtempSync(join(tmpdir(), 'kovo-sdk-'))
  chmodSync(rawStageDir, stageDirMode)
  const mountDir = realpathSync(rawStageDir)
  try {
    for (const file of available) {
      const dstPath = join(mountDir, file.name)
      copyFileSync(file.fullPath, dstPath)
      chmodSync(dstPath, stageFileMode)
    }
  } catch (error) {
    try {
      rmSync(mountDir, { recursive: true, force: true })
    } catch {
      /* ignore */
    }
    throw error
  }
  host.trackLiveStagedRepoDir(mountDir)
  let cleaned = false
  return {
    mountDir,
    staged: true,
    cleanup() {
      if (cleaned) return
      cleaned = true
      host.liveStagedRepoDirs.delete(mountDir)
      try {
        rmSync(mountDir, { recursive: true, force: true })
      } catch {
        /* best-effort */
      }
    },
  }
}

/**
 * The worker image predates the SDK, so the host stages it per call. This keeps the container
 * filesystem immutable and makes the SDK version auditable alongside the verifier that ran it.
 */
export function readVerifySdkFiles(dir: string): Array<{ name: string; content: string }> {
  const files: Array<{ name: string; content: string }> = []
  for (const name of verifySdkFiles) {
    const path = join(dir, name)
    if (!existsSync(path)) continue
    if (statSync(path).size > 256 * 1024)
      throw new Error('kovo_verify SDK file exceeds the size limit.')
    files.push({ name, content: readFileSync(path, 'utf8') })
  }
  if (files.length === 0) throw new Error('kovo_verify SDK files are unavailable on this host.')
  return files
}

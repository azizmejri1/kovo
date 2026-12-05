/**
 * Linux Docker worker backend facade (Council 15 split). The mechanism lives in `worker-backend-{types,docker,
 * helpers,exec,session}.ts`; this module is the single host-policy root: it owns every `process.env` read, the
 * process-exit live-resource ledger, owner-PID liveness, the container-create argument builder, and the stale
 * container reaper, injects them as one `WorkerHost`, and re-exports the unchanged public surface.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, chownSync, existsSync, lstatSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import type { z } from 'zod'
import type { AnalyzerName } from '../../../../worker/analyzers.ts'
import { isSensitiveRepoEntry } from '../../safety-primitives.ts'
import { resolveAppAsset } from '../app-paths.ts'
import { PTC_CONTAINER_DIR, ptcExecRequestSchema, ptcExecResultSchema, type PtcExecRequest, type PtcExecResult } from '../tools/ptc-rpc.ts'
import { SANDBOX_RUNTIMES } from './runtimes/index.ts' // W1-C SandboxRuntime SPI registry (docker + process)
import { WORKER_IPC_CONTAINER_DIR } from './worker-ipc.ts'
import { VERIFY_ROOT_CONTAINER_DIR } from './run-container-pool.ts'
import {
  VERIFY_RPC_CONTAINER_DIR, VERIFY_RPC_CONTEXT_ENV, VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV, VERIFY_RPC_TOKEN_NAME,
} from '../../core/ports/runtime-and-boundary.ts'
import { prepareVerifyScript } from '../../verify/rpc/verify-rpc.ts'
import * as sandboxDocker from './worker-backend-docker.ts'
import { clamp, formatWorkerFailure, isContainerUid10001 } from './worker-backend-docker.ts'
import * as sandboxHelpers from './worker-backend-helpers.ts'
import { MAX_WARM_POOL_CAPACITY } from './worker-backend-helpers.ts'
import type { LinuxWorkerBackendInput } from './worker-backend-exec.ts'
import { WorkerSessionBackend } from './worker-backend-session.ts'
import {
  DEFAULT_FOREIGN_OWNER_TTL_MS, DEFAULT_STALE_CREATED_MS, WORKER_OWNER_PID_LABEL, WORKER_OWNER_PID_NS_LABEL, WORKER_OWNER_START_TIME_LABEL,
  WORKER_POOL_INSTANCE_LABEL, assignmentNamespace, cellNamespace, createdAtNamespace, maxDockerStderrBytes, runNamespace, sessionNamespace,
  normalizeReposDirKey, warmNamespace, workerNamespace, workerOptionsSignature, type callGraphSinkKindSchema,
  type AstVerifyRequest, type AstVerifyResult, type CallGraphRequest, type CallGraphResult, type ContainerArgsInput, type DockerRunner,
  type DoodScratchConfig, type OfflineScriptRequest, type OfflineScriptResult, type PreparedReadableMount, type PreparedReposMount,
  type InstalledLiveExitHooks, type LiveExitHookOptions, type SastEngine, type SastFinding, type SastScanRequest, type SastScanResult,
  type SastSeverity, type SharedWarmPoolInput, type StageReposLimits, type VerifyScriptRequest,
  type VerifyScriptResult, type WorkerContainerStats, type WorkerHost, type WorkerJob, type WorkerResult, type WorkerSessionOptions,
} from './worker-backend-types.ts'

export {
  BoundedLineDecoder, DEFAULT_FOREIGN_OWNER_TTL_MS, MAX_WORKER_LINE_BYTES, MAX_WORKER_OUTPUT_BYTES, WORKER_OWNER_PID_LABEL,
  WORKER_OWNER_PID_NS_LABEL, WORKER_OWNER_START_TIME_LABEL, WORKER_POOL_INSTANCE_LABEL,
  astVerifyRequestSchema, astVerifyResultSchema, callGraphRequestSchema, callGraphResultSchema,
  callGraphSinkKindSchema, offlineScriptRequestSchema, offlineScriptResultSchema, sastEngineSchema, sastFindingSchema,
  sastScanRequestSchema, sastScanResultSchema, sastSeveritySchema, verifyScriptRequestSchema, verifyScriptResultSchema,
  workerOptionsSignature, WorkerOutputStreamError,
} from './worker-backend-types.ts'
export type {
  AstVerifyRequest, AstVerifyResult, CallGraphRequest, CallGraphResult, DockerRunner, DoodScratchConfig, OfflineScriptRequest,
  OfflineScriptResult, PreparedReadableMount, PreparedReposMount, SastEngine, SastFinding, SastScanRequest, SastScanResult, SastSeverity,
  StageReposLimits, VerifyScriptRequest, VerifyScriptResult, WorkerContainerStats, WorkerJob, WorkerResult, WorkerSessionOptions,
} from './worker-backend-types.ts'
export type { InstalledLiveExitHooks, LiveExitHookOptions, LiveExitHookTarget } from './worker-backend-types.ts'
export { DOCKER_VERIFY_MAX_CEILING, DOCKER_VERIFY_RAM_GB_PER_SLOT, DockerVerifySemaphore, formatWorkerFailure } from './worker-backend-docker.ts'
export { DEFAULT_MAX_STAGE_BYTES, DEFAULT_MAX_STAGE_DEPTH, DEFAULT_MAX_STAGE_FILES, RepoStagingQuotaExceededError } from './worker-backend-helpers.ts'
export { MAX_WARM_POOL_CAPACITY }
export { MAX_ACTIVE_WARM_POOLS } from './worker-backend-exec.ts'
export { ptcExecRequestSchema, ptcExecResultSchema, type PtcExecRequest, type PtcExecResult }
import type * as WorkerProtocol from '../../../../worker/protocol.ts' // compile-time host <-> worker wire parity only (erased at runtime)
type _WorkerProtocolParity = WorkerProtocol.AssertProtocolParity<[WorkerProtocol.ProtocolParity<WorkerJob, WorkerProtocol.WorkerJob>, WorkerProtocol.ProtocolParity<WorkerResult, WorkerProtocol.WorkerResult>, WorkerProtocol.ProtocolParity<SastEngine, WorkerProtocol.SastEngine>, WorkerProtocol.ProtocolParity<SastSeverity, WorkerProtocol.SastSeverity>, WorkerProtocol.ProtocolParity<SastFinding, WorkerProtocol.SastFinding>, WorkerProtocol.ProtocolParity<SastScanRequest, WorkerProtocol.SastScanRequest>, WorkerProtocol.ProtocolParity<SastScanResult, WorkerProtocol.SastScanResult>, WorkerProtocol.ProtocolParity<OfflineScriptRequest, WorkerProtocol.OfflineScriptRequest>, WorkerProtocol.ProtocolParity<OfflineScriptResult, WorkerProtocol.OfflineScriptResult>, WorkerProtocol.ProtocolParity<VerifyScriptRequest, WorkerProtocol.HostVerifyScriptRequest>, WorkerProtocol.ProtocolParity<VerifyScriptResult, WorkerProtocol.VerifyScriptResult>, WorkerProtocol.ProtocolParity<PtcExecRequest, WorkerProtocol.HostPtcExecRequest>, WorkerProtocol.ProtocolParity<PtcExecResult, WorkerProtocol.PtcExecResult>, WorkerProtocol.ProtocolParity<AstVerifyRequest, WorkerProtocol.AstVerifyRequest>, WorkerProtocol.ProtocolParity<AstVerifyResult, WorkerProtocol.AstVerifyResult>, WorkerProtocol.ProtocolParity<CallGraphRequest, WorkerProtocol.CallGraphRequest>, WorkerProtocol.ProtocolParity<CallGraphResult, WorkerProtocol.HostCallGraphResult>, WorkerProtocol.ProtocolParity<z.infer<typeof callGraphSinkKindSchema>, WorkerProtocol.CallGraphSinkKind>]>

/** Read current process PID namespace (`pid:[...]`), or `null` when `/proc` is unavailable. */
export function currentPidNamespace(): string | null {
  try {
    const link = readlinkSync('/proc/self/ns/pid').trim()
    return link || null
  } catch {
    return null
  }
}

/** Read process start ticks (field 22 of `/proc/<pid>/stat`), or `null` when unavailable. */
export function readProcStartTicks(pid: number | 'self' = 'self'): string | null {
  try {
    const raw = readFileSync(`/proc/${pid}/stat`, 'utf8')
    const closeParen = raw.lastIndexOf(')')
    if (closeParen < 0) return null
    const rest = raw.slice(closeParen + 1).trim().split(/\s+/)
    const startTicks = rest[19]
    return startTicks && /^\d+$/.test(startTicks) ? startTicks : null
  } catch {
    return null
  }
}

function normalizeDockerLabel(raw: string | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed === '<no value>') return null
  return trimmed
}

/**
 * Return `true` if host `pid` is still alive, `false` when definitely dead (`ESRCH`).
 * `EPERM` means the process exists under another UID, so we fail safe and treat it as alive.
 */
export function isOwnerPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code
    if (code === 'ESRCH') return false
    return true
  }
}

/**
 * Namespace-safe owner liveness check (H-31):
 * - Returns `true` when the owner is provably dead in the **same** PID namespace
 *   (`ESRCH` or recycled PID whose `/proc/<pid>/stat` start time changed).
 * - Returns `false` when the owner is alive in the **same** PID namespace.
 * - Returns `null` when the container belongs to a **foreign** PID namespace (e.g. host CLI vs
 *   DooD container) so callers fall back to a foreign TTL instead of misreading `ESRCH`.
 */
export function isOwnerProvablyDead(
  owner: { pid: number; pidNs?: string | null; startTime?: string | null },
  options: {
    currentPidNs?: string | null
    isPidAlive?: (pid: number) => boolean
    readPidStartTime?: (pid: number) => string | null
  } = {},
): boolean | null {
  const pidNs = normalizeDockerLabel(owner.pidNs ?? undefined)
  const currentNs = options.currentPidNs !== undefined ? options.currentPidNs : currentPidNamespace()
  if (pidNs !== null && (!currentNs || pidNs !== currentNs)) {
    return null
  }
  const checkAlive = options.isPidAlive ?? isOwnerPidAlive
  if (!checkAlive(owner.pid)) return true
  const expectedStart = normalizeDockerLabel(owner.startTime ?? undefined)
  if (expectedStart !== null) {
    const readStart = options.readPidStartTime ?? readProcStartTicks
    const liveStart = readStart(owner.pid)
    if (liveStart !== null && liveStart !== expectedStart) return true
  }
  return false
}

function parseOwnerPid(raw: string | undefined): number | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) return null
  const pid = Number(trimmed)
  return Number.isSafeInteger(pid) && pid > 0 ? pid : null
}
const processSessionId = randomUUID()
const liveContainers = new Set<string>()
const liveStagedRepoDirs = new Set<string>()
/** Process-scoped label value carried by every worker container (test/diagnostic seam). */
export function workerProcessSessionId() {
  return processSessionId
}
let liveExitHookInstalled = false
function removeLiveStagedRepoDirs() {
  for (const dir of [...liveStagedRepoDirs]) {
    try { rmSync(dir, { recursive: true, force: true }) } catch { /* best-effort */ }
    liveStagedRepoDirs.delete(dir)
  }
}
function removeLiveContainers(budgetMs = 4_000) {
  const deadline = Date.now() + budgetMs
  let env: NodeJS.ProcessEnv | undefined
  try { env = dockerEnv() } catch { env = undefined }
  for (const container of [...liveContainers]) {
    const remaining = deadline - Date.now()
    if (remaining <= 0) break
    try { spawnSync('docker', ['container', 'rm', '--force', container], { stdio: 'ignore', ...(env ? { env } : {}), timeout: Math.min(5_000, remaining) }) } catch { /* best-effort */ }
    liveContainers.delete(container)
  }
  removeLiveStagedRepoDirs()
}
/** Explicit shutdown-coordinator hook to reap tracked worker containers & staged repo dirs. */
export function cleanupLiveWorkerResources(budgetMs = 2_000): void {
  removeLiveContainers(budgetMs)
}

/**
 * Install bounded container/tempdir cleanup hooks on `exit`, `SIGTERM`, and `SIGINT`.
 *
 * Uses `prependOnceListener` on signals and only terminates the process when no other sibling
 * listener remains registered for that signal, so graceful HTTP server, SQLite WAL, and LabRunner
 * shutdown handlers always run without preemption.
 */
export function installLiveExitHooks(options: LiveExitHookOptions = {}): InstalledLiveExitHooks {
  const cleanup = options.cleanup ?? removeLiveContainers
  const exit = options.exit ?? (code => process.exit(code))
  const target = options.target ?? process

  const onExit = () => cleanup(1_500)
  const makeSignalHandler = (signal: 'SIGTERM' | 'SIGINT', exitCode: number) => () => {
    cleanup(2_000)
    if (target.listenerCount(signal) === 0) {
      exit(exitCode)
    }
  }
  const onSigterm = makeSignalHandler('SIGTERM', 143)
  const onSigint = makeSignalHandler('SIGINT', 130)

  target.once('exit', onExit)
  target.prependOnceListener('SIGTERM', onSigterm)
  target.prependOnceListener('SIGINT', onSigint)

  return {
    dispose() {
      target.removeListener('exit', onExit)
      target.removeListener('SIGTERM', onSigterm)
      target.removeListener('SIGINT', onSigint)
    },
  }
}

function ensureLiveExitHooks() {
  if (liveExitHookInstalled) return
  liveExitHookInstalled = true
  // Remove any container this process created but did not get to start/close
  // (for example an aborted session between `docker create` and `docker start`,
  // or a Playwright-owned server terminated with SIGTERM). Shutdown cleanup is strictly bounded so
  // a slow/unreachable Docker daemon can never block process exit (and E2E teardown).
  installLiveExitHooks()
}
function trackLiveContainer(name: string) {
  liveContainers.add(name)
  ensureLiveExitHooks()
}
function trackLiveStagedRepoDir(dir: string) {
  liveStagedRepoDirs.add(dir)
  ensureLiveExitHooks()
}

/** The single host binding injected into the mechanism modules (live `process.env` + exit ledger + host policy). */
const workerHost: WorkerHost = {
  env: process.env,
  processSessionId,
  liveContainers,
  liveStagedRepoDirs,
  trackLiveContainer,
  trackLiveStagedRepoDir,
  dockerCliRunner: docker,
  workerContainerCreateArgs,
  inspectWorkerImageIdentity: imageRef => inspectWorkerImageIdentitySync(imageRef),
  sharedWarmPool: input => sharedWarmPool(input),
  dockerEnv: () => dockerEnv(),
  dockerVerifyHardwareCap: () => computeDockerVerifyHardwareCap(),
  warmWorkersEnabled: () => warmWorkersEnabled(),
  warmPoolCapacity: () => warmPoolCapacity(),
  ensureWorkerImageAvailable: (image, dockerRunner, signal) => ensureWorkerImageAvailable(image, dockerRunner, signal),
  prepareReposMount: (reposDir, options) => prepareReposMount(reposDir, options),
  prepareVerifyScript: (rawCode, runtime, defaultTitle) => prepareVerifyScript(rawCode, runtime, defaultTitle),
  readVerifySdkFiles: () => readVerifySdkFiles(),
  makeOneShotIpcDir: sessionId => makeOneShotIpcDir(sessionId),
  isSensitiveRepoEntry,
  resolveWorkerImage: explicitImage => resolveWorkerImage(explicitImage),
}
const workerName = /^kovo-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/
/** Process session label stamped on every worker container. */
export const WORKER_SESSION_LABEL = sessionNamespace

export interface WorkerSession extends Partial<AsyncDisposable> {
  readonly ptcHostDir?: string
  stage(name: string, content: string, signal: AbortSignal): Promise<string>
  exec(command: string, outputs: string[], signal: AbortSignal, timeoutMs?: number): Promise<WorkerResult>
  analyze(tool: AnalyzerName, args: Record<string, unknown>, signal: AbortSignal): Promise<Record<string, unknown>>
  sast(req: SastScanRequest, signal: AbortSignal): Promise<SastScanResult>
  runScript(req: OfflineScriptRequest, signal: AbortSignal): Promise<OfflineScriptResult>
  /** Layer-3 `kovo_verify` script; claims are oracle-checked host-side. */
  verifyScript?(req: VerifyScriptRequest, signal: AbortSignal): Promise<VerifyScriptResult>
  ptcExec?(req: PtcExecRequest, signal: AbortSignal): Promise<PtcExecResult>
  verifyStaticAst(req: AstVerifyRequest, signal: AbortSignal): Promise<AstVerifyResult>
  callGraph?(req: CallGraphRequest, signal: AbortSignal): Promise<CallGraphResult>
  close(): Promise<void> // `[Symbol.asyncDispose]` (when present) = idempotent `close()` for `RunScope.use` reaping.
}

export interface WorkerBackend {
  run(job: WorkerJob, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerResult>
  openSession(assignmentId: string, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession>
  verifyStaticAst(assignmentId: string, req: AstVerifyRequest, signal: AbortSignal, options?: WorkerSessionOptions): Promise<AstVerifyResult>
  /** Container image tag used by this backend (container-visible isolation input for warm-pool keying). */
  readonly workerImage?: string
  /** Immutable Docker image digest/ID (`sha256:...`), or `null` when unavailable. */
  readonly workerImageId?: string | null
  /** Build-time `kovo.worker.source_hash` LABEL from the worker image, or `null` when unavailable. */
  readonly workerSourceHash?: string | null
  /** Container-reuse counters (diagnostic seam; optional for test/fake backends). */
  containerStats?(): WorkerContainerStats | undefined
  /** Size the warm idle pool to the run's worker-slot count (one container per slot). */
  setWarmCapacity?(slots: number): void
  /**
   * Install the run's pool policy (run identity + container-visible mount/image policy, plus
   * optional read-only repo mount). A changed policy discards idle containers instead of reusing
   * them across runs, tenants, or repo mounts.
   */
  setWarmPoolPolicy?(policy: string, options?: { reposDir?: string }): void
  /** Evict and close all warm-pool containers/leases owned by `runId` on run disposal. */
  evictRunWarmPool?(runId: string): Promise<void>
  /** Remove idle warm containers on teardown instead of leaving them on the host. */
  closeWarmPool?(): Promise<void>
}

/** Hardware concurrency cap for CPU/RAM-bound Docker verification containers (`max(1, min(cpu, floor(availGb / 1.0)))`). */
export function computeDockerVerifyHardwareCap(input: {
  cpuCount?: number; availMemBytes?: number; ceiling?: number; env?: NodeJS.ProcessEnv
} = {}): number {
  return sandboxDocker.computeDockerVerifyHardwareCap({ ...input, env: input.env ?? process.env })
}
export function dockerHost(env: NodeJS.ProcessEnv = process.env): string { return sandboxDocker.dockerHost(env) }
export function dockerEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return {
    PATH: env.PATH,
    DOCKER_HOST: dockerHost(env),
    XDG_RUNTIME_DIR: env.XDG_RUNTIME_DIR,
  }
}
export function resolveDoodScratchConfig(env: NodeJS.ProcessEnv = process.env): DoodScratchConfig | null {
  return sandboxDocker.resolveDoodScratchConfig(env)
}
export function prepareSessionScratchDir(sessionId: string, subdir?: string, env: NodeJS.ProcessEnv = process.env): string {
  return sandboxDocker.prepareSessionScratchDir(sessionId, subdir, env)
}
export function resolveDoodMountArg(
  containerPath: string,
  targetPath: string,
  options: { readonly?: boolean; env?: NodeJS.ProcessEnv } = {},
): string {
  return sandboxDocker.resolveDoodMountArg(containerPath, targetPath, { ...options, env: options.env ?? process.env })
}
export function workerAutoPullEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env.KOVO_WORKER_AUTO_PULL?.trim().toLowerCase()
  return raw === '1' || raw === 'true' || raw === 'yes' || raw === 'on'
}
export async function ensureWorkerImageAvailable(
  image: string,
  dockerRunner: DockerRunner,
  signal: AbortSignal,
  options: { env?: NodeJS.ProcessEnv; pullTimeoutMs?: number } = {},
): Promise<void> {
  const env = options.env ?? process.env
  if (!workerAutoPullEnabled(env)) return
  return sandboxDocker.pullWorkerImageIfMissing(image, dockerRunner, signal, { env, pullTimeoutMs: options.pullTimeoutMs })
}
/**
 * Resolve the supplementary host GID passed to `--group-add` so non-root container UID `10001`
 * can access group-scoped (`0o750`/`0o770`/`0o640`/`0o660`) RPC/IPC mounts without world bits.
 * Returns `null` when host runs as UID `10001` (owner-only `0o700`/`0o600`), root (`uid=0`),
 * or when no positive non-root GID is available (never emits `--group-add 0`).
 */
export function resolveWorkerSharedGid(env: NodeJS.ProcessEnv = process.env): number | null {
  return sandboxDocker.resolveWorkerSharedGid(env)
}

/** Per-container host tmpfs (or DooD scratch) dir mounted at `/kovo-ipc` (one-shot and `--session`). */
function makeOneShotIpcDir(sessionId?: string, env: NodeJS.ProcessEnv = process.env): { ipcDir: string; cleanupDir: string } {
  const hostUid = typeof process.getuid === 'function' ? process.getuid() : -1
  const ownerOnly = isContainerUid10001() || hostUid === 0
  const ipcMode = ownerOnly ? 0o700 : 0o770
  const dood = resolveDoodScratchConfig(env)
  if (dood) {
    const sid = sessionId ?? `ipc-${randomUUID()}`
    const ipcDir = prepareSessionScratchDir(sid, 'ipc', env)
    chmodSync(ipcDir, ipcMode)
    if (hostUid === 0) { try { chownSync(ipcDir, 10001, 10001) } catch { /* non-fatal */ } }
    return { ipcDir, cleanupDir: ipcDir }
  }
  const base = existsSync('/dev/shm') ? '/dev/shm' : tmpdir()
  const dir = mkdtempSync(join(base, 'kovo-ipc-'))
  chmodSync(dir, ipcMode)
  if (hostUid === 0) { try { chownSync(dir, 10001, 10001) } catch { /* non-fatal */ } }
  return { ipcDir: dir, cleanupDir: dir }
}

/** Worker image resolution: explicit input, then `KOVO_WORKER_IMAGE`, then the pinned default tag. */
function resolveWorkerImage(explicitImage: string | undefined, env: NodeJS.ProcessEnv = process.env): string {
  const image = 'kovo-worker:v4'
  return explicitImage ?? (env.KOVO_WORKER_IMAGE?.trim() || image)
}

function resolveVerifySdkDir(sdkDir?: string): string {
  return sdkDir ?? process.env.KOVO_VERIFY_SDK_DIR ?? resolveAppAsset('worker/kovo_verify', import.meta.url)
}

/**
 * Validate and prepare the `kovo_verify` SDK directory for container UID `10001` readability.
 * Under restrictive host `umask 0077` (e.g. `0o700` dir / `0o600` `kovo_verify.ts`), stages a
 * clean copy in `tmpdir()` with explicit `0o755` directory and `0o644` file permissions without
 * modifying host file modes, and tracks it for process-exit cleanup.
 */
export function prepareVerifySdkMount(sdkDir?: string): PreparedReadableMount {
  return sandboxDocker.prepareVerifySdkMount(workerHost, resolveVerifySdkDir(sdkDir))
}

/**
 * The worker image predates the SDK, so the host stages it per call. This keeps the container
 * filesystem immutable and makes the SDK version auditable alongside the verifier that ran it.
 */
export function readVerifySdkFiles(sdkDir?: string): Array<{ name: string; content: string }> {
  return sandboxDocker.readVerifySdkFiles(resolveVerifySdkDir(sdkDir))
}

function docker(args: string[], signal: AbortSignal, input?: string) {
  signal.throwIfAborted()
  return new Promise<string>((resolve, reject) => {
    const cli = spawn('docker', args, {
      signal,
      env: dockerEnv(),
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    const chunks: Buffer[] = []
    let size = 0
    const stderrChunks: Buffer[] = []
    let stderrBytes = 0
    const limit = 16 * 1024 * 1024
    cli.stdout.on('data', (chunk: Buffer) => {
      size += chunk.length
      if (size > limit) {
        cli.kill()
        reject(new Error('Worker output exceeded its limit.'))
      } else chunks.push(chunk)
    })
    cli.stderr.on('data', (chunk: Buffer) => {
      if (stderrBytes >= maxDockerStderrBytes) return
      const remaining = maxDockerStderrBytes - stderrBytes
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
      stderrChunks.push(slice)
      stderrBytes += slice.length
    })
    cli.stdin.on('error', () => { /* Early exit closes stdin. */ })
    cli.stdin.end(input)
    cli.once('error', error => reject(signal.aborted ? signal.reason : error))
    cli.once('close', code => {
      if (code === 0) resolve(Buffer.concat(chunks).toString('utf8'))
      else {
        const stderr = Buffer.concat(stderrChunks).toString('utf8')
        if (process.env.KOVO_WORKER_DEBUG === '1') {
          console.error('[worker-docker]', args.slice(0, 3).join(' '), 'exit', code, stderr.trim().split('\n').slice(0, 2).join(' | '))
        }
        reject(new Error(formatWorkerFailure(stderr, code)))
      }
    })
  })
}


/** The real CLI executor, exported so Docker-gated tests can wrap it (e.g. force a start failure). */
export const dockerCliRunner: DockerRunner = docker

export function stageReadableReposTree(
  resolvedRoot: string,
  targetDir?: string,
  options?: StageReposLimits & { env?: NodeJS.ProcessEnv; onTargetResolved?: (mountDir: string) => void },
): { mountDir: string; excludedCount: number; stagedBytes: number; stagedFiles: number } {
  return sandboxHelpers.stageReadableReposTree(workerHost, resolvedRoot, targetDir, options)
}

/**
 * Validate and prepare a host `reposDir` for a read-only `/repos` bind mount into the non-root
 * Docker worker (`UID 10001`). Always stages an isolated immutable snapshot via
 * `stageReadableReposTree` — never direct-mounting the live mutable host checkout directory —
 * with explicit container-readable permissions (`0o755`/`0o644` on host, `0o700`/`0o600` when
 * running as UID 10001) while stripping `.git`, `node_modules`, symlinks, and sensitive files
 * (`.env`, keys, tokens) and leaving original host files completely unmodified.
 */
export function prepareReposMount(
  reposDir?: string,
  doodOptions?: StageReposLimits & { sessionId?: string; env?: NodeJS.ProcessEnv },
): PreparedReposMount | null {
  if (!reposDir) return null
  if (/[\0,\r\n]/.test(reposDir)) {
    throw new Error('Invalid repository mount path.')
  }
  if (!existsSync(reposDir)) return null
  const st = statSync(reposDir)
  if (!st.isDirectory()) {
    throw new Error('Repository mount path must be an existing directory.')
  }
  const resolved = realpathSync(reposDir)
  if (/[\0,\r\n]/.test(resolved)) {
    throw new Error('Invalid resolved repository mount path.')
  }
  const env = doodOptions?.env ?? process.env
  const stageLimits = sandboxHelpers.resolveStageLimits({ ...doodOptions, env })
  const dood = resolveDoodScratchConfig(env)
  const stageTarget = dood
    ? prepareSessionScratchDir(doodOptions?.sessionId ?? `repos-${randomUUID()}`, 'repos', env)
    : undefined
  let trackedMountDir: string | undefined
  let mountDir: string
  let excludedCount: number
  try {
    ({ mountDir, excludedCount } = stageReadableReposTree(resolved, stageTarget, {
      env,
      maxBytes: stageLimits.maxBytes,
      maxFiles: stageLimits.maxFiles,
      maxInodes: stageLimits.maxInodes,
      maxDepth: stageLimits.maxDepth,
      onTargetResolved: dir => {
        trackedMountDir = dir
        trackLiveStagedRepoDir(dir)
      },
    }))
  } catch (error) {
    if (trackedMountDir) liveStagedRepoDirs.delete(trackedMountDir)
    throw error
  }
  let cleaned = false
  return {
    mountDir,
    staged: true,
    excludedCount,
    cleanup() {
      if (cleaned) return
      cleaned = true
      liveStagedRepoDirs.delete(mountDir)
      sandboxDocker.cleanupSessionSubdir(mountDir, env)
    },
  }
}

function resolveReposMountArgs(reposDir?: string, env?: NodeJS.ProcessEnv): string[] {
  if (!reposDir) return []
  if (/[\0,\r\n]/.test(reposDir)) {
    throw new Error('Invalid repository mount path.')
  }
  if (!existsSync(reposDir)) return []
  const st = statSync(reposDir)
  if (!st.isDirectory()) {
    throw new Error('Repository mount path must be an existing directory.')
  }
  const resolved = realpathSync(reposDir)
  if (/[\0,\r\n]/.test(resolved)) {
    throw new Error('Invalid resolved repository mount path.')
  }
  return ['--mount', resolveDoodMountArg(resolved, '/repos', { readonly: true, env })]
}

/**
 * Ensure a host verification RPC mount directory and its expected IPC artifacts (`token`,
 * `context.json`, `verify.sock`) are traversable/accessible by non-root container UID `10001`
 * even when created under a restrictive host `umask 0077`.
 */
export function ensureRpcMountReadable(rpcDir: string): string {
  if (/[\0,\r\n]/.test(rpcDir)) throw new Error('Invalid verification RPC mount path.')
  if (!existsSync(rpcDir)) throw new Error('Verification RPC mount path does not exist.')
  const st = statSync(rpcDir)
  if (!st.isDirectory()) throw new Error('Verification RPC mount path must be a directory.')
  const resolved = realpathSync(rpcDir)
  if (/[\0,\r\n]/.test(resolved)) throw new Error('Invalid resolved verification RPC mount path.')

  const hostUid = typeof process.getuid === 'function' ? process.getuid() : -1
  const ownerOnly = isContainerUid10001() || hostUid === 0
  const dirMode = ownerOnly ? 0o700 : 0o750
  const fileMode = ownerOnly ? 0o600 : 0o640
  const sockMode = ownerOnly ? 0o600 : 0o660
  chmodSync(resolved, dirMode)
  if (hostUid === 0) { try { chownSync(resolved, 10001, 10001) } catch { /* non-fatal */ } }
  for (const name of [VERIFY_RPC_TOKEN_NAME, VERIFY_RPC_CONTEXT_NAME]) {
    const filePath = join(resolved, name)
    if (!existsSync(filePath)) continue
    const fileStat = lstatSync(filePath)
    if (fileStat.isFile()) {
      chmodSync(filePath, fileMode)
      if (hostUid === 0) { try { chownSync(filePath, 10001, 10001) } catch { /* non-fatal */ } }
    }
  }
  const socketPath = join(resolved, VERIFY_RPC_SOCKET_NAME)
  if (existsSync(socketPath)) {
    const sockStat = lstatSync(socketPath)
    if (sockStat.isSocket() || sockStat.isFile()) {
      chmodSync(socketPath, sockMode)
      if (hostUid === 0) { try { chownSync(socketPath, 10001, 10001) } catch { /* non-fatal */ } }
    }
  }
  return resolved
}

/**
 * Mount the per-session verification RPC directory read-only at `/kovo-rpc`. The socket is
 * the only egress a `--network none` verification script needs; the rest of the container stays
 * read-only and the script never receives a persona credential (Layer 1 injects it).
 */
function resolveRpcMountArgs(rpcDir?: string, env?: NodeJS.ProcessEnv): string[] {
  if (!rpcDir) return []
  const resolved = ensureRpcMountReadable(rpcDir)
  return [
    '--mount', resolveDoodMountArg(resolved, VERIFY_RPC_CONTAINER_DIR, { readonly: true, env }),
    '--env', `${VERIFY_RPC_SOCKET_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_SOCKET_NAME}`,
    '--env', `${VERIFY_RPC_TOKEN_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_TOKEN_NAME}`,
    '--env', `${VERIFY_RPC_CONTEXT_ENV}=${VERIFY_RPC_CONTAINER_DIR}/${VERIFY_RPC_CONTEXT_NAME}`,
  ]
}

/**
 * The single container-create argument builder (cold and warm-pool containers share it, so
 * security flags can never drift between the two paths).
 */
export function workerContainerCreateArgs(input: ContainerArgsInput): string[] {
  // Default 1536m RAM, 2.0 CPU, 256 PIDs (ceiling: 4096m / 4.0 / 384)
  const options = input.options
  const memoryMb = Math.round(clamp(options?.memoryMb, 1536, 512, 4096))
  const cpus = Number(clamp(options?.cpus, 2.0, 0.5, 4.0).toFixed(2))
  const pidsLimit = Math.round(clamp(options?.pidsLimit, 256, 64, 384))
  const tmpfsMb = Math.round(clamp(options?.tmpfsMb, 128, 64, 512))
  const ownerPidNs = input.ownerPidNs !== undefined ? input.ownerPidNs : currentPidNamespace()
  const ownerStartTime = input.ownerStartTime !== undefined ? input.ownerStartTime : readProcStartTicks('self')
  const sessionId = input.sessionId ?? processSessionId
  const sharedGid = resolveWorkerSharedGid(input.env)
  return [
    // No `--rm`: Docker's automatic removal races the explicit `rm --force` below and the
    // daemon answers "removal of container ... is already in progress", which previously
    // surfaced as a failed worker session. Explicit removal is the single mechanism.
    'container', 'create', '--name', input.name, '--interactive', '--pull', 'never',
    '--network', 'none', '--user', '10001:10001',
    ...(sharedGid !== null ? ['--group-add', String(sharedGid)] : []),
    '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--pids-limit', String(pidsLimit),
    '--cpus', String(cpus),
    '--memory', `${memoryMb}m`, '--memory-swap', `${memoryMb}m`,
    '--tmpfs', `/tmp:rw,nosuid,nodev,noexec,size=${tmpfsMb}m,mode=1777`,
    ...resolveReposMountArgs(options?.reposDir, input.env),
    ...resolveRpcMountArgs(options?.rpcMountDir, input.env),
    ...(input.verifyRootHostDir ? ['--mount', resolveDoodMountArg(realpathSync(input.verifyRootHostDir), `${VERIFY_ROOT_CONTAINER_DIR}/rpc`, { readonly: true, env: input.env })] : []),
    ...(input.ptcHostDir && !options?.rpcMountDir && !input.verifyRootHostDir ? ['--mount', resolveDoodMountArg(realpathSync(input.ptcHostDir), PTC_CONTAINER_DIR, { readonly: true, env: input.env })] : []),
    ...(input.ipcDir
      ? [
          '--mount', resolveDoodMountArg(realpathSync(input.ipcDir), WORKER_IPC_CONTAINER_DIR, { readonly: false, env: input.env }),
          '--env', `KOVO_IPC_DIR=${WORKER_IPC_CONTAINER_DIR}`,
        ]
      : []),
    '--label', `${assignmentNamespace}=` + input.assignmentId,
    '--label', `${runNamespace}=${input.runLabel}`,
    ...(input.owner ? ['--label', `${workerNamespace}=${input.owner}`] : []),
    ...(input.cell ? ['--label', `${cellNamespace}=${input.cell}`] : []),
    ...(input.warm ? ['--label', `${warmNamespace}=1`] : []),
    '--label', `${WORKER_OWNER_PID_LABEL}=${input.ownerPid ?? process.pid}`,
    ...(ownerPidNs ? ['--label', `${WORKER_OWNER_PID_NS_LABEL}=${ownerPidNs}`] : []),
    ...(ownerStartTime ? ['--label', `${WORKER_OWNER_START_TIME_LABEL}=${ownerStartTime}`] : []),
    ...(input.poolInstanceId ? ['--label', `${WORKER_POOL_INSTANCE_LABEL}=${input.poolInstanceId}`] : []),
    '--label', `${sessionNamespace}=${sessionId}`,
    '--label', `${createdAtNamespace}=` + Date.now(),
    input.image,
    ...(input.extraArgs ?? []),
  ]
}

/** Warm-pool escape hatch: `KOVO_WARM_WORKERS=0` (or false/off) disables pooling. */
export function warmWorkersEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const value = env.KOVO_WARM_WORKERS
  return value !== '0' && value !== 'false' && value !== 'off'
}

/** Idle warm containers kept per cell (one per worker slot); bounded 1..12. */
export function warmPoolCapacity(env: NodeJS.ProcessEnv = process.env): number {
  const raw = Number(env.KOVO_WARM_SLOTS)
  if (!Number.isFinite(raw) || raw <= 0) return 1
  return Math.max(1, Math.min(MAX_WARM_POOL_CAPACITY, Math.floor(raw)))
}

/**
 * Build a deterministic warm-pool isolation key strictly from container-visible state
 * (`runId`, normalized read-only `reposDir`, sorted `mountedRepos`, and container `image`).
 *
 * Host-only persona credential refresh generations MUST NEVER be hashed here: Docker worker
 * containers run `--network none` and never hold persona secrets, so credential auto-refresh
 * on the host must not tear down idle warm containers or re-stage `/repos`.
 */
export function buildWarmPoolPolicy(input: {
  runId: string
  reposDir?: string
  mountedRepos?: readonly string[]
  image?: string
}): string {
  const cleanRunId = input.runId.trim()
  const normalizedReposDir = normalizeReposDirKey(input.reposDir) ?? ''
  const normalizedRepos = [...new Set((input.mountedRepos ?? []).map(r => r.trim()).filter(Boolean))].sort()
  const normalizedImage = input.image?.trim() ?? ''
  const mountHash = createHash('sha256')
    .update(normalizedReposDir)
    .update('\0')
    .update(normalizedRepos.join('\n'))
    .update('\0')
    .update(normalizedImage)
    .digest('hex')
    .slice(0, 12)
  return `${cleanRunId}:${mountHash}`
}

/**
 * One pool per (cell, image, runLabel, owner, options) per process: Execution may construct more
 * than one backend, and a cell must not accumulate one idle container per backend.
 */
const warmPools = new Map<string, WarmWorkerPool>()
function sharedWarmPool(input: SharedWarmPoolInput): WarmWorkerPool {
  const sanitizedOptions = input.options ? { ...input.options } : undefined
  if (sanitizedOptions) {
    delete sanitizedOptions.rpcMountDir
    delete sanitizedOptions.warmPoolPolicy
    delete sanitizedOptions.runId
  }
  // Owner (tenant/workspace) and container options (including read-only reposDir) are part of the
  // key: two tenants or different repo mounts must never share an idle container.
  const key = `${input.cell}\0${input.image}\0${input.runLabel}\0${input.owner ?? ''}\0${workerOptionsSignature(sanitizedOptions)}`
  const existing = warmPools.get(key)
  if (existing && existing.state !== 'closed') {
    if (input.capacity !== undefined) existing.setCapacity(input.capacity)
    return existing
  }
  if (existing) warmPools.delete(key)
  const pool = new WarmWorkerPool({ ...input, options: sanitizedOptions, registryKey: key })
  warmPools.set(key, pool)
  return pool
}

/**
 * Best-effort warm session pool: pre-created `--session` containers, one per worker slot
 * (`setCapacity`), reused across assignments inside a run. A container is never started until a
 * session takes it; when the session ends cleanly the bridge resets `/tmp` in-band and the backend returns the
 * stopped container to the pool, so the next assignment pays only a `container start` instead of
 * a cold `create`. Any create/reuse failure permanently disables the pool and callers fall back to
 * the cold create path unchanged.
 */
export class WarmWorkerPool extends sandboxHelpers.WarmWorkerPoolCore {
  constructor(input: sandboxHelpers.WarmWorkerPoolInput) { super(input, workerHost) }

  override async close(): Promise<void> {
    if (this.registryKey && warmPools.get(this.registryKey) === this) {
      warmPools.delete(this.registryKey)
    }
    await super.close()
  }
}

/** Lazy, process-cached `docker image inspect` lookup keyed by image ref (never fabricates a mutable tag). */
const inspectedWorkerImageCache = new Map<string, { imageId: string | null; sourceHash: string | null }>()
function inspectWorkerImageIdentitySync(imageRef: string): { imageId: string | null; sourceHash: string | null } {
  const cached = inspectedWorkerImageCache.get(imageRef)
  if (cached) return cached
  let identity: { imageId: string | null; sourceHash: string | null } = { imageId: null, sourceHash: null }
  try {
    const res = spawnSync('docker', ['image', 'inspect', '--format', '{{.Id}}\t{{index .Config.Labels "kovo.worker.source_hash"}}', imageRef], { encoding: 'utf8', env: dockerEnv(), timeout: 5_000, stdio: ['ignore', 'pipe', 'ignore'] })
    if (res.status === 0 && typeof res.stdout === 'string') {
      const [rawId = '', rawHash = ''] = (res.stdout.trim().split(/\r?\n/)[0] ?? '').split('\t')
      const cleanId = normalizeDockerLabel(rawId)
      identity = { imageId: cleanId && cleanId.startsWith('sha256:') ? cleanId : null, sourceHash: normalizeDockerLabel(rawHash) }
    }
  } catch { identity = { imageId: null, sourceHash: null } }
  inspectedWorkerImageCache.set(imageRef, identity)
  return identity
}

export class LinuxWorkerBackend extends WorkerSessionBackend implements WorkerBackend {
  /** W1-C: brands the real `--network none` container backend so the `docker` SandboxRuntime advertises `session`. */
  readonly sandboxKind = 'docker' as const
  sandboxRuntime() { return SANDBOX_RUNTIMES.get('docker').create({ backend: this }) }
  private readonly staleCreatedMs: number
  private readonly foreignOwnerTtlMs: number
  private readonly ownerPidNs: string | null
  private readonly isPidAlive: (pid: number) => boolean
  private readonly readPidStartTime: (pid: number) => string | null
  private reclaiming?: Promise<void>

  constructor(input: LinuxWorkerBackendInput = {}) {
    super(input, workerHost)
    const { staleCreatedMs, foreignOwnerTtlMs, ownerPidNs, isPidAlive, readPidStartTime } = input
    this.staleCreatedMs = Math.max(0, staleCreatedMs ?? DEFAULT_STALE_CREATED_MS)
    this.foreignOwnerTtlMs = Math.max(0, foreignOwnerTtlMs ?? DEFAULT_FOREIGN_OWNER_TTL_MS)
    this.ownerPidNs = ownerPidNs !== undefined ? ownerPidNs : currentPidNamespace()
    this.isPidAlive = isPidAlive ?? isOwnerPidAlive
    this.readPidStartTime = readPidStartTime ?? readProcStartTicks
  }

  /**
   * Reclaim leftovers from earlier workers. This runs on every operation and also from
   * Execution's 30 s sweep. Ownerless backends (preflight probes, benchmark clients) must
   * sweep too: they were the ones accumulating unattributed `created` containers.
   *
   * Housekeeping is strictly best-effort: a 404/409 from a concurrent removal must never
   * fail the worker operation that happened to trigger the sweep (that surfaced as a false
   * "Verification container failed" during inline replay verification).
   */
  reclaimInactive() {
    return this.reclaiming ??= (async () => {
      try {
        if (this.owner) await this.removeInactive(this.owner)
        await this.removeStaleCreated()
      } catch (error) {
        if (process.env.KOVO_WORKER_DEBUG === '1') {
          console.error('[worker-docker] reclaim skipped:', error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160))
        }
      } finally {
        this.reclaiming = undefined
      }
    })()
  }

  /**
   * Remove kovo containers abandoned before use (`created`) or after they stopped
   * (`exited`/`dead`) — e.g. a SIGKILLed test process or a crashed CLI. Running (`Up`)
   * containers are left alone: they may belong to a concurrent stream.
   *
   * Ownership safety (H-31):
   * - Containers stamped with `kovo.owner_pid` in the **same** PID namespace are ONLY swept when
   *   that owner PID is provably dead (`ESRCH` or start-time mismatch).
   * - Containers from a **foreign** PID namespace (e.g. host CLI vs DooD container) are never
   *   probed against our local PID table and are spared until `foreignOwnerTtlMs` elapses.
   * - Legacy unlabelled containers are only swept past `staleCreatedMs`.
   */
  private async removeStaleCreated() {
    const signal = AbortSignal.timeout(5_000)
    let rows: string
    try {
      rows = await this.docker([
        'container', 'ls', '--all', '--no-trunc',
        '--filter', 'status=created', '--filter', 'status=exited', '--filter', 'status=dead',
        '--format',
        `{{.ID}}\t{{.Names}}\t{{.Label "${createdAtNamespace}"}}\t{{.CreatedAt}}\t{{.Label "${WORKER_OWNER_PID_LABEL}"}}\t{{.Label "${WORKER_POOL_INSTANCE_LABEL}"}}\t{{.Label "${WORKER_OWNER_PID_NS_LABEL}"}}\t{{.Label "${WORKER_OWNER_START_TIME_LABEL}"}}\t{{.Label "${sessionNamespace}"}}`,
      ], signal)
    } catch {
      return
    }
    const now = Date.now()
    const stale: string[] = []
    for (const row of rows.trim().split('\n')) {
      if (!row) continue
      const [id, name, createdLabel, createdAt, ownerPidLabel, _poolInst, ownerPidNs, ownerStartTime, session] = row.split('\t')
      if (!/^[a-f0-9]{64}$/.test(id) || !workerName.test(name)) continue
      // Never reap a container this process created: pool-parked idle containers sit in `created`
      // or `exited` state between assignments and are removed by the pool, not by the stale sweep.
      if (this.activeContainers.has(name) || liveContainers.has(name) || session === processSessionId) continue
      const stamped = Number(createdLabel)
      const age = Number.isFinite(stamped) && stamped > 0 ? now - stamped : now - Date.parse(createdAt)
      const ownerPid = parseOwnerPid(ownerPidLabel)
      if (ownerPid !== null) {
        const dead = isOwnerProvablyDead(
          { pid: ownerPid, pidNs: ownerPidNs, startTime: ownerStartTime },
          { currentPidNs: this.ownerPidNs, isPidAlive: this.isPidAlive, readPidStartTime: this.readPidStartTime },
        )
        if (dead === true) {
          stale.push(id)
        } else if (dead === null) {
          // Foreign PID namespace: fall back to foreign TTL instead of local kill(pid, 0).
          if (Number.isFinite(age) && age >= this.foreignOwnerTtlMs) stale.push(id)
        }
        continue
      }
      // Unlabelled legacy container: only sweep after the safe grace threshold.
      if (!Number.isFinite(age) || age < this.staleCreatedMs) continue
      stale.push(id)
    }
    if (stale.length) {
      if (process.env.KOVO_WORKER_DEBUG === '1') {
        console.error('[worker-docker] removeStaleCreated ids', stale.map(i => i.slice(0, 12)).join(','), 'rows', rows.trim().split('\n').length)
      }
      await this.docker(['container', 'rm', '--force', ...stale], signal).catch(() => undefined)
    }
  }

  private async removeInactive(owner: string) {
    const signal = AbortSignal.timeout(5_000)
    let inactive: string[] = []
    try {
      const rows = await this.docker([
        'container', 'ls', '--all', '--no-trunc', '--filter', `label=${workerNamespace}=${owner}`,
        '--format',
        `{{.ID}}\t{{.Names}}\t{{.Label "${createdAtNamespace}"}}\t{{.CreatedAt}}\t{{.Label "${sessionNamespace}"}}\t{{.Label "${WORKER_OWNER_PID_LABEL}"}}\t{{.Label "${WORKER_OWNER_PID_NS_LABEL}"}}\t{{.Label "${WORKER_OWNER_START_TIME_LABEL}"}}`,
      ], signal)
      const now = Date.now()
      inactive = rows.trim().split('\n').flatMap(row => {
        if (!row) return []
        const [id, name, createdLabel, createdAt, session, ownerPidLabel, ownerPidNs, ownerStartTime] = row.split('\t')
        if (!/^[a-f0-9]{64}$/.test(id) || !workerName.test(name)) return []
        // Never touch this process's own containers or any live sibling process's containers.
        if (this.activeContainers.has(name) || liveContainers.has(name) || session === processSessionId) return []
        const ownerPid = parseOwnerPid(ownerPidLabel)
        if (ownerPid !== null) {
          const dead = isOwnerProvablyDead(
            { pid: ownerPid, pidNs: ownerPidNs, startTime: ownerStartTime },
            { currentPidNs: this.ownerPidNs, isPidAlive: this.isPidAlive, readPidStartTime: this.readPidStartTime },
          )
          if (dead === false) return []
          if (dead === null) {
            const stamped = Number(createdLabel)
            const age = Number.isFinite(stamped) && stamped > 0 ? now - stamped : now - Date.parse(createdAt)
            return Number.isFinite(age) && age >= this.foreignOwnerTtlMs ? [id] : []
          }
          return [id]
        }
        return [id]
      })
    } catch {
      return
    }
    if (!inactive.length) return
    if (process.env.KOVO_WORKER_DEBUG === '1') {
      console.error('[worker-docker] removeInactive owner', owner.slice(0, 8), 'active', this.activeContainers.size, 'ids', inactive.map(i => i.slice(0, 12)).join(','))
    }
    await this.docker(['container', 'rm', '--force', ...inactive], signal).catch(() => undefined)
  }
}

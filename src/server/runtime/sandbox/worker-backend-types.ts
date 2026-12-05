/**
 * Worker backend contracts (Council 15 split of `worker-backend.ts`): host <-> worker wire schemas, session /
 * container option types, container labels, warm-pool keys, and the `WorkerHost` services contract the
 * `worker-backend.ts` facade injects into the sandbox mechanism modules. Import through the facade.
 */
import { realpathSync } from 'node:fs'
import { resolve as resolvePath } from 'node:path'
import { z } from 'zod'
import type { WarmWorkerPoolCore } from './worker-backend-helpers.ts'

export const pathSchema = z
  .string()
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}(?:\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}){0,3}$/)
export const outputNameSchema = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/)
const repoIdentifierSchema = z
  .string()
  .refine(
    v =>
      v === '.' ||
      (/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}(?:\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}){0,3}$/.test(v) &&
        !v.split('/').includes('..')),
    'Invalid repository identifier.',
  )
const repoRelativePathSchema = z
  .string()
  .min(1)
  .max(512)
  .refine(
    v =>
      !v.startsWith('/') &&
      !v.startsWith('\\') &&
      !/[\0\r\n]/.test(v) &&
      !v.split(/[\\/]+/).includes('..'),
    'Invalid repository-relative path.',
  )
export const workerNamespace = 'dev.kovo.workspace'
// Attribution labels: a leaked container must identify its run/assignment/session.
export const runNamespace = 'dev.kovo.run'
export const assignmentNamespace = 'dev.kovo.assignment'
export const sessionNamespace = 'dev.kovo.session'
export const createdAtNamespace = 'dev.kovo.created-at'
/** Matrix cells label every container so the cell reaper can remove exactly its own. */
export const cellNamespace = 'dev.kovo.cell'
export const warmNamespace = 'dev.kovo.warm'
/** Host PID that created/owns the container; stale sweep never reaps live-PID containers. */
export const WORKER_OWNER_PID_LABEL = 'kovo.owner_pid'
/** Linux PID namespace inode link (`pid:[...]`) of the owner process. */
export const WORKER_OWNER_PID_NS_LABEL = 'kovo.owner_pid_ns'
/** Process start time in clock ticks (`/proc/<pid>/stat` field 22) to defeat PID reuse. */
export const WORKER_OWNER_START_TIME_LABEL = 'kovo.owner_start_time'
/** Pool or backend instance id stamped on containers for ownership attribution. */
export const WORKER_POOL_INSTANCE_LABEL = 'kovo.pool_instance'
/** A container may legitimately sit in `created` only for the create→start instant. */
export const DEFAULT_STALE_CREATED_MS = 120_000
/** Foreign-namespace containers (e.g. host CLI vs DooD server) cannot use local `kill(pid, 0)`; spare until TTL. */
export const DEFAULT_FOREIGN_OWNER_TTL_MS = 30 * 60_000

export const jobSchema = z.object({
  assignmentId: z.uuid(),
  files: z.array(z.object({ name: pathSchema, content: z.string().max(2 * 1024 * 1024) })).max(128),
  command: z
    .string()
    .min(1)
    .max(16 * 1024),
  outputs: z.array(outputNameSchema).max(16),
  timeoutMs: z.number().int().min(1_000).max(120_000).optional(),
})

export const resultSchema = z.object({
  exitCode: z.number().int(),
  stdout: z.string().max(256 * 1024),
  stderr: z.string().max(256 * 1024),
  outputs: z.record(outputNameSchema, z.string().max(256 * 1024)),
  timedOut: z.boolean().optional(),
})

export const sastEngineSchema = z.enum([
  'opengrep',
  'ast-grep',
  'gitleaks',
  'trufflehog',
  'trivy-fs',
  'bandit',
])
export const sastSeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info'])

export const sastFindingSchema = z.object({
  engine: sastEngineSchema,
  ruleId: z.string().min(1).max(256),
  severity: sastSeveritySchema,
  file: z.string().max(512),
  line: z.number().int().min(0),
  endLine: z.number().int().min(0).optional(),
  message: z.string().max(1024),
  maskedPreview: z.string().max(1024),
  cwe: z.string().max(32).optional(),
})

export const sastScanRequestSchema = z.object({
  repo: repoIdentifierSchema,
  engines: z.array(sastEngineSchema).min(1).max(6),
  paths: z.array(repoRelativePathSchema).max(32).optional(),
  ruleFilter: z.string().min(1).max(128).optional(),
  timeoutMs: z.number().int().min(5_000).max(120_000).optional(),
})

export const sastScanResultSchema = z.object({
  repo: z.string(),
  enginesRun: z.array(sastEngineSchema),
  engineStatus: z.record(
    z.string(),
    z.object({
      ok: z.boolean(),
      count: z.number().int().min(0),
      durationMs: z.number().int().min(0),
      toolVersion: z.string().optional(),
      note: z.string().optional(),
    }),
  ),
  findings: z.array(sastFindingSchema),
  totalFindings: z.number().int().min(0),
  truncated: z.boolean(),
  evidencePath: z.string().optional(),
  durationMs: z.number().int().min(0),
})

export const offlineScriptRequestSchema = z.object({
  runtime: z.enum(['python', 'node']),
  code: z
    .string()
    .min(1)
    .max(256 * 1024),
  timeoutMs: z.number().int().min(1_000).max(60_000).optional(),
})
export const offlineScriptResultSchema = z.object({
  runtime: z.enum(['python', 'node']),
  exitCode: z.number().int(),
  stdout: z.string().max(256 * 1024),
  stderr: z.string().max(256 * 1024),
  durationMs: z.number().int().min(0),
  timedOut: z.boolean(),
})
export const verifyScriptRequestSchema = z.object({
  runtime: z.literal('ts'),
  code: z
    .string()
    .min(1)
    .max(256 * 1024),
  nonce: z.string().regex(/^[a-f0-9]{16,128}$/i),
  title: z.string().max(300).optional(),
  timeoutMs: z.number().int().min(1_000).max(120_000).optional(),
})
export const verifyScriptResultSchema = z.object({
  runtime: z.literal('ts'),
  exitCode: z.number().int(),
  result: z.unknown(),
  stdout: z.string().max(256 * 1024),
  stderr: z.string().max(256 * 1024),
  durationMs: z.number().int().min(0),
  timedOut: z.boolean(),
})
export const astVerifyRequestSchema = z
  .object({
    repo: repoIdentifierSchema,
    file: repoRelativePathSchema,
    startLine: z.number().int().min(1),
    endLine: z.number().int().min(1),
    engine: z.enum(['opengrep', 'ast-grep']),
    ruleOrPattern: z
      .string()
      .min(1)
      .max(32 * 1024),
    timeoutMs: z.number().int().min(5_000).max(60_000).optional(),
  })
  .refine(v => v.endLine >= v.startLine, 'endLine must be >= startLine.')
export const astVerifyResultSchema = z.object({
  verified: z.boolean(),
  engine: z.enum(['opengrep', 'ast-grep']),
  repo: z.string(),
  file: z.string(),
  startLine: z.number().int().min(1),
  endLine: z.number().int().min(1),
  matchedLines: z.array(z.number().int().min(1)),
  codeExcerpt: z.string().max(4096),
  matchCount: z.number().int().min(0),
  durationMs: z.number().int().min(0),
  reason: z.string().optional(),
})
export const callGraphSinkKindSchema = z.enum([
  'api_route',
  'server_action',
  'webhook',
  'db_query',
  'outbound_fetch',
  'redirect',
  'postmessage_iframe',
  'upload_storage',
  'auth_config',
  'other',
])
export const callGraphRequestSchema = z.object({
  repo: repoIdentifierSchema,
  paths: z.array(repoRelativePathSchema).max(32).optional(),
  maxDepth: z.number().int().min(2).max(12).optional(),
  customGuardPatterns: z.array(z.string().min(1).max(200)).max(40).optional(),
  customSanitizerPatterns: z.array(z.string().min(1).max(200)).max(40).optional(),
  customSinkPatterns: z
    .array(z.object({ pattern: z.string().min(1).max(200), sinkKind: callGraphSinkKindSchema }))
    .max(40)
    .optional(),
  timeoutMs: z.number().int().min(5_000).max(120_000).optional(),
})
export const callGraphResultSchema = z.object({
  repo: z.string(),
  filesScanned: z.number().int().min(0),
  nodes: z.array(
    z.object({
      id: z.string(),
      file: z.string(),
      line: z.number().int().min(0),
      endLine: z.number().int().min(0).optional(),
      symbol: z.string(),
      kind: z.enum(['entrypoint', 'function', 'middleware', 'sink', 'guard', 'sanitizer']),
      httpMethod: z.string().optional(),
      routePath: z.string().optional(),
      sinkKind: callGraphSinkKindSchema.optional(),
      guards: z.array(z.string()),
      sanitizers: z.array(z.string()),
      calls: z.array(z.string()),
    }),
  ),
  edges: z.array(
    z.object({
      fromId: z.string(),
      toId: z.string(),
      file: z.string(),
      line: z.number().int().min(0),
    }),
  ),
  taintPaths: z.array(
    z.object({
      entrypointId: z.string(),
      entrypointSymbol: z.string(),
      entrypointFile: z.string(),
      entrypointLine: z.number().int().min(0),
      routeOrAction: z.string(),
      httpMethod: z.string().optional(),
      sinkId: z.string(),
      sinkSymbol: z.string(),
      sinkFile: z.string(),
      sinkLine: z.number().int().min(0),
      sinkKind: callGraphSinkKindSchema,
      callChain: z.array(
        z.object({
          file: z.string(),
          line: z.number().int().min(0),
          symbol: z.string(),
          role: z.enum(['entrypoint', 'intermediate', 'guard', 'sanitizer', 'sink']),
        }),
      ),
      dominatingGuards: z.array(z.string()),
      partialGuards: z.array(z.string()),
      dominatingSanitizers: z.array(z.string()),
      isUnguardedPath: z.boolean(),
      authCheck: z.string(),
      ownershipCheck: z.string(),
      severity: z.enum(['critical', 'high', 'medium', 'low']),
      maskedSnippet: z.string(),
    }),
  ),
  evidencePath: z.string().optional(),
  durationMs: z.number().int().min(0),
})
export type WorkerJob = z.input<typeof jobSchema>
export type WorkerResult = z.output<typeof resultSchema>
export type SastEngine = z.infer<typeof sastEngineSchema>
export type SastSeverity = z.infer<typeof sastSeveritySchema>
export type SastFinding = z.infer<typeof sastFindingSchema>
export type SastScanRequest = z.input<typeof sastScanRequestSchema>
export type SastScanResult = z.output<typeof sastScanResultSchema>
export type OfflineScriptRequest = z.input<typeof offlineScriptRequestSchema>
export type OfflineScriptResult = z.output<typeof offlineScriptResultSchema>
export type VerifyScriptRequest = z.input<typeof verifyScriptRequestSchema>
export type VerifyScriptResult = z.output<typeof verifyScriptResultSchema>
export type AstVerifyRequest = z.input<typeof astVerifyRequestSchema>
export type AstVerifyResult = z.output<typeof astVerifyResultSchema>
export type CallGraphRequest = z.input<typeof callGraphRequestSchema>
export type CallGraphResult = z.output<typeof callGraphResultSchema>
export interface WorkerSessionOptions {
  reposDir?: string
  /** Optional run identifier used to share a single immutable per-run `/repos` snapshot across workers. */
  runId?: string
  memoryMb?: number
  cpus?: number
  pidsLimit?: number
  tmpfsMb?: number
  /**
   * Host directory holding the Layer-1 verification RPC socket/token/context. Mounted read-only
   * at `/kovo-rpc`; the rest of the container filesystem stays read-only.
   */
  rpcMountDir?: string
  /**
   * Optional warm-pool policy key (`${runId}:${secretEpoch}`). When provided, `openSession`
   * acquires strictly from that policy's pool and never takes a container from another run's pool.
   */
  warmPoolPolicy?: string
}

/** Container-reuse counters for one backend/pool (diagnostic seam; no secrets). */
export interface WorkerContainerStats {
  /** `container create` round-trips that succeeded (cold creates + warm prewarm). */
  created: number
  /** Sessions served by a container that had already been used at least once. */
  reused: number
  /** Sessions served in total by this backend (warm or cold). */
  sessions: number
  /** Cold `container create` calls for sessions (warm-pool misses). */
  coldSessions: number
  /** Idle warm containers currently available for the next assignment. */
  idle: number
  capacity: number
}

export type DoodScratchConfig =
  | {
      mode: 'host_bind'
      containerScratchDir: string
      hostScratchDir: string
    }
  | {
      mode: 'volume_subpath'
      containerScratchDir: string
      volumeName: string
    }

export const maxDockerStderrBytes = 8 * 1024

/** Per-line cap for worker NDJSON responses (a single flood line must not exhaust memory). */
export const MAX_WORKER_LINE_BYTES = 64 * 1024
/** Total stdout cap for a long-lived worker session. */
export const MAX_WORKER_OUTPUT_BYTES = 4 * 1024 * 1024

export class WorkerOutputStreamError extends Error {
  readonly limit: 'line' | 'total'
  constructor(limit: 'line' | 'total', message: string) {
    super(message)
    this.name = 'WorkerOutputStreamError'
    this.limit = limit
  }
}

/**
 * Bounded NDJSON line decoder for a worker container's stdout. Caps both an individual line and
 * the cumulative stream so a hostile/flooding worker cannot grow host memory without limit; the
 * session terminates on overflow instead of buffering the whole stream.
 */
export class BoundedLineDecoder {
  private pending: Buffer = Buffer.alloc(0)
  private total = 0
  private readonly maxLineBytes: number
  private readonly maxTotalBytes: number

  constructor(limits: { maxLineBytes?: number; maxTotalBytes?: number } = {}) {
    this.maxLineBytes = limits.maxLineBytes ?? MAX_WORKER_LINE_BYTES
    this.maxTotalBytes = limits.maxTotalBytes ?? MAX_WORKER_OUTPUT_BYTES
  }

  get totalBytes(): number {
    return this.total
  }

  get pendingBytes(): number {
    return this.pending.length
  }

  push(chunk: Buffer | string): string[] {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk
    this.total += buf.length
    if (this.total > this.maxTotalBytes) {
      throw new WorkerOutputStreamError(
        'total',
        `Worker output exceeded the ${this.maxTotalBytes}-byte session limit.`,
      )
    }
    const combined = this.pending.length === 0 ? buf : Buffer.concat([this.pending, buf])
    if (combined.indexOf(10) === -1 && combined.length > this.maxLineBytes) {
      throw new WorkerOutputStreamError(
        'line',
        `Worker output line exceeded the ${this.maxLineBytes}-byte line limit.`,
      )
    }
    const lines: string[] = []
    let start = 0
    for (let idx = combined.indexOf(10); idx !== -1; idx = combined.indexOf(10, start)) {
      const raw = combined.subarray(start, idx)
      if (raw.length > this.maxLineBytes) {
        throw new WorkerOutputStreamError(
          'line',
          `Worker output line exceeded the ${this.maxLineBytes}-byte line limit.`,
        )
      }
      const withoutCr =
        raw.length > 0 && raw[raw.length - 1] === 13 ? raw.subarray(0, raw.length - 1) : raw
      lines.push(withoutCr.toString('utf8'))
      start = idx + 1
    }
    this.pending = start === 0 ? combined : combined.subarray(start)
    if (this.pending.length > this.maxLineBytes) {
      throw new WorkerOutputStreamError(
        'line',
        `Worker output line exceeded the ${this.maxLineBytes}-byte line limit.`,
      )
    }
    return lines
  }
}

export interface PreparedReadableMount {
  /** Host directory guaranteed readable/traversable by container UID 10001 (`0o755` dirs / `0o644` files). */
  mountDir: string
  /** True when Kovo staged a clean container-readable copy in `tmpdir()` instead of binding directly. */
  staged: boolean
  /** Remove any temporary staged directory (idempotent no-op when `staged === false`). */
  cleanup(): void
}

export type DockerRunner = (args: string[], signal: AbortSignal, input?: string) => Promise<string>

/** Session options that change the container shape; warm containers only serve exact matches. */
export function workerOptionsSignature(options?: WorkerSessionOptions): string {
  return JSON.stringify({
    memoryMb: options?.memoryMb ?? null,
    cpus: options?.cpus ?? null,
    pidsLimit: options?.pidsLimit ?? null,
    tmpfsMb: options?.tmpfsMb ?? null,
    reposDir: options?.reposDir ?? null,
    rpcMountDir: options?.rpcMountDir ?? null,
  })
}

export interface ContainerArgsInput {
  image: string
  name: string
  assignmentId: string
  extraArgs?: string[]
  runLabel: string
  owner?: string
  cell?: string
  warm?: boolean
  ownerPid?: number
  ownerPidNs?: string | null
  ownerStartTime?: string | null
  sessionId?: string
  poolInstanceId?: string
  options?: WorkerSessionOptions
  /** Host tmpfs (or DooD scratch) dir mounted at /kovo-ipc for spilled large-output pointers. */
  ipcDir?: string
  /** Per-container host dir mounted readonly at /kovo-ptc for warm-container PTC RPC. */
  ptcHostDir?: string
  /** Per-run verify RPC root host dir mounted readonly at `/kovo-verify-root/rpc`. */
  verifyRootHostDir?: string
  /** Optional environment override for sibling-container (DooD) mount resolution. */
  env?: NodeJS.ProcessEnv
}

export interface PreparedReposMount {
  /** Host directory bind-mounted read-only at `/repos`. */
  mountDir: string
  /** True when Kovo staged a clean container-readable copy instead of binding `reposDir` directly. */
  staged: boolean
  /** Number of secret/sensitive or unsafe entries excluded while staging. */
  excludedCount: number
  /** Remove any temporary staged directory (idempotent no-op when `staged === false`). */
  cleanup(): void
}

export interface StageReposLimits {
  maxBytes?: number
  maxFiles?: number
  maxInodes?: number
  maxDepth?: number
}

export function normalizeReposDirKey(reposDir?: string): string | undefined {
  if (!reposDir) return undefined
  try {
    return realpathSync(reposDir)
  } catch {
    return resolvePath(reposDir)
  }
}

export interface RunRepoSnapshotLease {
  key: string
  runKey: string
  sourceDir: string
  prepared: PreparedReposMount
  /** Active borrowers: owning warm-pool slots + open sessions + in-flight run/verifyStaticAst calls. */
  activeLeases: number
  /** Marked true once retired by evictRunWarmPool / policy rotation / closeWarmPool; cleaned up when activeLeases hits 0. */
  retired: boolean
}

export function policyRunKey(policy: string): string {
  const idx = policy.lastIndexOf(':')
  return idx > 0 ? policy.slice(0, idx) : policy
}

export interface WarmPoolSlot {
  policy: string
  runKey: string
  pool: WarmWorkerPoolCore
  reposSource?: string
  preparedRepos?: RunRepoSnapshotLease
  warmed: boolean
  /** Concurrent in-flight `openSession` calls + active sessions referencing this slot. */
  activeSessions: number
  /** Marked true once replaced/evicted so containers don't recycle into a retired slot. */
  retired: boolean
}

/** Process-exit hook seams for `installLiveExitHooks` (signal target, cleanup, terminal exit). */
export interface LiveExitHookTarget {
  once(event: 'exit', listener: () => void): unknown
  prependOnceListener(event: 'SIGTERM' | 'SIGINT', listener: () => void): unknown
  listenerCount(event: 'SIGTERM' | 'SIGINT'): number
  removeListener(event: 'exit' | 'SIGTERM' | 'SIGINT', listener: () => void): unknown
}

export interface LiveExitHookOptions {
  /** Container/tempdir cleanup callback (defaults to `removeLiveContainers`). */
  cleanup?: (budgetMs: number) => void
  /** Terminal exit callback used ONLY when no sibling signal listener remains (defaults to `process.exit`). */
  exit?: (code: number) => void
  /** Signal emitter target (defaults to `process`). */
  target?: LiveExitHookTarget
}

export interface InstalledLiveExitHooks {
  dispose(): void
}

/**
 * Process-scoped host services the `worker-backend.ts` facade injects into the sandbox mechanism modules.
 * The facade is the single owner of `process.env` reads, the process-exit live-resource ledger, and the
 * host-policy primitives (container create args, image identity, verify-script preparation), so the
 * mechanism modules stay config-free: `env` is the default wherever the monolith defaulted to `process.env`.
 */
export interface WorkerHost {
  /** Live host environment (`process.env`); an explicit per-call `env` override still wins. */
  readonly env: NodeJS.ProcessEnv
  /** Process-scoped label value carried by every worker container. */
  readonly processSessionId: string
  /** Containers this process created but has not removed yet (reaped on exit). */
  readonly liveContainers: Set<string>
  /** Staged host dirs (repos, IPC, PTC, verify roots, SDK copies) reaped on exit. */
  readonly liveStagedRepoDirs: Set<string>
  trackLiveContainer(name: string): void
  trackLiveStagedRepoDir(dir: string): void
  /** The real Docker CLI executor (default `DockerRunner`). */
  readonly dockerCliRunner: DockerRunner
  /** The single container-create argument builder (cold, warm, and verify containers). */
  workerContainerCreateArgs(input: ContainerArgsInput): string[]
  /** Lazy, process-cached `docker image inspect` identity of a worker image reference. */
  inspectWorkerImageIdentity(imageRef: string): {
    imageId: string | null
    sourceHash: string | null
  }
  /** Process-wide warm pool registry lookup (one pool per cell/image/runLabel/owner/options). */
  sharedWarmPool(input: SharedWarmPoolInput): WarmWorkerPoolCore
  /** Restricted Docker CLI environment (`PATH`, validated `DOCKER_HOST`, `XDG_RUNTIME_DIR`). */
  dockerEnv(): NodeJS.ProcessEnv
  /** Hardware cap for concurrent Docker verification containers (honours `KOVO_DOCKER_VERIFY_CONCURRENCY`). */
  dockerVerifyHardwareCap(): number
  /** Warm-pool escape hatch (`KOVO_WARM_WORKERS`). */
  warmWorkersEnabled(): boolean
  /** Default idle warm containers per cell (`KOVO_WARM_SLOTS`). */
  warmPoolCapacity(): number
  /** Opt-in bounded worker image auto-pull (`KOVO_WORKER_AUTO_PULL`). */
  ensureWorkerImageAvailable(
    image: string,
    dockerRunner: DockerRunner,
    signal: AbortSignal,
  ): Promise<void>
  /** Stage an immutable, secret-stripped `/repos` snapshot tracked in the exit ledger. */
  prepareReposMount(
    reposDir: string | undefined,
    options: { sessionId: string },
  ): PreparedReposMount | null
  /** Wrap a Layer-3 `kovo_verify` script with the host SDK prelude. */
  prepareVerifyScript(rawCode: string, runtime: 'ts', defaultTitle?: string): string
  /** Read the host `kovo_verify` SDK files staged per verify call. */
  readVerifySdkFiles(): Array<{ name: string; content: string }>
  /** Per-container `/kovo-ipc` host dir (tmpfs or DooD scratch) with owner/group-only modes. */
  makeOneShotIpcDir(sessionId: string | undefined): { ipcDir: string; cleanupDir: string }
  /** Repo staging deny policy (shared safety primitive). */
  isSensitiveRepoEntry(relPosixPath: string, entryName: string, isDir: boolean): boolean
  /** Worker image: explicit input, then `KOVO_WORKER_IMAGE`, then the pinned default tag. */
  resolveWorkerImage(explicitImage: string | undefined): string
}

export interface SharedWarmPoolInput {
  cell: string
  image: string
  dockerRunner: DockerRunner
  runLabel: string
  owner?: string
  options?: WorkerSessionOptions
  reposDirPreStaged?: boolean
  capacity?: number
}

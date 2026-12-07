import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { LabContainerStore } from '../sandbox/container-supervisor.ts'
import type { DockerRunner, LabConfig, LabServiceSpec } from '../../lab-proxy.ts'
import type { Store } from '../../store.ts'

export interface SeededPersonaSummary {
  handle: string
  roleLabel: string
  authKind: 'cookie' | 'bearer' | 'header'
  headerName?: string
  personaId?: string
}

/** Phase-A image build network: `'default'` admits base-layer / package pulls; `'none'` keeps the build air-gapped. */
export type LabBuildNetworkMode = 'default' | 'none'

/**
 * Per-run out-of-root filesystem sentinels mounted into the primary container (never under `/app`): a read-only file
 * at `readPath` holding a 256-bit hex `readSecret`, and a writable directory at `writeDir`. `hostDir` is the host
 * directory backing both (`<hostDir>/read` + `<hostDir>/write/`), owned and removed by the caller.
 */
export interface LabFsSentinelMount {
  readPath: string
  readSecret: string
  writeDir: string
  hostDir: string
  /** Read sentinel only (planted into a pre-started container; no `<hostDir>/write/`, never bind-mounted). */
  readOnly?: boolean
}

/** Planned persona of the generic multi-tenant persona plan handed to the target seed hook. */
/** One entry of the out-of-root write sentinel directory (name + sha256 of its content; never the content itself). */
export interface LabFsSentinelDirEntry {
  readonly name: string
  readonly contentSha256: string
}

/** Host-side view of a run's FS sentinels handed to `ctx.prove.fileBoundary` (read secret + write-dir snapshots). */
export interface LabFsSentinelHostView {
  readonly readSecret: string
  readonly readPath: string
  readonly writeDir: string
  /** Read sentinel only: write-mode proofs (`out_of_root_write` / `archive_slip`) fail closed before any request. */
  readonly readOnly?: boolean
  /** Served / upload root of the primary container (sentinels always live outside it). */
  readonly webRoot: string
  snapshotWriteDir(): readonly LabFsSentinelDirEntry[]
}

export interface LabPlannedPersona {
  handle: string
  tenant: string
  roleLabel: string
  /** 128-bit hex canary the seed hook should store as this persona's private data. */
  canaryMarker: string
}

export interface LabPersonaPlan {
  personas: LabPlannedPersona[]
}

/** Live zero-egress proof of a Phase-B scan runtime (`runtimeInternalOnly: true`). */
export interface LabAirgapVerification {
  readonly ok: boolean
  readonly internal: boolean
  readonly containersChecked: number
  /** Container attachments to any network other than the run's `--internal` bridge. */
  readonly strayNetworks: number
}

export interface StartLabTargetParams {
  runId: string
  environment: 'public' | 'local-lab'
  repoDir: string
  labConfig?: LabConfig
  signal?: AbortSignal
  telemetryDir?: string
  storage?: Store
  projectId?: string
  /** Phase-A build network (defaults to `'none'`); Phase-B scan runtime is ALWAYS the per-run `--internal` bridge. */
  buildNetworkMode?: LabBuildNetworkMode
  /** `true` verifies the zero-egress runtime (internal bridge + no stray networks) before health; `false` is rejected. */
  runtimeInternalOnly?: boolean
  fsSentinelMount?: LabFsSentinelMount
  /** Generic persona plan exported to the seed hook as `KOVO_LAB_PERSONA_PLAN` (JSON). */
  personaPlan?: LabPersonaPlan
}

export interface LabTargetHandle {
  targetId: string
  runId: string
  networkName: string
  containerName: string
  containerNames: string[]
  containerIp: string
  imageName: string
  origin: string
  baseUrls: Record<string, string>
  hostPort: number
  internalPort: number
  healthPath: string
  sanitizedRepoDir: string
  seededPersonas: SeededPersonaSummary[]
  /** Present when the run asked for `runtimeInternalOnly` verification. */
  airgap?: LabAirgapVerification
  telemetryDir?: string
  startedAt: number
  stop: () => Promise<void>
}

export interface LabRunnerOptions {
  /** Where crash-recovery records live. Defaults to KOVO_LAB_STATE_DIR or <tmp>/kovo-lab-state. */
  stateDir?: string
  /** Injectable Docker CLI runner (tests use a deterministic fake). */
  docker?: DockerRunner
  env?: NodeJS.ProcessEnv
  /** Shared ContainerSupervisor instance (defaults to process-wide singleton when no overrides are given). */
  supervisor?: ContainerSupervisor
  /** Owner process PID override for deterministic supervisor tests. */
  ownerPid?: number
}

export interface LaunchLabServiceParams {
  runId: string
  networkName: string
  sanitizedRepoDir: string
  service: LabServiceSpec
  labConfig: LabConfig
  isPrimary: boolean
  telemetryDir?: string
  storage?: LabContainerStore
  signal?: AbortSignal
}

export interface LaunchedLabService {
  containerName: string
  containerId: string
  containerIp: string
  imageName: string
  builtImage: boolean
  volumes: string[]
}

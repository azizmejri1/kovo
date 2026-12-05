/**
 * Lab container supervisor contract: owner labels plus the structural types shared by the
 * `container-supervisor-*.ts` layers and re-exported unchanged from `container-supervisor.ts`.
 */
import type { Server as TcpServer } from 'node:net'
import type { DockerRunner, LabConfig, LabServiceSpec } from '../../lab-proxy.ts'

export const LAB_OWNER_PID_LABEL = 'dev.kovo.owner-pid'
export const LAB_OWNER_PID_NS_LABEL = 'dev.kovo.owner-pid-ns'
export const LAB_OWNER_START_TIME_LABEL = 'dev.kovo.owner-start-time'
export const LAB_OWNER_SESSION_LABEL = 'dev.kovo.owner-session'

export type LabContainerStatus = 'running' | 'orphaned' | 'reclaimed'

/**
 * Narrow structural view of the merged v6 Store lab-container registry.
 */
export interface LabContainerStore {
  recordLabContainer(input: {
    runId: string
    assignmentId?: string | null
    containerName: string
    imageName?: string | null
    status?: LabContainerStatus
  }): unknown
  markLabContainerOrphaned(runId: string, containerName: string): void
  listLabContainers(runId: string): Array<{ containerName: string; status?: string }>
  listOrphanedLabContainers?(): Array<{ runId: string; containerName: string; status?: string }>
}

export interface PersistedLabContainerRef {
  runId: string
  containerName: string
}

export interface LabReclaimResult {
  removed: number
  skipped: number
  mismatched: number
}

export interface LabRunRecord {
  version: 1
  runId: string
  networkName: string
  containerNames: string[]
  containerIds: string[]
  proxyContainerName?: string
  volumes: string[]
  sanitizedRepoDir?: string
  telemetryDir?: string
  ownsTelemetryDir?: boolean
  proxyDir?: string
  startedAt: number
  updatedAt: number
  pid: number
  pidNs?: string | null
  pidStartTime?: string | null
  sessionId?: string
}

export interface LabRecoveryResult {
  runId: string
  containersRemoved: number
  networksRemoved: number
  volumesRemoved: number
  tempDirsRemoved: number
  recoveredFromRecord: boolean
}

export interface SupervisedTargetHandle {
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
  seededPersonas: Array<{
    handle: string
    roleLabel: string
    authKind: 'cookie' | 'bearer' | 'header'
    headerName?: string
    personaId?: string
  }>
  telemetryDir?: string
  startedAt: number
  stop: () => Promise<void>
}

export interface SupervisedTargetState {
  handle: SupervisedTargetHandle
  labConfig: LabConfig
  primaryService: LabServiceSpec
  builtImages: string[]
  containerNames: string[]
  containerIds: string[]
  volumes: string[]
  forwarder: TcpServer
  proxyContainerName: string
  proxyDir: string
  ownsTelemetryDir: boolean
  storage?: LabContainerStore
}

export interface ContainerSupervisorOptions {
  /** Where crash-recovery records live. Defaults to KOVO_LAB_STATE_DIR or <tmp>/kovo-lab-state. */
  stateDir?: string
  /** Injectable Docker CLI runner (tests use a deterministic fake). */
  docker?: DockerRunner
  env?: NodeJS.ProcessEnv
  /** Owner process PID written to container labels and used to detect stale crash leftovers. */
  ownerPid?: number
  /** Owner Linux PID namespace (`pid:[...]`) for cross-namespace orphan safety. */
  ownerPidNs?: string | null
  /** Owner process start ticks (`/proc/<pid>/stat` field 22) to detect PID reuse. */
  ownerStartTime?: string | null
  /** Optional PID liveness predicate for deterministic unit testing. */
  isPidAlive?: (pid: number) => boolean
  /** Optional start-ticks reader for deterministic PID-reuse testing. */
  readPidStartTime?: (pid: number) => string | null
  /** TTL before a foreign-namespace lab container may be swept as abandoned (default 30 min). */
  foreignOwnerTtlMs?: number
}

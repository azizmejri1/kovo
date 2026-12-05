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

export interface StartLabTargetParams {
  runId: string
  environment: 'public' | 'local-lab'
  repoDir: string
  labConfig?: LabConfig
  signal?: AbortSignal
  telemetryDir?: string
  storage?: Store
  projectId?: string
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

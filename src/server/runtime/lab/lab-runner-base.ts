import { randomUUID } from 'node:crypto'
import { isLocalLabAllowed } from '../../core/config/index.ts'
import {
  ContainerSupervisor,
  getSharedContainerSupervisor,
} from '../sandbox/container-supervisor.ts'
import type {
  LabContainerStore,
  LabReclaimResult,
  LabRecoveryResult,
  PersistedLabContainerRef,
} from '../sandbox/container-supervisor.ts'
import {
  parseSeededPersonasFromStdout,
  validateLabRunId,
  waitForHealthCheck,
  writeLabProxyTarget,
} from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import { createProjectPersona, listProjectPersonas } from '../../boundary/custody/vault.ts'
import type { Store } from '../../store.ts'
import { applyUnifiedDiffToDirectory } from './lab-runner-repo-sandbox.ts'
import type {
  LabRunnerOptions,
  LabTargetHandle,
  LaunchedLabService,
  LaunchLabServiceParams,
  SeededPersonaSummary,
} from './lab-runner-types.ts'

export function assertLocalLabAllowed(environment: string): void {
  if (environment !== 'local-lab') {
    throw new Error(
      `Local-lab app runner is forbidden on "${environment}" projects. Requires project.environment === 'local-lab'.`,
    )
  }
  if (!isLocalLabAllowed()) {
    throw new Error('Local-lab app runner requires KOVO_ALLOW_LOCAL_LAB=1.')
  }
}

/** Shared LabRunner state, seeding, patch rebuild, and supervisor delegation; launch/start live in the facade. */
export abstract class LabRunnerBase {
  readonly supervisor: ContainerSupervisor
  protected readonly docker: DockerRunner
  protected readonly stateDir: string
  protected readonly env: NodeJS.ProcessEnv

  constructor(options: LabRunnerOptions = {}) {
    if (options.supervisor) {
      this.supervisor = options.supervisor
    } else if (
      options.docker ||
      options.stateDir ||
      options.env ||
      options.ownerPid !== undefined
    ) {
      this.supervisor = new ContainerSupervisor({
        docker: options.docker,
        stateDir: options.stateDir,
        env: options.env,
        ownerPid: options.ownerPid,
      })
    } else {
      this.supervisor = getSharedContainerSupervisor()
    }
    this.docker = options.docker ?? this.supervisor.docker
    this.env = options.env ?? this.supervisor.env
    this.stateDir = options.stateDir ?? this.supervisor.stateDir
  }

  getTarget(runId: string): LabTargetHandle | undefined {
    return this.supervisor.getActiveRun(runId)?.handle as LabTargetHandle | undefined
  }

  listTargets(): LabTargetHandle[] {
    return this.supervisor.listActiveRuns().map(s => s.handle as LabTargetHandle)
  }

  protected abstract launchServiceContainer(
    params: LaunchLabServiceParams,
  ): Promise<LaunchedLabService>

  protected async runSeedCommand(params: {
    seedCommand?: string
    containerName: string
    origin: string
    storage?: Store
    projectId?: string
    signal?: AbortSignal
  }): Promise<SeededPersonaSummary[]> {
    const seededPersonas: SeededPersonaSummary[] = []
    if (!params.seedCommand?.trim()) return seededPersonas
    const seedSignal = AbortSignal.any([
      AbortSignal.timeout(30_000),
      ...(params.signal ? [params.signal] : []),
    ])
    const seedStdout = await this.docker(
      ['exec', params.containerName, 'sh', '-c', params.seedCommand.trim()],
      seedSignal,
    )
    const parsedPersonas = parseSeededPersonasFromStdout(seedStdout)
    const existingHandles =
      params.storage && params.projectId
        ? new Set(listProjectPersonas(params.storage, params.projectId).map(p => p.handle))
        : new Set<string>()

    for (const p of parsedPersonas) {
      let personaId: string | undefined
      if (params.storage && params.projectId && !existingHandles.has(p.handle)) {
        const created = createProjectPersona(params.storage, {
          requestId: randomUUID(),
          projectId: params.projectId,
          handle: p.handle,
          roleLabel: p.roleLabel,
          originAllowlist: [params.origin],
          authKind: p.authKind,
          headerName: p.headerName,
          secret: p.secret,
          canaryMarkers: p.canaryMarkers,
        })
        personaId = created.id
        existingHandles.add(p.handle)
      }
      seededPersonas.push({
        handle: p.handle,
        roleLabel: p.roleLabel,
        authKind: p.authKind,
        ...(p.headerName ? { headerName: p.headerName } : {}),
        ...(personaId ? { personaId } : {}),
      })
    }
    return seededPersonas
  }

  async rebuildWithPatch(
    runId: string,
    patchDiff: string,
    signal?: AbortSignal,
  ): Promise<LabTargetHandle> {
    assertLocalLabAllowed('local-lab')
    validateLabRunId(runId)
    const state = this.supervisor.getActiveRun(runId)
    if (!state) {
      throw new Error(`No active local-lab target found for run ${runId}.`)
    }

    applyUnifiedDiffToDirectory(state.handle.sanitizedRepoDir, patchDiff)

    const prevContainer = state.handle.containerName
    const prevContainerId = state.containerIds[state.containerNames.indexOf(prevContainer)]
    const prevBuiltImage = state.builtImages.includes(state.handle.imageName)
      ? state.handle.imageName
      : undefined

    const launched = await this.launchServiceContainer({
      runId,
      networkName: state.handle.networkName,
      sanitizedRepoDir: state.handle.sanitizedRepoDir,
      service: state.primaryService,
      labConfig: state.labConfig,
      isPrimary: true,
      telemetryDir: state.handle.telemetryDir,
      storage: state.storage,
      signal,
    })

    writeLabProxyTarget(state.proxyDir, launched.containerName, state.handle.internalPort)

    try {
      await waitForHealthCheck(
        state.handle.origin,
        state.handle.healthPath,
        state.labConfig.healthTimeoutMs ?? 30_000,
        signal,
      )
    } catch (err) {
      writeLabProxyTarget(state.proxyDir, prevContainer, state.handle.internalPort)
      this.supervisor.markContainerOrphaned(state.storage, runId, launched.containerName)
      await this.supervisor.removeContainerAndRow(state.storage, runId, launched.containerName)
      await this.supervisor.cleanupDockerArtifacts({
        volumes: launched.volumes,
        images: launched.builtImage ? [launched.imageName] : [],
      })
      throw err
    }

    const prevIndex = state.containerNames.indexOf(prevContainer)
    state.containerNames = state.containerNames.filter(c => c !== prevContainer)
    state.containerNames.push(launched.containerName)
    if (prevIndex >= 0) state.containerIds.splice(prevIndex, 1)
    state.containerIds.push(launched.containerId)
    state.volumes.push(...launched.volumes)
    if (launched.builtImage) state.builtImages.push(launched.imageName)

    state.handle = {
      ...state.handle,
      targetId: `${runId}:${launched.containerName}`,
      containerName: launched.containerName,
      containerNames: [...state.containerNames],
      containerIp: launched.containerIp,
      imageName: launched.imageName,
      startedAt: Date.now(),
    }

    await this.supervisor.removeContainerAndRow(state.storage, runId, prevContainer)
    if (prevBuiltImage && prevBuiltImage !== launched.imageName) {
      state.builtImages = state.builtImages.filter(i => i !== prevBuiltImage)
      await this.docker(
        ['image', 'rm', '--force', prevBuiltImage],
        AbortSignal.timeout(5_000),
      ).catch(() => undefined)
    }
    state.containerIds = state.containerIds.filter(id => id !== prevContainerId)
    this.supervisor.persistState(runId)

    return state.handle as LabTargetHandle
  }

  reclaimPersisted(
    containers: ReadonlyArray<PersistedLabContainerRef>,
    storage?: LabContainerStore,
  ): Promise<LabReclaimResult> {
    return this.supervisor.reclaimPersisted(containers, storage)
  }

  recover(runId: string, storage?: LabContainerStore): Promise<LabRecoveryResult> {
    return this.supervisor.recover(runId, storage)
  }

  recoverAll(
    storage?: LabContainerStore,
    options?: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    },
  ): Promise<LabRecoveryResult[]> {
    return this.supervisor.recoverAll(storage, options)
  }

  /** Clean idempotent startup hook for server boot: reaps orphaned containers before resuming runs. */
  recoverOnStartup(
    storage?: LabContainerStore,
    options?: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    },
  ): Promise<LabRecoveryResult[]> {
    return this.supervisor.ensureStartupRecovery(storage, options)
  }

  reapSyncAll(): void {
    this.supervisor.reapSyncAll()
  }

  stopLabTarget(runId: string): Promise<void> {
    return this.supervisor.stopRun(runId)
  }

  stopAll(): Promise<void> {
    return this.supervisor.stopAll()
  }
}

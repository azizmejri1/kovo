/**
 * Middle layer of the `ContainerSupervisor` class chain: Docker container/artifact removal with
 * registry-row reconciliation, signal-hook arming, synchronous crash reaping, and graceful stop.
 * Label scans and orphan recovery live in the `ContainerSupervisor` facade class.
 */
import { LAB_LABELS, LAB_PATHS, safeRemoveLabTempDir, spawnDockerSync } from '../../lab-proxy.ts'
import { releaseLabNetworkSubnet } from '../lab/lab-proxy-container-args.ts'
import type {
  LabContainerStore,
  LabRecoveryResult,
  PersistedLabContainerRef,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
import { removeLabRunRecord } from './container-supervisor-records.ts'
import { ContainerSupervisorRegistry } from './container-supervisor-registry.ts'
import { ACTIVE_SUPERVISORS, installSupervisorSignalHooks } from './container-supervisor-signals.ts'

export function isMissingContainerError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err)
  return /no such container|no such object|not found/i.test(msg)
}

export abstract class ContainerSupervisorReaper extends ContainerSupervisorRegistry {
  private startupRecoveryInFlight: Promise<LabRecoveryResult[]> | null = null

  abstract listByLabel(kind: 'container' | 'network' | 'volume', runId: string): Promise<string[]>

  abstract deleteContainerRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): void

  abstract recoverAll(
    storage?: LabContainerStore,
    options?: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    },
  ): Promise<LabRecoveryResult[]>

  registerActiveRun(runId: string, state: SupervisedTargetState): void {
    installSupervisorSignalHooks()
    ACTIVE_SUPERVISORS.add(this)
    this.inFlightBootIds.delete(runId)
    this.active.set(runId, state)
    this.persistState(runId)
  }

  async tryDocker(args: string[], signal?: AbortSignal): Promise<boolean> {
    try {
      await this.docker(args, signal ?? AbortSignal.timeout(10_000))
      return true
    } catch {
      return false
    }
  }

  /**
   * Remove a Docker container and delete its SQLite registry row ONLY when removal actually
   * succeeded (or `inspect` explicitly reports the container no longer exists). If removal fails
   * and Docker cannot confirm absence, keep the row marked `'orphaned'` for `recoverAll()`.
   */
  async removeContainerAndRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): Promise<boolean> {
    const removed = await this.tryDocker(
      ['container', 'rm', '--force', containerName],
      AbortSignal.timeout(10_000),
    )
    if (removed) {
      this.deleteContainerRow(storage, runId, containerName)
      return true
    }
    try {
      await this.docker(['inspect', '-f', '{{.Id}}', containerName], AbortSignal.timeout(5_000))
      // Container still exists in Docker: keep row marked orphaned so recoverAll() can reap it later.
      this.markContainerOrphaned(storage, runId, containerName)
      return false
    } catch (err) {
      if (isMissingContainerError(err)) {
        this.deleteContainerRow(storage, runId, containerName)
      } else {
        // Docker daemon unreachable or transient error: never drop the tracked row silently.
        this.markContainerOrphaned(storage, runId, containerName)
      }
      return false
    }
  }

  async cleanupDockerArtifacts(params: {
    volumes?: readonly string[]
    images?: readonly string[]
    networkName?: string
  }): Promise<void> {
    for (const vol of params.volumes ?? []) {
      await this.docker(['volume', 'rm', '--force', vol], AbortSignal.timeout(5_000)).catch(
        () => undefined,
      )
    }
    for (const img of params.images ?? []) {
      await this.docker(['image', 'rm', '--force', img], AbortSignal.timeout(5_000)).catch(
        () => undefined,
      )
    }
    if (params.networkName) {
      await this.docker(['network', 'rm', params.networkName], AbortSignal.timeout(5_000)).catch(
        () => undefined,
      )
      // Removing a run's bridge network also returns its `/28` subnet slot to the allocator pool.
      releaseLabNetworkSubnet(params.networkName)
    }
  }

  async sweepOrphanContainersForRun(runId: string): Promise<void> {
    const ids = await this.listByLabel('container', runId)
    if (ids.length === 0) return
    const batchRemoved = await this.tryDocker(
      ['container', 'rm', '--force', ...ids],
      AbortSignal.timeout(10_000),
    )
    if (!batchRemoved && ids.length > 1) {
      await Promise.all(
        ids.map(id =>
          this.tryDocker(['container', 'rm', '--force', id], AbortSignal.timeout(5_000)),
        ),
      )
    }
  }

  /**
   * Idempotent startup recovery hook for server initialization. Coalesces concurrent boot calls
   * so Docker + SQLite orphan reaping runs cleanly without racing itself or mid-boot runs.
   */
  ensureStartupRecovery(
    storage?: LabContainerStore,
    options: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    } = {},
  ): Promise<LabRecoveryResult[]> {
    if (!this.startupRecoveryInFlight) {
      this.startupRecoveryInFlight = this.recoverAll(storage, options).finally(() => {
        this.startupRecoveryInFlight = null
      })
    }
    return this.startupRecoveryInFlight
  }

  /**
   * Synchronous best-effort reaping used from SIGINT/SIGTERM/exit handlers where async cleanup
   * cannot run.
   */
  reapSyncAll(): void {
    for (const [runId, state] of this.active.entries()) {
      for (const name of [state.proxyContainerName, ...state.containerNames]) {
        if (/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(name))
          spawnDockerSync(['container', 'rm', '--force', name])
      }
      for (const id of state.containerIds) {
        if (/^[a-f0-9]{12,64}$/.test(id)) spawnDockerSync(['container', 'rm', '--force', id])
      }
      for (const listed of spawnDockerSync([
        'ps',
        '-aq',
        '--filter',
        `label=${LAB_LABELS.run}=${runId}`,
      ])
        .trim()
        .split(/\s+/)
        .filter(Boolean)) {
        spawnDockerSync(['container', 'rm', '--force', listed])
      }
      spawnDockerSync(['network', 'rm', state.handle.networkName])
      for (const volume of state.volumes) spawnDockerSync(['volume', 'rm', '--force', volume])
      safeRemoveLabTempDir(state.handle.sanitizedRepoDir, [LAB_PATHS.repoPrefix])
      safeRemoveLabTempDir(state.proxyDir, [LAB_PATHS.proxyPrefix])
      if (state.ownsTelemetryDir) safeRemoveLabTempDir(state.handle.telemetryDir)
      removeLabRunRecord(this.stateDir, runId)
    }
    this.active.clear()
  }

  async stopRun(runId: string): Promise<void> {
    const state = this.active.get(runId)
    if (!state) {
      removeLabRunRecord(this.stateDir, runId)
      return
    }
    this.active.delete(runId)

    await new Promise<void>(res => state.forwarder.close(() => res())).catch(() => undefined)
    await Promise.all([
      this.removeContainerAndRow(state.storage, runId, state.proxyContainerName),
      ...state.containerNames.map(cname => this.removeContainerAndRow(state.storage, runId, cname)),
    ])
    await this.sweepOrphanContainersForRun(runId)
    await this.cleanupDockerArtifacts({
      volumes: state.volumes,
      images: state.builtImages,
      networkName: state.handle.networkName,
    })
    safeRemoveLabTempDir(state.handle.sanitizedRepoDir, [LAB_PATHS.repoPrefix])
    safeRemoveLabTempDir(state.proxyDir, [LAB_PATHS.proxyPrefix])
    if (state.ownsTelemetryDir && state.handle.telemetryDir) {
      safeRemoveLabTempDir(state.handle.telemetryDir)
    }
    removeLabRunRecord(this.stateDir, runId)
  }

  async stopAll(): Promise<void> {
    const ids = [...this.active.keys()]
    await Promise.all(ids.map(id => this.stopRun(id)))
  }
}

/**
 * Bottom layer of the `ContainerSupervisor` class chain: owner identity labels, active/booting
 * run bookkeeping, crash-record persistence, and best-effort `LabContainerStore` row sync.
 * No Docker calls happen in this layer.
 */
import { randomUUID } from 'node:crypto'
import { validateLabRunId } from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
import type {
  LabContainerStatus,
  LabContainerStore,
  LabRunRecord,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
import { writeLabRunRecord } from './container-supervisor-records.ts'

const SUPERVISOR_SESSION_ID = randomUUID()

/** Resolved construction inputs; `ContainerSupervisor` resolves them from its options. */
export interface ContainerSupervisorRegistryInit {
  docker: DockerRunner
  stateDir: string
  env: NodeJS.ProcessEnv
  ownerPid: number
  ownerPidNs: string | null
  ownerStartTime: string | null
}

export abstract class ContainerSupervisorRegistry {
  readonly docker: DockerRunner
  readonly stateDir: string
  readonly env: NodeJS.ProcessEnv
  readonly ownerPid: number
  readonly ownerPidNs: string | null
  readonly ownerStartTime: string | null
  protected readonly active = new Map<string, SupervisedTargetState>()
  protected readonly inFlightBootIds = new Set<string>()

  constructor(init: ContainerSupervisorRegistryInit) {
    this.docker = init.docker
    this.env = init.env
    this.stateDir = init.stateDir
    this.ownerPid = init.ownerPid
    this.ownerPidNs = init.ownerPidNs
    this.ownerStartTime = init.ownerStartTime
  }

  ownerExtraLabels(): Record<string, string> {
    return {
      [LAB_OWNER_PID_LABEL]: String(this.ownerPid),
      ...(this.ownerPidNs ? { [LAB_OWNER_PID_NS_LABEL]: this.ownerPidNs } : {}),
      ...(this.ownerStartTime ? { [LAB_OWNER_START_TIME_LABEL]: this.ownerStartTime } : {}),
      [LAB_OWNER_SESSION_LABEL]: SUPERVISOR_SESSION_ID,
    }
  }

  hasActiveRun(runId: string): boolean {
    return this.active.has(runId)
  }

  markBooting(runId: string): void {
    validateLabRunId(runId)
    this.inFlightBootIds.add(runId)
  }

  clearBooting(runId: string): void {
    this.inFlightBootIds.delete(runId)
  }

  isBooting(runId: string): boolean {
    return this.inFlightBootIds.has(runId)
  }

  getActiveRun(runId: string): SupervisedTargetState | undefined {
    return this.active.get(runId)
  }

  listActiveRuns(): SupervisedTargetState[] {
    return [...this.active.values()]
  }

  deleteActiveRun(runId: string): SupervisedTargetState | undefined {
    const state = this.active.get(runId)
    this.active.delete(runId)
    return state
  }

  private recordFor(runId: string, state: SupervisedTargetState): LabRunRecord {
    return {
      version: 1,
      runId,
      networkName: state.handle.networkName,
      containerNames: [...state.containerNames],
      containerIds: [...state.containerIds],
      proxyContainerName: state.proxyContainerName,
      volumes: [...state.volumes],
      sanitizedRepoDir: state.handle.sanitizedRepoDir,
      ...(state.handle.telemetryDir ? { telemetryDir: state.handle.telemetryDir } : {}),
      ownsTelemetryDir: state.ownsTelemetryDir,
      proxyDir: state.proxyDir,
      startedAt: state.handle.startedAt,
      updatedAt: Date.now(),
      pid: this.ownerPid,
      pidNs: this.ownerPidNs,
      pidStartTime: this.ownerStartTime,
      sessionId: SUPERVISOR_SESSION_ID,
    }
  }

  /**
   * Persist crash-recovery state. When a SQLite `LabContainerStore` is attached, `lab_containers`
   * rows plus Docker labels are the durable authority, so we avoid duplicating JSON files.
   */
  persistState(runId: string): void {
    const state = this.active.get(runId)
    if (!state || state.storage) return
    try {
      writeLabRunRecord(this.stateDir, this.recordFor(runId, state))
    } catch {
      // Persistence is best-effort: label-based reaping still covers a crash.
    }
  }

  recordContainerRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
    imageName: string,
    status: LabContainerStatus,
  ): void {
    if (!storage) return
    try {
      storage.recordLabContainer({ runId, containerName, imageName, status })
    } catch {
      // Registry persistence is advisory: label-based reaping still covers a missing row.
    }
  }

  markContainerOrphaned(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): void {
    if (!storage) return
    try {
      storage.markLabContainerOrphaned(runId, containerName)
    } catch {
      // Best-effort: the durable label/recovery record remains the source of truth.
    }
  }

  protected collectStoreOrphanRunIds(storage: LabContainerStore | undefined): string[] {
    if (!storage) return []
    const runIds = new Set<string>()
    const addValid = (raw: unknown) => {
      if (typeof raw === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(raw)) {
        runIds.add(raw)
      }
    }
    try {
      if (typeof storage.listOrphanedLabContainers === 'function') {
        for (const row of storage.listOrphanedLabContainers()) {
          addValid(row.runId)
        }
      }
      const extended = storage as unknown as {
        rows?: Map<string, { runId: string; status?: string }>
        client?: {
          prepare: (sql: string) => { all: (...params: unknown[]) => Array<{ run_id?: string }> }
        }
      }
      if (extended.client) {
        const rows = extended.client
          .prepare(
            "SELECT DISTINCT run_id FROM lab_containers WHERE status IN ('orphaned', 'running')",
          )
          .all()
        for (const row of rows) {
          addValid(row.run_id)
        }
      } else if (extended.rows instanceof Map) {
        for (const row of extended.rows.values()) {
          if (!row.status || row.status === 'orphaned' || row.status === 'running') {
            addValid(row.runId)
          }
        }
      }
    } catch {
      // Best-effort store scan.
    }
    return [...runIds]
  }
}

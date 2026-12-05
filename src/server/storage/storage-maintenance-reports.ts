/**
 * Report shapes produced by `StorageMaintenanceController` (re-exported verbatim from
 * `storage-maintenance.ts`), plus the zeroed orphan-sweep report shared by the facade and the
 * orphan sweeper (`storage-maintenance-orphans.ts`).
 */
import type { RunCompletenessReport } from '../core/result/stage-result.ts'
import type { ArtifactTtlPurgeResult } from './artifact-ttl.ts'

export interface WalCheckpointReport {
  mode: 'passive' | 'truncate'
  busy: number
  log: number
  checkpointed: number
  activeRuns: number
  incrementalVacuumRan: boolean
  incrementalVacuumPages: number
}

export interface OperationsPruneReport {
  deleted: number
  cutoff: number
  retentionMs: number
}

export interface OrphanSweepReport {
  scratchFilesDeleted: number
  scratchDirsRemoved: number
  scratchBytesFreed: number
  artifactFilesDeleted: number
  artifactDirsRemoved: number
  artifactBytesFreed: number
  sessionFilesDeleted: number
  sessionDirsRemoved: number
  sessionBytesFreed: number
  symlinksSkipped: number
  skippedActiveRuns: number
}

export interface StorageMaintenanceReport {
  ranAt: string
  activeRuns: number
  checkpoint: WalCheckpointReport
  ttl: ArtifactTtlPurgeResult | null
  operations: OperationsPruneReport
  orphans: OrphanSweepReport
  errors: string[]
  /** True when the liveness snapshot faulted and every destructive GC stage was skipped (0 deletions). */
  gcAborted: boolean
  /** Evidence pins written/released/expired by this cycle's liveness snapshot (zeros when aborted). */
  pins: { pinned: number; released: number; expired: number }
  /**
   * Durable canary outbox backlog (`observed` = awaiting promotion, `deadLetter` = needs an operator)
   * plus promoted rows pruned by retention this cycle. `null` when the outbox stage faulted.
   */
  canaryOutbox: { observed: number; promoted: number; deadLetter: number; pruned: number } | null
  /** Aggregated per-stage verdict; `complete` only when every stage succeeded. */
  completeness: RunCompletenessReport
}
export function emptyOrphanSweepReport(): OrphanSweepReport {
  return {
    scratchFilesDeleted: 0,
    scratchDirsRemoved: 0,
    scratchBytesFreed: 0,
    artifactFilesDeleted: 0,
    artifactDirsRemoved: 0,
    artifactBytesFreed: 0,
    sessionFilesDeleted: 0,
    sessionDirsRemoved: 0,
    sessionBytesFreed: 0,
    symlinksSkipped: 0,
    skippedActiveRuns: 0,
  }
}

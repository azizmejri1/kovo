/**
 * Move S3 — `StorageMaintenanceController` (WAL Checkpointing, TTL/Operations Retention &
 * Safe Orphan Disk Sweeper).
 *
 * Owned by `AppRuntime` and started/stopped cleanly with `.unref()` timers:
 *  - Periodic non-blocking `PRAGMA wal_checkpoint(PASSIVE)` so WAL stays bounded during runs.
 *  - Idle-only (`activeRuns === 0`) `PRAGMA wal_checkpoint(TRUNCATE)` + `PRAGMA incremental_vacuum`.
 *  - Scheduled retention via `purgeExpiredArtifacts()` (exchanges, FTS, aged evidence, temp files).
 *  - Bounded `operations` table retention (default 7-day idempotency window).
 *  - DB-authoritative, symlink-safe orphan disk sweeper across `scratch/`, `artifacts/`, and
 *    `agent-sessions/` that never deletes active run dirs, live references, or in-flight files
 *    within the grace window.
 *  - C8-S5 fail-closed GC: every destructive stage (TTL purge, operations retention, orphan sweep)
 *    consumes ONE transactional liveness snapshot (`repos/evidence-pins.ts`) that pins active-run
 *    evidence in `evidence_pins`. If ANY liveness query errors (SQLITE_BUSY after bounded retry,
 *    missing required table, corrupt reference JSON) the whole GC aborts with zero rows/files deleted
 *    and the report carries the `StageResult` fault plus a `RunCompletenessReport`.
 */
import { lstatSync, unlinkSync } from 'node:fs'
import { isAbsolute, relative, resolve } from 'node:path'
import { mintScopedArtifactPath } from '../core/fs/scoped-path.ts'
import { buildRunCompletenessReport, stageFault, unwrapStage, attempt } from '../core/result/stage-result.ts'
import type { StageResult } from '../core/result/stage-result.ts'
import { isEligibleForArtifactTtlPurge } from '../run-status.ts'
import { SqliteCanaryOutbox } from './repos/canary-outbox.ts'
import { collectGcLivenessSnapshot } from './repos/evidence-pins.ts'
import type { GcLivenessSnapshot } from './repos/evidence-pins.ts'
import { purgeExpiredArtifacts } from './artifact-ttl.ts'
import { liveStagedScratchDirRegistry } from '../core/scratch/live-staged-scratch-dirs.ts'
import type { ArtifactTtlPolicy, ArtifactTtlPurgeResult } from './artifact-ttl.ts'
import { sweepOrphansWithSnapshot } from './storage-maintenance-orphans.ts'
import { emptyOrphanSweepReport } from './storage-maintenance-reports.ts'
import type {
  OperationsPruneReport,
  OrphanSweepReport,
  StorageMaintenanceReport,
  WalCheckpointReport,
} from './storage-maintenance-reports.ts'
import { tenantBlobSegment } from './store-session.ts'
import type { Store } from '../store.ts'

export type {
  OperationsPruneReport,
  OrphanSweepReport,
  StorageMaintenanceReport,
  WalCheckpointReport,
} from './storage-maintenance-reports.ts'

export const DEFAULT_WAL_CHECKPOINT_INTERVAL_MS = 5 * 60_000
export const DEFAULT_MAINTENANCE_INTERVAL_MS = 30 * 60_000
export const DEFAULT_OPERATIONS_RETENTION_MS = 7 * 24 * 60 * 60_000
export const DEFAULT_ORPHAN_GRACE_MS = 30 * 60_000
export const DEFAULT_INCREMENTAL_VACUUM_PAGES = 200
const DAY_MS = 24 * 60 * 60_000

/**
 * Safe default TTL policy (R3-H-16): automatic exchange, artifact, and temp-file TTL pruning is
 * OFF (`0`) unless the operator explicitly configures retention via `StorageMaintenanceOptions.ttlPolicy`
 * or environment variables (`KOVO_EXCHANGE_TTL_DAYS` / `KOVO_ARTIFACT_TTL_DAYS`).
 * When retention IS explicitly enabled, cited exchanges/evidence and non-terminal runs stay protected.
 */
export const DEFAULT_MAINTENANCE_TTL_POLICY: ArtifactTtlPolicy = {
  exchangeTtlMs: 0,
  artifactTtlMs: 0,
  tempFileTtlMs: 0,
  keepLatestExchanges: 0,
  preserveConfirmedEvidence: true,
  skipActiveRuns: true,
  actor: 'storage-maintenance',
}

function parsePositiveDaysEnv(raw: string | undefined): number {
  if (typeof raw !== 'string') return 0
  const trimmed = raw.trim()
  if (!trimmed) return 0
  const days = Number(trimmed)
  if (!Number.isFinite(days) || days <= 0) return 0
  return Math.round(days * DAY_MS)
}

function hasPositiveTtl(policy: ArtifactTtlPolicy): boolean {
  return (policy.exchangeTtlMs ?? 0) > 0
    || (policy.artifactTtlMs ?? 0) > 0
    || (policy.tempFileTtlMs ?? 0) > 0
}

/**
 * Resolve the effective `ArtifactTtlPolicy` for `StorageMaintenanceController` and `AppRuntime`.
 *
 * R3-H-16 safety contract:
 *  - Explicit `false` or `null` always disables TTL pruning.
 *  - Explicit `ArtifactTtlPolicy` object is merged onto `DEFAULT_MAINTENANCE_TTL_POLICY` (where
 *    every TTL defaults to `0` and `preserveConfirmedEvidence` / `skipActiveRuns` default to `true`).
 *    If no positive TTL is configured, returns `false`.
 *  - When omitted (`undefined`), checks `KOVO_EXCHANGE_TTL_DAYS` and `KOVO_ARTIFACT_TTL_DAYS`.
 *    If neither is set to a positive number, returns `false` (TTL pruning OFF by default).
 */
export function resolveStorageMaintenancePolicy(
  ttlPolicy?: ArtifactTtlPolicy | false | null,
  env: NodeJS.ProcessEnv = process.env,
): ArtifactTtlPolicy | false {
  if (ttlPolicy === false || ttlPolicy === null) {
    return false
  }
  if (ttlPolicy !== undefined) {
    const merged: ArtifactTtlPolicy = {
      ...DEFAULT_MAINTENANCE_TTL_POLICY,
      ...ttlPolicy,
    }
    return hasPositiveTtl(merged) ? merged : false
  }
  const exchangeTtlMs = parsePositiveDaysEnv(env.KOVO_EXCHANGE_TTL_DAYS)
  const artifactTtlMs = parsePositiveDaysEnv(env.KOVO_ARTIFACT_TTL_DAYS)
  if (exchangeTtlMs <= 0 && artifactTtlMs <= 0) {
    return false
  }
  return {
    ...DEFAULT_MAINTENANCE_TTL_POLICY,
    exchangeTtlMs,
    artifactTtlMs,
  }
}

export interface StorageMaintenanceOptions {
  store: Store
  /** Data directory root (defaults to `store.directory`). */
  dataDir?: string
  /** Callback returning active in-memory run IDs (e.g. `AppRuntime.activeRunIds()`). */
  getActiveRunIds?: () => readonly string[]
  /** Periodic WAL PASSIVE checkpoint interval in ms (`<= 0` disables timer). Default 5m. */
  walCheckpointIntervalMs?: number
  /** Periodic full maintenance sweep interval in ms (`<= 0` disables timer). Default 30m. */
  maintenanceIntervalMs?: number
  /**
   * Explicit TTL policy passed to `purgeExpiredArtifacts`, or `false`/`null` to disable.
   * When omitted, TTL pruning stays OFF unless `KOVO_EXCHANGE_TTL_DAYS` or `KOVO_ARTIFACT_TTL_DAYS`
   * is explicitly configured in `env` (default `process.env`).
   */
  ttlPolicy?: ArtifactTtlPolicy | false | null
  /** Optional environment map used when resolving `KOVO_*_TTL_DAYS` (defaults to `process.env`). */
  env?: NodeJS.ProcessEnv
  /** Operations table idempotency retention window in ms (`<= 0` disables). Default 7d. */
  operationsRetentionMs?: number
  /** Grace window protecting recently created/in-flight files from orphan sweeping. Default 30m. */
  orphanGraceMs?: number
  /** Max freelist pages reclaimed per idle incremental vacuum (`<= 0` disables). Default 200. */
  incrementalVacuumPages?: number
  /** Optional extra scratch roots scanned in addition to `<dataDir>/scratch`. */
  scratchDirs?: readonly string[]
  /** Injectable clock for deterministic testing. */
  now?: () => number
  /** Optional structured error hook for background maintenance failures. */
  onError?: (stage: string, error: unknown) => void
}

/**
 * Reference-checked unlink jailed under the data dir by the single filesystem jail (`ScopedArtifactPath`):
 * a path with ANY symlink component, or one that escapes `dataDir`, is skipped (reported as a symlink skip).
 */
function jailedUnlinker(dataDir: string): (path: string) => { deleted: boolean; bytes: number; skippedSymlink: boolean } {
  return path => {
    const rel = relative(dataDir, path)
    if (rel === '' || isAbsolute(rel)) return { deleted: false, bytes: 0, skippedSymlink: true }
    try {
      const scoped = mintScopedArtifactPath(dataDir, rel)
      if (scoped === null) return { deleted: false, bytes: 0, skippedSymlink: true }
      const info = lstatSync(scoped)
      if (!info.isFile()) return { deleted: false, bytes: 0, skippedSymlink: false }
      unlinkSync(scoped)
      return { deleted: true, bytes: info.size, skippedSymlink: false }
    } catch {
      return { deleted: false, bytes: 0, skippedSymlink: false }
    }
  }
}

export class StorageMaintenanceController {
  private readonly store: Store
  private readonly dataDir: string
  private readonly getActiveRunIdsFn: (() => readonly string[]) | undefined
  private readonly walCheckpointIntervalMs: number
  private readonly maintenanceIntervalMs: number
  private readonly ttlPolicy: ArtifactTtlPolicy | false
  private readonly operationsRetentionMs: number
  private readonly orphanGraceMs: number
  private readonly incrementalVacuumPages: number
  private readonly scratchDirs: readonly string[]
  private readonly nowFn: () => number
  private readonly onError: ((stage: string, error: unknown) => void) | undefined

  private walTimer: ReturnType<typeof setInterval> | null = null
  private maintenanceTimer: ReturnType<typeof setInterval> | null = null
  private stopped = false
  private inFlight = false
  private latestReport: StorageMaintenanceReport | null = null

  constructor(options: StorageMaintenanceOptions) {
    this.store = options.store
    this.dataDir = resolve(options.dataDir ?? options.store.directory)
    this.getActiveRunIdsFn = options.getActiveRunIds
    this.walCheckpointIntervalMs = options.walCheckpointIntervalMs ?? DEFAULT_WAL_CHECKPOINT_INTERVAL_MS
    this.maintenanceIntervalMs = options.maintenanceIntervalMs ?? DEFAULT_MAINTENANCE_INTERVAL_MS
    this.ttlPolicy = resolveStorageMaintenancePolicy(options.ttlPolicy, options.env)
    this.operationsRetentionMs = options.operationsRetentionMs ?? DEFAULT_OPERATIONS_RETENTION_MS
    this.orphanGraceMs = Math.max(0, options.orphanGraceMs ?? DEFAULT_ORPHAN_GRACE_MS)
    this.incrementalVacuumPages = Math.max(0, Math.trunc(options.incrementalVacuumPages ?? DEFAULT_INCREMENTAL_VACUUM_PAGES))
    this.scratchDirs = options.scratchDirs ?? []
    this.nowFn = options.now ?? (() => Date.now())
    this.onError = options.onError
  }

  /** Start periodic `.unref()` maintenance timers (idempotent). */
  start(): void {
    this.stopped = false
    if (!this.walTimer && this.walCheckpointIntervalMs > 0) {
      this.walTimer = setInterval(() => {
        if (this.stopped) return
        try {
          this.runCheckpoint({ allowTruncate: false })
        } catch (error) {
          this.onError?.('wal_checkpoint', error)
        }
      }, this.walCheckpointIntervalMs)
      this.walTimer.unref()
    }
    if (!this.maintenanceTimer && this.maintenanceIntervalMs > 0) {
      this.maintenanceTimer = setInterval(() => {
        if (this.stopped) return
        try {
          this.runMaintenanceCycle()
        } catch (error) {
          this.onError?.('maintenance_cycle', error)
        }
      }, this.maintenanceIntervalMs)
      this.maintenanceTimer.unref()
    }
  }

  /** Stop all maintenance timers cleanly (idempotent). */
  stop(): void {
    this.stopped = true
    if (this.walTimer) {
      clearInterval(this.walTimer)
      this.walTimer = null
    }
    if (this.maintenanceTimer) {
      clearInterval(this.maintenanceTimer)
      this.maintenanceTimer = null
    }
  }

  isRunning(): boolean {
    return !this.stopped && (this.walTimer !== null || this.maintenanceTimer !== null)
  }

  lastReport(): StorageMaintenanceReport | null {
    return this.latestReport
  }

  /** Return a defensive copy of the resolved TTL policy, or `false` when automatic TTL pruning is disabled. */
  effectiveTtlPolicy(): ArtifactTtlPolicy | false {
    return this.ttlPolicy === false ? false : { ...this.ttlPolicy }
  }

  /**
   * Resolve active runs from both in-memory `AppRuntime` and SQLite `runs.status = 'running'`.
   * Fail-closed: a failed liveness query is a `fault`, never an empty (= "nothing active") set.
   */
  activeRunIdsResult(): StageResult<Set<string>> {
    return attempt('gc.active_runs', () => {
      const active = new Set<string>()
      for (const id of this.getActiveRunIdsFn?.() ?? []) {
        if (id) active.add(id)
      }
      const rows = this.store.client.prepare(
        "SELECT id FROM runs WHERE status = 'running'",
      ).all() as Array<{ id: string }>
      for (const row of rows) {
        if (row.id) active.add(row.id)
      }
      return active
    }, { maxAttempts: 3 })
  }

  /** Throwing variant of `activeRunIdsResult()` (raises `StageFaultError` instead of returning `[]`). */
  activeRunIds(): Set<string> {
    return unwrapStage(this.activeRunIdsResult())
  }

  /**
   * Take the authoritative, transactional GC liveness snapshot (pins active-run evidence in
   * `evidence_pins`). Returns a `fault` when ANY liveness query fails; callers must delete nothing.
   */
  collectLiveness(options: { now?: number } = {}): StageResult<GcLivenessSnapshot> {
    const flushed = attempt('gc.flush', () => this.store.flushNow())
    if (flushed.status === 'fault') return stageFault('gc.liveness', flushed.failure)
    return collectGcLivenessSnapshot(this.store.client, {
      inMemoryActiveRunIds: this.getActiveRunIdsFn?.() ?? [],
      isRunEligibleForGc: status => isEligibleForArtifactTtlPurge(status),
      tenantSegment: tenantBlobSegment,
      inWriteTransaction: fn => this.store.transaction(fn, { behavior: 'immediate' }),
      maxBusyAttempts: 2,
      now: options.now ?? this.nowFn(),
    })
  }

  /**
   * Run a SQLite WAL checkpoint. Always uses non-blocking `PASSIVE` while runs are active;
   * runs `TRUNCATE` + `PRAGMA incremental_vacuum` strictly when `allowTruncate` is true and
   * `activeRuns === 0`.
   */
  runCheckpoint(options: { allowTruncate?: boolean } = {}): WalCheckpointReport {
    this.store.flushNow()
    const active = this.activeRunIdsResult()
    // Fail closed: if liveness is unknown, assume runs are active (non-blocking PASSIVE only).
    const activeRuns = active.status === 'fault' ? Number.POSITIVE_INFINITY : active.value.size
    const useTruncate = Boolean(options.allowTruncate) && activeRuns === 0
    const mode: 'passive' | 'truncate' = useTruncate ? 'truncate' : 'passive'
    const pragma = useTruncate ? 'PRAGMA wal_checkpoint(TRUNCATE)' : 'PRAGMA wal_checkpoint(PASSIVE)'
    const row = this.store.client.prepare(pragma).get() as
      | { busy?: number; log?: number; checkpointed?: number }
      | undefined

    let incrementalVacuumRan = false
    if (useTruncate && this.incrementalVacuumPages > 0) {
      this.store.client.exec(`PRAGMA incremental_vacuum(${this.incrementalVacuumPages});`)
      incrementalVacuumRan = true
    }

    return {
      mode,
      busy: Number(row?.busy ?? 0),
      log: Number(row?.log ?? 0),
      checkpointed: Number(row?.checkpointed ?? 0),
      activeRuns: Number.isFinite(activeRuns) ? activeRuns : -1,
      incrementalVacuumRan,
      incrementalVacuumPages: incrementalVacuumRan ? this.incrementalVacuumPages : 0,
    }
  }

  /** Enforce bounded retention on the idempotency `operations` table (default 7-day window). */
  pruneOperations(options: { retentionMs?: number; now?: number } = {}): OperationsPruneReport {
    const retentionMs = options.retentionMs ?? this.operationsRetentionMs
    const now = options.now ?? this.nowFn()
    const cutoff = now - Math.max(0, retentionMs)
    if (!(retentionMs > 0)) {
      return { deleted: 0, cutoff, retentionMs }
    }
    const cols = this.store.client.prepare('PRAGMA table_info(operations)').all() as Array<{ name: string }>
    if (!cols.some(col => col.name === 'created_at')) {
      return { deleted: 0, cutoff, retentionMs }
    }
    const deleted = this.store.transaction(() => {
      const info = this.store.client.prepare(
        'DELETE FROM operations WHERE created_at < ?',
      ).run(cutoff)
      return Number(info.changes ?? 0)
    }, { behavior: 'immediate' })
    return { deleted, cutoff, retentionMs }
  }

  /**
   * Sweep stale orphaned disk files across `scratch/`, `artifacts/`, and `agent-sessions/`.
   * Never follows symlinks, never touches active run dirs, never removes DB-referenced files,
   * and respects `graceMs` so in-flight writes cannot be raced.
   */
  sweepOrphans(options: { graceMs?: number; now?: number } = {}): OrphanSweepReport {
    return unwrapStage(this.sweepOrphansStage(options))
  }

  /**
   * `StageResult` form of `sweepOrphans()`: returns a `fault` (with ZERO files deleted) when the
   * liveness snapshot cannot be taken. Pass `liveness` to reuse a snapshot taken earlier in the cycle.
   */
  sweepOrphansStage(
    options: { graceMs?: number | undefined; now?: number; liveness?: GcLivenessSnapshot } = {},
  ): StageResult<OrphanSweepReport> {
    const now = options.now ?? this.nowFn()
    let snapshot = options.liveness
    if (!snapshot) {
      const liveness = this.collectLiveness({ now })
      if (liveness.status === 'fault') return stageFault('gc.orphans', liveness.failure)
      snapshot = liveness.value
    }
    const host = {
      dataDir: this.dataDir,
      scratchDirs: this.scratchDirs,
      orphanGraceMs: this.orphanGraceMs,
      liveScratchDirs: liveStagedScratchDirRegistry(),
      safeUnlinkFile: jailedUnlinker(this.dataDir),
    }
    // A liveness snapshot with a non-custody protective id throws before any deletion -> `gc.orphans` fault.
    const liveness = snapshot
    return attempt('gc.orphans', () => sweepOrphansWithSnapshot(host, liveness, now, options.graceMs))
  }


  /**
   * Execute a full maintenance pass:
   *  1. Artifact/exchange/temp TTL purge (`artifact-ttl.ts`)
   *  2. Bounded `operations` table retention
   *  3. Orphan disk file sweep (`scratch/`, `artifacts/`, `agent-sessions/`)
   *  4. WAL checkpoint (`TRUNCATE` + `incremental_vacuum` when `activeRuns === 0`, else `PASSIVE`)
   */
  runMaintenanceCycle(options: { now?: number; graceMs?: number } = {}): StorageMaintenanceReport {
    if (this.inFlight && this.latestReport) {
      return this.latestReport
    }
    this.inFlight = true
    const now = options.now ?? this.nowFn()
    const errors: string[] = []
    const stages: Array<StageResult<unknown>> = []
    let ttl: ArtifactTtlPurgeResult | null = null
    let operations: OperationsPruneReport = { deleted: 0, cutoff: now, retentionMs: this.operationsRetentionMs }
    let orphans: OrphanSweepReport = emptyOrphanSweepReport()
    let canaryOutbox: StorageMaintenanceReport['canaryOutbox'] = null
    let checkpoint: WalCheckpointReport = {
      mode: 'passive',
      busy: 0,
      log: 0,
      checkpointed: 0,
      activeRuns: 0,
      incrementalVacuumRan: false,
      incrementalVacuumPages: 0,
    }
    const recordStage = <T>(result: StageResult<T>, label: string): T | undefined => {
      stages.push(result)
      if (result.status !== 'fault') return result.value
      errors.push(`${label}: ${result.failure.code}: ${result.failure.message}`)
      this.onError?.(label, result.failure)
      return undefined
    }

    try {
      // 0. Fail-closed liveness snapshot: every destructive stage below depends on it.
      const liveness = recordStage(this.collectLiveness({ now }), 'liveness')
      const gcAborted = liveness === undefined

      if (liveness) {
        if (this.ttlPolicy !== false) {
          const ttlPolicy = this.ttlPolicy
          ttl = recordStage(attempt('gc.ttl', () => purgeExpiredArtifacts(this.store, {
            ...ttlPolicy,
            // Runs owning pinned evidence are skipped entirely by the TTL purge.
            activeRunIds: new Set<string>([...liveness.activeRunIds, ...liveness.pinnedRunIds]),
            now,
          })), 'ttl') ?? null
        }

        operations = recordStage(attempt('gc.operations', () => this.pruneOperations({ now })), 'operations') ?? operations
        orphans = recordStage(this.sweepOrphansStage({ now, graceMs: options.graceMs, liveness }), 'orphans') ?? orphans

        // Canary outbox retention: only `promoted` rows age out; observed/dead-letter rows are kept.
        const outbox = new SqliteCanaryOutbox(this.store.client, { now: () => now })
        const pruned = recordStage(outbox.prunePromoted(this.operationsRetentionMs, now), 'canary_outbox_prune')
        const counts = recordStage(outbox.counts(), 'canary_outbox_counts')
        if (pruned !== undefined && counts) {
          canaryOutbox = { observed: counts.observed, promoted: counts.promoted, deadLetter: counts.dead_letter, pruned }
        }
      }

      checkpoint = recordStage(attempt('gc.checkpoint', () => this.runCheckpoint({ allowTruncate: !gcAborted })), 'checkpoint') ?? checkpoint

      const report: StorageMaintenanceReport = {
        ranAt: new Date(now).toISOString(),
        activeRuns: checkpoint.activeRuns,
        checkpoint,
        ttl,
        operations,
        orphans,
        errors,
        gcAborted,
        pins: liveness?.pins ?? { pinned: 0, released: 0, expired: 0 },
        canaryOutbox,
        completeness: buildRunCompletenessReport(stages),
      }
      this.latestReport = report
      return report
    } finally {
      this.inFlight = false
    }
  }
}

/**
 * Unified Docker lab container lifecycle supervisor (M-6, M-20).
 *
 * Single owner for:
 *   - Active lab run/container tracking across LabRunner instances in a process
 *   - Owner-PID labeling (`dev.kovo.owner-pid`) so live sibling processes are never disrupted
 *   - Durable crash-recovery state records and SQLite `LabContainerStore` row synchronization
 *   - Startup orphan Docker reaping (`recoverAll`) that removes live Docker containers, networks,
 *     volumes, and scratch directories *before* clearing SQLite registry rows
 *   - Synchronous signal/exit best-effort reaping (`reapSyncAll`)
 *
 * Facade over cohesive `container-supervisor-*.ts` sub-modules: `-contract` (owner labels + types),
 * `-records` (crash-recovery record files), `-signals` (signal/exit reaping hooks), and the class
 * chain `-registry` -> `-reaper` -> `ContainerSupervisor` (option resolution, label scans, recovery).
 */
import { readFileSync, readlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import {
  LAB_LABELS,
  LAB_PATHS,
  LAB_STATE_DIR_ENV,
  runDocker,
  safeRemoveLabTempDir,
  validateLabRunId,
} from '../../lab-proxy.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
import type {
  ContainerSupervisorOptions,
  LabContainerStore,
  LabReclaimResult,
  LabRecoveryResult,
  LabRunRecord,
  PersistedLabContainerRef,
} from './container-supervisor-contract.ts'
import { ContainerSupervisorReaper, isMissingContainerError } from './container-supervisor-reaper.ts'
import {
  labRunRecordPath,
  readTrustedLabRunRecordText,
  removeLabRunRecord,
  scanTrustedLabRunRecords,
} from './container-supervisor-records.ts'

export {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
export type {
  ContainerSupervisorOptions,
  LabContainerStatus,
  LabContainerStore,
  LabReclaimResult,
  LabRecoveryResult,
  LabRunRecord,
  PersistedLabContainerRef,
  SupervisedTargetHandle,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
export { labRunRecordPath, removeLabRunRecord, writeLabRunRecord } from './container-supervisor-records.ts'
export { bindLabSignalHooks } from './container-supervisor-signals.ts'
export type { LabSignalHookOptions, LabSignalHookTarget } from './container-supervisor-signals.ts'

export const DEFAULT_LAB_FOREIGN_OWNER_TTL_MS = 30 * 60_000

function readSupervisorPidNamespace(): string | null {
  try {
    const link = readlinkSync('/proc/self/ns/pid').trim()
    return link || null
  } catch {
    return null
  }
}

function readSupervisorStartTicks(pid: number | 'self' = 'self'): string | null {
  try {
    const raw = readFileSync(`/proc/${pid}/stat`, 'utf8')
    const closeParen = raw.lastIndexOf(')')
    if (closeParen < 0) return null
    const rest = raw.slice(closeParen + 1).trim().split(/\s+/)
    const ticks = rest[19]
    return ticks && /^\d+$/.test(ticks) ? ticks : null
  } catch {
    return null
  }
}

function normalizeLabelValue(raw: string | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed === '<no value>') return null
  return trimmed
}

const MAX_RECOVERED_RUNS = 32

// ===========================================================================
// Durable crash-recovery state records
// ===========================================================================

/** Directory holding crash-recovery records; owner-only, never inside the repo. */
export function labStateDir(env: NodeJS.ProcessEnv = process.env): string {
  const configured = env[LAB_STATE_DIR_ENV]?.trim()
  return configured && isAbsolute(configured) ? configured : join(tmpdir(), 'kovo-lab-state')
}

export function readLabRunRecord(stateDir: string, runId: string): LabRunRecord | null {
  const recordPath = labRunRecordPath(stateDir, runId)
  try {
    const read = readTrustedLabRunRecordText(recordPath)
    if (!read.ok) return null
    const raw = read.text
    const parsed = JSON.parse(raw) as Partial<LabRunRecord>
    if (!parsed || parsed.version !== 1 || parsed.runId !== runId) return null
    if (!Array.isArray(parsed.containerNames) || !Array.isArray(parsed.containerIds)) return null
    return {
      version: 1,
      runId,
      networkName: typeof parsed.networkName === 'string' ? parsed.networkName : '',
      containerNames: parsed.containerNames.filter((name): name is string => typeof name === 'string').slice(0, 32),
      containerIds: parsed.containerIds.filter((id): id is string => typeof id === 'string').slice(0, 32),
      ...(typeof parsed.proxyContainerName === 'string' ? { proxyContainerName: parsed.proxyContainerName } : {}),
      volumes: Array.isArray(parsed.volumes)
        ? parsed.volumes.filter((name): name is string => typeof name === 'string').slice(0, 32)
        : [],
      ...(typeof parsed.sanitizedRepoDir === 'string' ? { sanitizedRepoDir: parsed.sanitizedRepoDir } : {}),
      ...(typeof parsed.telemetryDir === 'string' ? { telemetryDir: parsed.telemetryDir } : {}),
      ...(parsed.ownsTelemetryDir === true ? { ownsTelemetryDir: true } : {}),
      ...(typeof parsed.proxyDir === 'string' ? { proxyDir: parsed.proxyDir } : {}),
      startedAt: typeof parsed.startedAt === 'number' ? parsed.startedAt : Date.now(),
      updatedAt: typeof parsed.updatedAt === 'number' ? parsed.updatedAt : Date.now(),
      pid: typeof parsed.pid === 'number' ? parsed.pid : 0,
    }
  } catch {
    return null
  }
}

function defaultIsPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code
    return code === 'EPERM'
  }
}

// ===========================================================================
// ContainerSupervisor
// ===========================================================================

export class ContainerSupervisor extends ContainerSupervisorReaper {
  private readonly isPidAliveFn: (pid: number) => boolean
  private readonly readPidStartTimeFn: (pid: number) => string | null
  private readonly foreignOwnerTtlMs: number

  constructor(options: ContainerSupervisorOptions = {}) {
    const env = options.env ?? process.env
    super({
      docker: options.docker ?? runDocker,
      env,
      stateDir: options.stateDir ?? labStateDir(env),
      ownerPid: options.ownerPid ?? process.pid,
      ownerPidNs: options.ownerPidNs !== undefined ? options.ownerPidNs : readSupervisorPidNamespace(),
      ownerStartTime: options.ownerStartTime !== undefined ? options.ownerStartTime : readSupervisorStartTicks('self'),
    })
    this.isPidAliveFn = options.isPidAlive ?? defaultIsPidAlive
    this.readPidStartTimeFn = options.readPidStartTime ?? readSupervisorStartTicks
    this.foreignOwnerTtlMs = Math.max(0, options.foreignOwnerTtlMs ?? DEFAULT_LAB_FOREIGN_OWNER_TTL_MS)
  }

  async listByLabel(kind: 'container' | 'network' | 'volume', runId: string): Promise<string[]> {
    const args = kind === 'container'
      ? ['ps', '-aq', '--filter', `label=${LAB_LABELS.run}=${runId}`]
      : kind === 'network'
        ? ['network', 'ls', '-q', '--filter', `label=${LAB_LABELS.run}=${runId}`]
        : ['volume', 'ls', '-q', '--filter', `label=${LAB_LABELS.run}=${runId}`]
    try {
      const out = await this.docker(args, AbortSignal.timeout(10_000))
      return out.trim().split(/\s+/).filter(Boolean).slice(0, 64)
    } catch {
      return []
    }
  }

  deleteContainerRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): void {
    if (!storage) return
    try {
      const extended = storage as unknown as {
        deleteLabContainer?: (runId: string, containerName: string) => void
        client?: { prepare: (sql: string) => { run: (...params: unknown[]) => unknown } }
      }
      if (typeof extended.deleteLabContainer === 'function') {
        extended.deleteLabContainer(runId, containerName)
        return
      }
      if (extended.client) {
        extended.client
          .prepare('DELETE FROM lab_containers WHERE run_id = ? AND container_name = ?')
          .run(runId, containerName)
      }
    } catch {
      // Best-effort: a stale row is reclaimed on the next restart.
    }
  }

  /**
   * Reclaim containers persisted in SQLite (`Store.recover()`). Each candidate is removed only
   * when its `dev.kovo.run` label matches the requested run.
   */
  async reclaimPersisted(
    containers: ReadonlyArray<PersistedLabContainerRef>,
    storage?: LabContainerStore,
  ): Promise<LabReclaimResult> {
    const result: LabReclaimResult = { removed: 0, skipped: 0, mismatched: 0 }
    const seen = new Set<string>()
    for (const ref of containers.slice(0, 64)) {
      if (
        typeof ref?.runId !== 'string' ||
        typeof ref?.containerName !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(ref.runId) ||
        !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(ref.containerName)
      ) {
        result.skipped += 1
        continue
      }
      const key = `${ref.runId}\u0000${ref.containerName}`
      if (seen.has(key)) continue
      seen.add(key)

      let label: string | null = null
      try {
        label = (await this.docker(
          ['inspect', '-f', `{{index .Config.Labels "${LAB_LABELS.run}"}}`, ref.containerName],
          AbortSignal.timeout(5_000),
        )).trim()
      } catch (err) {
        if (isMissingContainerError(err)) {
          this.deleteContainerRow(storage, ref.runId, ref.containerName)
        }
        result.skipped += 1
        continue
      }
      if (label !== ref.runId) {
        result.mismatched += 1
        continue
      }
      const removed = await this.tryDocker(['container', 'rm', '--force', ref.containerName], AbortSignal.timeout(10_000))
      if (removed) {
        result.removed += 1
        this.deleteContainerRow(storage, ref.runId, ref.containerName)
      } else {
        result.skipped += 1
      }
    }
    return result
  }

  /**
   * Reap every resource for a run: containers/networks/volumes by label, plus every path in the
   * persisted crash record and SQLite registry rows. Idempotent.
   */
  async recover(
    runId: string,
    storage?: LabContainerStore,
    extraContainerNames: readonly string[] = [],
  ): Promise<LabRecoveryResult> {
    validateLabRunId(runId)
    if (this.inFlightBootIds.has(runId)) {
      return {
        runId,
        containersRemoved: 0,
        networksRemoved: 0,
        volumesRemoved: 0,
        tempDirsRemoved: 0,
        recoveredFromRecord: false,
      }
    }
    if (this.active.has(runId)) {
      await this.stopRun(runId)
    }
    const record = readLabRunRecord(this.stateDir, runId)
    const result: LabRecoveryResult = {
      runId,
      containersRemoved: 0,
      networksRemoved: 0,
      volumesRemoved: 0,
      tempDirsRemoved: 0,
      recoveredFromRecord: record !== null,
    }

    const containerTargets = new Set<string>([
      ...(record?.containerNames ?? []),
      ...(record?.containerIds ?? []),
      ...(record?.proxyContainerName ? [record.proxyContainerName] : []),
      ...extraContainerNames,
      ...(await this.listByLabel('container', runId)),
    ])
    const processedContainers = new Set<string>()
    for (const target of containerTargets) {
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(target)) continue
      if (await this.removeContainerAndRow(storage, runId, target)) result.containersRemoved += 1
      processedContainers.add(target)
    }
    if (storage) {
      try {
        for (const row of storage.listLabContainers(runId)) {
          if (processedContainers.has(row.containerName)) continue
          if (await this.removeContainerAndRow(storage, runId, row.containerName)) result.containersRemoved += 1
        }
      } catch {
        // Registry cleanup is best-effort; the next recoverAll() retries.
      }
    }

    const networkTargets = new Set<string>([
      ...(record?.networkName ? [record.networkName] : []),
      ...(await this.listByLabel('network', runId)),
    ])
    for (const network of networkTargets) {
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(network)) continue
      if (await this.tryDocker(['network', 'rm', network])) result.networksRemoved += 1
    }

    const volumeTargets = new Set<string>([
      ...(record?.volumes ?? []),
      ...(await this.listByLabel('volume', runId)),
    ])
    for (const volume of volumeTargets) {
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(volume)) continue
      if (await this.tryDocker(['volume', 'rm', '--force', volume])) result.volumesRemoved += 1
    }

    if (safeRemoveLabTempDir(record?.sanitizedRepoDir, [LAB_PATHS.repoPrefix])) result.tempDirsRemoved += 1
    if (record?.ownsTelemetryDir && safeRemoveLabTempDir(record.telemetryDir)) result.tempDirsRemoved += 1
    if (safeRemoveLabTempDir(record?.proxyDir, [LAB_PATHS.proxyPrefix])) result.tempDirsRemoved += 1

    removeLabRunRecord(this.stateDir, runId)
    return result
  }

  /**
   * Namespace-safe owner liveness predicate (H-31):
   * - Foreign PID namespace (`pidNs` present and != `this.ownerPidNs`): never probe local PID
   *   table (even for PID 1); spare until `foreignOwnerTtlMs` has elapsed.
   * - Same PID namespace (or legacy unlabeled record): check `isPidAlive` AND start-time when
   *   present so recycled PIDs are detected and reaped.
   */
  private isOwnerLiveOrProtected(input: {
    pid: number
    pidNs?: string | null
    startTime?: string | null
    createdAtMs?: number | null
  }): boolean {
    if (input.pid <= 0) return false
    const pidNs = normalizeLabelValue(input.pidNs ?? undefined)
    if (pidNs !== null && (!this.ownerPidNs || pidNs !== this.ownerPidNs)) {
      if (input.createdAtMs === null || input.createdAtMs === undefined || !Number.isFinite(input.createdAtMs)) {
        return true
      }
      return Date.now() - input.createdAtMs < this.foreignOwnerTtlMs
    }
    if (input.pid === this.ownerPid) {
      return false
    }
    if (!this.isPidAliveFn(input.pid)) return false
    const startTime = normalizeLabelValue(input.startTime ?? undefined)
    if (startTime !== null) {
      const liveStart = this.readPidStartTimeFn(input.pid)
      if (liveStart !== null && liveStart !== startTime) return false
    }
    return true
  }

  /**
   * Recover every orphaned run found in persisted crash records, Docker `dev.kovo.lab=1` label
   * scans (skipping containers owned by a different still-alive PID or foreign PID namespace
   * within TTL or currently booting), and optional `LabContainerStore` / pre-collected persisted rows.
   */
  async recoverAll(
    storage?: LabContainerStore,
    options: { includeLiveOwners?: boolean; persistedContainers?: ReadonlyArray<PersistedLabContainerRef> } = {},
  ): Promise<LabRecoveryResult[]> {
    const runIds = new Set<string>()
    const extraContainersByRun = new Map<string, string[]>()
    const liveOwnerRunIds = new Set<string>()
    const isProtectedRun = (runId: string) => this.active.has(runId) || this.inFlightBootIds.has(runId)

    // 0. Optional pre-collected persisted rows (e.g., returned by Store.recover() before row wipe)
    for (const ref of options.persistedContainers ?? []) {
      if (
        typeof ref?.runId !== 'string'
        || typeof ref?.containerName !== 'string'
        || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(ref.runId)
        || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(ref.containerName)
      ) {
        continue
      }
      if (isProtectedRun(ref.runId)) continue
      runIds.add(ref.runId)
      const list = extraContainersByRun.get(ref.runId) ?? []
      list.push(ref.containerName)
      extraContainersByRun.set(ref.runId, list)
    }

    // 1. Persisted JSON crash-recovery records
    // Foreign-owned / world-writable / symlinked state dirs and records are refused fail-closed.
    const recordScan = scanTrustedLabRunRecords(this.stateDir)
    if (recordScan.refused.length > 0) {
      console.warn(
        `[container-supervisor] refused ${recordScan.refused.length} untrusted lab state record path(s): ${[...new Set(recordScan.refused.map(r => r.reason))].join(',')}`,
      )
    }
    try {
      for (const { text } of recordScan.records) {
        try {
          const parsed = JSON.parse(text) as {
            runId?: unknown
            pid?: unknown
            pidNs?: unknown
            pidStartTime?: unknown
            updatedAt?: unknown
            startedAt?: unknown
          }
          const pid = typeof parsed.pid === 'number' ? parsed.pid : 0
          const createdAtMs = typeof parsed.updatedAt === 'number'
            ? parsed.updatedAt
            : (typeof parsed.startedAt === 'number' ? parsed.startedAt : null)
          if (
            !options.includeLiveOwners
            && this.isOwnerLiveOrProtected({
              pid,
              pidNs: typeof parsed.pidNs === 'string' ? parsed.pidNs : null,
              startTime: typeof parsed.pidStartTime === 'string' ? parsed.pidStartTime : null,
              createdAtMs,
            })
          ) {
            if (typeof parsed.runId === 'string') liveOwnerRunIds.add(parsed.runId)
            continue
          }
          if (typeof parsed.runId === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(parsed.runId)) {
            if (!isProtectedRun(parsed.runId)) runIds.add(parsed.runId)
          }
        } catch {
          // Ignore unreadable/corrupt records; the label scan below still finds live orphans.
        }
      }
    } catch {
      // No state dir yet.
    }

    // 2. Store orphaned / stale rows (M-6): inspect active/orphaned rows BEFORE deletion
    for (const storeRunId of this.collectStoreOrphanRunIds(storage)) {
      if (!isProtectedRun(storeRunId)) {
        runIds.add(storeRunId)
      }
    }

    // 3. Docker label scan (`dev.kovo.lab=1`), checking `dev.kovo.owner-pid` + namespace/start-time when present
    try {
      const ids = (await this.docker(['ps', '-aq', '--filter', `label=${LAB_LABELS.lab}=1`], AbortSignal.timeout(10_000)))
        .trim()
        .split(/\s+/)
        .filter(Boolean)
        .slice(0, 64)
      if (ids.length > 0) {
        const labels = await this.docker(
          [
            'inspect',
            '-f',
            `{{index .Config.Labels "${LAB_LABELS.run}"}}\t{{index .Config.Labels "${LAB_OWNER_PID_LABEL}"}}\t{{index .Config.Labels "${LAB_OWNER_PID_NS_LABEL}"}}\t{{index .Config.Labels "${LAB_OWNER_START_TIME_LABEL}"}}\t{{.CreatedAt}}`,
            ...ids,
          ],
          AbortSignal.timeout(10_000),
        )
        const lines = labels.split('\n').map(l => l.trim()).filter(Boolean)
        for (let i = 0; i < lines.length; i += 1) {
          const line = lines[i]
          const [rawRunId = '', ownerPidRaw = '', ownerPidNsRaw = '', ownerStartTimeRaw = '', createdAtRaw = ''] = line.split('\t')
          const runId = rawRunId.trim()
          const ownerPidNum = /^\d+$/.test(ownerPidRaw.trim()) ? Number(ownerPidRaw.trim()) : 0
          const parsedCreatedAt = createdAtRaw.trim() ? Date.parse(createdAtRaw.trim()) : NaN
          const isOtherLiveOwner = !options.includeLiveOwners
            && this.isOwnerLiveOrProtected({
              pid: ownerPidNum,
              pidNs: ownerPidNsRaw,
              startTime: ownerStartTimeRaw,
              createdAtMs: Number.isFinite(parsedCreatedAt) ? parsedCreatedAt : null,
            })
          if (isOtherLiveOwner) {
            if (runId && runId !== '<no value>') liveOwnerRunIds.add(runId)
            continue
          }

          if (
            runId
            && runId !== '<no value>'
            && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(runId)
          ) {
            if (!isProtectedRun(runId)) {
              runIds.add(runId)
            }
          } else if (ids[i] && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(ids[i])) {
            // Unlabelled-run container carrying `dev.kovo.lab=1` with dead/no owner PID: reap directly.
            await this.tryDocker(['container', 'rm', '--force', ids[i]], AbortSignal.timeout(10_000))
          }
        }
      }
    } catch {
      // Docker unavailable: records still get cleaned up.
    }

    const results: LabRecoveryResult[] = []
    for (const runId of [...runIds].slice(0, MAX_RECOVERED_RUNS)) {
      if (runId === '<no value>' || isProtectedRun(runId) || liveOwnerRunIds.has(runId)) continue
      results.push(await this.recover(runId, storage, extraContainersByRun.get(runId)))
    }
    return results
  }
}

let sharedSupervisor: ContainerSupervisor | undefined

export function getSharedContainerSupervisor(): ContainerSupervisor {
  if (!sharedSupervisor) {
    sharedSupervisor = new ContainerSupervisor()
  }
  return sharedSupervisor
}

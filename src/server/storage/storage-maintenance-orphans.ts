/**
 * Orphan disk sweeper for `StorageMaintenanceController` (split from `storage-maintenance.ts`).
 *
 * DB-authoritative, symlink-safe sweep across `scratch/`, `artifacts/`, and `agent-sessions/` driven
 * by ONE fail-closed GC liveness snapshot (`repos/evidence-pins.ts`): never deletes active run dirs,
 * live references, or in-flight files within the grace window. The facade binds its data dir, scratch
 * roots, grace window and `safeUnlinkFile` primitive through `OrphanSweepHost`.
 */
import { lstatSync, readdirSync, realpathSync, rmdirSync, unlinkSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import type { GcLivenessSnapshot } from './repos/evidence-pins.ts'
import { emptyOrphanSweepReport } from './storage-maintenance-reports.ts'
import type { OrphanSweepReport } from './storage-maintenance-reports.ts'
import { isSafePathSegment } from './store-session.ts'

/** Facade-owned inputs for the orphan sweep (bound by `StorageMaintenanceController`). */
export interface OrphanSweepHost {
  readonly dataDir: string
  readonly scratchDirs: readonly string[]
  readonly orphanGraceMs: number
  /** Resolved paths of live staged scratch dirs (`/repos` snapshots, PTC/IPC dirs) never swept while registered. */
  readonly liveScratchDirs: ReadonlySet<string>
  readonly safeUnlinkFile: (path: string) => {
    deleted: boolean
    bytes: number
    skippedSymlink: boolean
  }
}

// kovo-cap: physical:ORPHAN_SWEEP_WALK_OOM_GUARD — directory entries visited per sweep root (bounds lstat/readdir work).
const MAX_WALK_ENTRIES = 50_000

type LiveDirMatcher = (name: string, full: string) => boolean

/**
 * Match scratch entries against live staged dirs by resolved path (basename pre-check keeps realpath
 * off the hot path). An entry whose basename matches a live dir but cannot be resolved fails closed
 * (treated as live) so a transient lstat/realpath race never unlinks an in-use snapshot.
 */
function liveScratchDirMatcher(liveScratchDirs: ReadonlySet<string>): LiveDirMatcher {
  const liveDirs = new Set(liveScratchDirs)
  const liveNames = new Set([...liveDirs].map(dir => basename(dir)))
  return (name, full) => {
    if (!liveNames.has(name)) return false
    if (liveDirs.has(full)) return true
    try {
      return liveDirs.has(realpathSync(full))
    } catch {
      return true
    }
  }
}

function isProtectedByActiveRunName(name: string, activeRunIds: ReadonlySet<string>): boolean {
  if (activeRunIds.has(name)) return true
  for (const runId of activeRunIds) {
    if (runId.length >= 6 && name.includes(runId)) return true
  }
  return false
}

/**
 * Recursively sweep stale regular files (`mtimeMs <= cutoffMs`) and empty subdirectories inside
 * `root`, never following symlinks and skipping entries matching protected names.
 */
function sweepStaleTree(
  root: string,
  cutoffMs: number,
  options: {
    removeRootIfEmpty: boolean
    protectedNames?: ReadonlySet<string>
    activeRunIds?: ReadonlySet<string>
    isLiveDir?: LiveDirMatcher
  },
): {
  filesDeleted: number
  dirsRemoved: number
  bytesFreed: number
  symlinksSkipped: number
  skippedActive: number
} {
  let filesDeleted = 0
  let dirsRemoved = 0
  let bytesFreed = 0
  let symlinksSkipped = 0
  let skippedActive = 0
  let seen = 0

  const walk = (dir: string, isRoot: boolean): boolean => {
    let entries
    let initialDirMtimeMs = 0
    try {
      const stat = lstatSync(dir)
      if (stat.isSymbolicLink()) {
        symlinksSkipped += 1
        return false
      }
      if (!stat.isDirectory()) return false
      initialDirMtimeMs = stat.mtimeMs
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      return false
    }

    let remaining = 0
    let removedAnyChild = false
    for (const entry of entries) {
      seen += 1
      if (seen > MAX_WALK_ENTRIES) {
        remaining += 1
        continue
      }
      if (options.protectedNames?.has(entry.name)) {
        remaining += 1
        continue
      }
      if (options.activeRunIds && isProtectedByActiveRunName(entry.name, options.activeRunIds)) {
        skippedActive += 1
        remaining += 1
        continue
      }
      const full = join(dir, entry.name)
      let info
      try {
        info = lstatSync(full)
      } catch {
        continue
      }
      if (info.isSymbolicLink()) {
        symlinksSkipped += 1
        remaining += 1
        continue
      }
      if (info.isDirectory() && options.isLiveDir?.(entry.name, full)) {
        skippedActive += 1
        remaining += 1
        continue
      }
      if (info.isDirectory()) {
        const emptied = walk(full, false)
        if (emptied) removedAnyChild = true
        else remaining += 1
      } else if (info.isFile()) {
        if (info.mtimeMs <= cutoffMs) {
          try {
            unlinkSync(full)
            filesDeleted += 1
            bytesFreed += info.size
            removedAnyChild = true
          } catch {
            remaining += 1
          }
        } else {
          remaining += 1
        }
      } else {
        remaining += 1
      }
    }

    const canRemove = isRoot ? options.removeRootIfEmpty : true
    // Note: unlinking a stale child updates the parent directory's mtime on POSIX, so check the
    // directory's pre-unlink mtime (or whether we just emptied it of stale children).
    if (canRemove && remaining === 0 && (removedAnyChild || initialDirMtimeMs <= cutoffMs)) {
      try {
        const dirStat = lstatSync(dir)
        if (!dirStat.isSymbolicLink()) {
          rmdirSync(dir)
          dirsRemoved += 1
          return true
        }
      } catch {
        return false
      }
    }
    return false
  }

  walk(root, true)
  return { filesDeleted, dirsRemoved, bytesFreed, symlinksSkipped, skippedActive }
}

function parseSessionIdFromFileName(name: string): string | null {
  for (const suffix of ['.sqlite-wal', '.sqlite-shm', '.sqlite']) {
    if (name.endsWith(suffix) && name.length > suffix.length) {
      return name.slice(0, -suffix.length)
    }
  }
  return null
}

function parseArtifactIdFromFileName(name: string): string | null {
  if (name.endsWith('.txt') && name.length > 4) {
    return name.slice(0, -4)
  }
  return null
}

export function sweepOrphansWithSnapshot(
  host: OrphanSweepHost,
  snapshot: GcLivenessSnapshot,
  now: number,
  graceMsOverride?: number,
): OrphanSweepReport {
  const graceMs = Math.max(0, graceMsOverride ?? host.orphanGraceMs)
  const cutoffMs = now - graceMs
  const report = emptyOrphanSweepReport()
  const {
    protectedRunIds,
    liveRunIds,
    liveTenantSegments,
    liveSessionIds,
    activeSessionIds,
    referencedArtifacts,
    referencedBlobs,
  } = snapshot

  // 1. Sweep stale orphaned files & dirs under <dataDir>/scratch (and any extra scratchDirs).
  const scratchRoots = new Set<string>([
    join(host.dataDir, 'scratch'),
    ...host.scratchDirs.map(dir => resolve(dir)),
  ])
  const scratchProtected = new Set<string>([...protectedRunIds, ...activeSessionIds])
  const isLiveDir = liveScratchDirMatcher(host.liveScratchDirs)
  for (const root of scratchRoots) {
    const swept = sweepStaleTree(root, cutoffMs, {
      removeRootIfEmpty: false,
      protectedNames: scratchProtected,
      activeRunIds: protectedRunIds,
      isLiveDir,
    })
    report.scratchFilesDeleted += swept.filesDeleted
    report.scratchDirsRemoved += swept.dirsRemoved
    report.scratchBytesFreed += swept.bytesFreed
    report.symlinksSkipped += swept.symlinksSkipped
    report.skippedActiveRuns += swept.skippedActive
  }

  // 2. Sweep stale unreferenced artifacts under <dataDir>/artifacts/.
  sweepArtifactsDir(
    host,
    join(host.dataDir, 'artifacts'),
    cutoffMs,
    {
      activeRuns: protectedRunIds,
      liveRunIds,
      liveTenantSegments,
      referencedArtifacts,
      referencedBlobs,
    },
    report,
  )

  // 3. Sweep orphaned agent session DBs / run directories under <dataDir>/agent-sessions/.
  sweepAgentSessionsDir(
    host,
    join(host.dataDir, 'agent-sessions'),
    cutoffMs,
    { activeRuns: protectedRunIds, liveRunIds, liveSessionIds },
    report,
  )

  return report
}

function sweepArtifactsDir(
  host: OrphanSweepHost,
  artifactsRoot: string,
  cutoffMs: number,
  refs: {
    activeRuns: ReadonlySet<string>
    liveRunIds: ReadonlySet<string>
    liveTenantSegments: ReadonlySet<string>
    referencedArtifacts: ReadonlySet<string>
    referencedBlobs: ReadonlySet<string>
  },
  report: OrphanSweepReport,
): void {
  let entries
  try {
    const stat = lstatSync(artifactsRoot)
    if (stat.isSymbolicLink() || !stat.isDirectory()) return
    entries = readdirSync(artifactsRoot, { withFileTypes: true })
  } catch {
    return
  }

  let seen = 0
  for (const entry of entries) {
    seen += 1
    if (seen > MAX_WALK_ENTRIES) break
    if (!isSafePathSegment(entry.name)) continue
    const full = join(artifactsRoot, entry.name)
    let info
    try {
      info = lstatSync(full)
    } catch {
      continue
    }
    if (info.isSymbolicLink()) {
      report.symlinksSkipped += 1
      continue
    }
    if (info.isFile()) {
      const artifactId = parseArtifactIdFromFileName(entry.name)
      if (!artifactId) continue
      if (refs.referencedArtifacts.has(artifactId)) continue
      if (info.mtimeMs > cutoffMs) continue
      const res = host.safeUnlinkFile(full)
      if (res.skippedSymlink) report.symlinksSkipped += 1
      if (res.deleted) {
        report.artifactFilesDeleted += 1
        report.artifactBytesFreed += res.bytes
      }
      continue
    }
    if (!info.isDirectory()) continue

    if (refs.activeRuns.has(entry.name)) {
      report.skippedActiveRuns += 1
      continue
    }

    if (refs.liveRunIds.has(entry.name)) {
      // Live inactive run directory: remove only unreferenced stale artifact/blob files.
      sweepUnreferencedArtifactSubtree(
        host,
        full,
        cutoffMs,
        refs.referencedArtifacts,
        report,
        false,
      )
      continue
    }

    if (refs.liveTenantSegments.has(entry.name)) {
      // Tenant blob partition (`artifacts/<tenant>/blobs/<bucket>/<blobId>.txt`): sweep only unreferenced stale blobs.
      const blobsDir = join(full, 'blobs')
      sweepUnreferencedArtifactSubtree(
        host,
        blobsDir,
        cutoffMs,
        refs.referencedBlobs,
        report,
        false,
      )
      continue
    }

    // Orphaned run directory (no longer in `runs` and not active): sweep stale files & empty dirs.
    const swept = sweepStaleTree(full, cutoffMs, {
      removeRootIfEmpty: true,
      activeRunIds: refs.activeRuns,
    })
    report.artifactFilesDeleted += swept.filesDeleted
    report.artifactDirsRemoved += swept.dirsRemoved
    report.artifactBytesFreed += swept.bytesFreed
    report.symlinksSkipped += swept.symlinksSkipped
    report.skippedActiveRuns += swept.skippedActive
  }
}

function sweepUnreferencedArtifactSubtree(
  host: OrphanSweepHost,
  dir: string,
  cutoffMs: number,
  referencedIds: ReadonlySet<string>,
  report: OrphanSweepReport,
  removeRootIfEmpty: boolean,
): boolean {
  let entries
  let initialDirMtimeMs = 0
  try {
    const stat = lstatSync(dir)
    if (stat.isSymbolicLink()) {
      report.symlinksSkipped += 1
      return false
    }
    if (!stat.isDirectory()) return false
    initialDirMtimeMs = stat.mtimeMs
    entries = readdirSync(dir, { withFileTypes: true })
  } catch {
    return false
  }

  let remaining = 0
  let removedAnyChild = false
  for (const entry of entries) {
    const full = join(dir, entry.name)
    let info
    try {
      info = lstatSync(full)
    } catch {
      continue
    }
    if (info.isSymbolicLink()) {
      report.symlinksSkipped += 1
      remaining += 1
      continue
    }
    if (info.isDirectory()) {
      const emptied = sweepUnreferencedArtifactSubtree(
        host,
        full,
        cutoffMs,
        referencedIds,
        report,
        true,
      )
      if (emptied) removedAnyChild = true
      else remaining += 1
    } else if (info.isFile()) {
      const artifactId = parseArtifactIdFromFileName(entry.name)
      if (artifactId && !referencedIds.has(artifactId) && info.mtimeMs <= cutoffMs) {
        const res = host.safeUnlinkFile(full)
        if (res.skippedSymlink) {
          report.symlinksSkipped += 1
          remaining += 1
        } else if (res.deleted) {
          report.artifactFilesDeleted += 1
          report.artifactBytesFreed += res.bytes
          removedAnyChild = true
        } else {
          remaining += 1
        }
      } else {
        remaining += 1
      }
    } else {
      remaining += 1
    }
  }

  if (removeRootIfEmpty && remaining === 0 && (removedAnyChild || initialDirMtimeMs <= cutoffMs)) {
    try {
      const stat = lstatSync(dir)
      if (!stat.isSymbolicLink()) {
        rmdirSync(dir)
        report.artifactDirsRemoved += 1
        return true
      }
    } catch {
      return false
    }
  }
  return false
}

function sweepAgentSessionsDir(
  host: OrphanSweepHost,
  sessionsRoot: string,
  cutoffMs: number,
  refs: {
    activeRuns: ReadonlySet<string>
    liveRunIds: ReadonlySet<string>
    liveSessionIds: ReadonlySet<string>
  },
  report: OrphanSweepReport,
): void {
  let entries
  try {
    const stat = lstatSync(sessionsRoot)
    if (stat.isSymbolicLink() || !stat.isDirectory()) return
    entries = readdirSync(sessionsRoot, { withFileTypes: true })
  } catch {
    return
  }

  let seen = 0
  for (const entry of entries) {
    seen += 1
    if (seen > MAX_WALK_ENTRIES) break
    if (!isSafePathSegment(entry.name)) continue
    const full = join(sessionsRoot, entry.name)
    let info
    try {
      info = lstatSync(full)
    } catch {
      continue
    }
    if (info.isSymbolicLink()) {
      report.symlinksSkipped += 1
      continue
    }
    if (info.isDirectory()) {
      if (refs.activeRuns.has(entry.name)) {
        report.skippedActiveRuns += 1
        continue
      }
      if (refs.liveRunIds.has(entry.name)) continue
      const swept = sweepStaleTree(full, cutoffMs, {
        removeRootIfEmpty: true,
        activeRunIds: refs.activeRuns,
      })
      report.sessionFilesDeleted += swept.filesDeleted
      report.sessionDirsRemoved += swept.dirsRemoved
      report.sessionBytesFreed += swept.bytesFreed
      report.symlinksSkipped += swept.symlinksSkipped
      report.skippedActiveRuns += swept.skippedActive
      continue
    }
    if (!info.isFile()) continue
    const sessionId = parseSessionIdFromFileName(entry.name)
    if (!sessionId) continue
    if (refs.liveSessionIds.has(sessionId)) continue
    if (isProtectedByActiveRunName(sessionId, refs.activeRuns)) {
      report.skippedActiveRuns += 1
      continue
    }
    if (info.mtimeMs > cutoffMs) continue
    const res = host.safeUnlinkFile(full)
    if (res.skippedSymlink) report.symlinksSkipped += 1
    if (res.deleted) {
      report.sessionFilesDeleted += 1
      report.sessionBytesFreed += res.bytes
    }
  }
}

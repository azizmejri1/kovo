/**
 * `storage-maintenance.ts` is a facade over `storage-maintenance-orphans.ts` (orphan disk sweeper)
 * and `storage-maintenance-reports.ts` (report shapes). These tests pin the backward-compatible
 * runtime surface and walk the moved orphan sweep once through the facade and once through the
 * host port, so referenced/unreferenced file checks keep using the facade-owned `safeUnlinkFile`.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, test } from 'node:test'
import type { GcLivenessSnapshot } from '../src/server/storage/repos/evidence-pins.ts'
import * as facade from '../src/server/storage/storage-maintenance.ts'
import * as orphans from '../src/server/storage/storage-maintenance-orphans.ts'
import * as reports from '../src/server/storage/storage-maintenance-reports.ts'
import type { Store } from '../src/server/store.ts'

const NOW = Date.UTC(2026, 0, 15)
const STALE_SECONDS = (NOW - 2 * 60 * 60_000) / 1000

function snapshot(overrides: Partial<GcLivenessSnapshot> = {}): GcLivenessSnapshot {
  return {
    activeRunIds: new Set(['run_active_001']),
    protectedRunIds: new Set(['run_active_001']),
    liveRunIds: new Set(['run_active_001', 'run_live_002']),
    liveTenantSegments: new Set(),
    liveSessionIds: new Set(['sess_live']),
    activeSessionIds: new Set(),
    referencedArtifacts: new Set(['art_kept']),
    referencedBlobs: new Set(),
    pinnedEvidenceIds: new Set(),
    pinnedRunIds: new Set(),
    pins: { pinned: 0, released: 0, expired: 0 },
    ...overrides,
  }
}

function staleFile(path: string): void {
  writeFileSync(path, 'x')
  utimesSync(path, STALE_SECONDS, STALE_SECONDS)
}

let dataDir = ''

beforeEach(() => {
  dataDir = mkdtempSync(join(tmpdir(), 'kovo-sm-split-'))
  for (const dir of [
    'artifacts/run_active_001',
    'artifacts/run_live_002',
    'artifacts/run_gone_003',
    'agent-sessions',
    'scratch/tmp',
  ]) {
    mkdirSync(join(dataDir, dir), { recursive: true })
  }
  staleFile(join(dataDir, 'artifacts/art_kept.txt'))
  staleFile(join(dataDir, 'artifacts/art_orphan.txt'))
  staleFile(join(dataDir, 'artifacts/run_active_001/art_active.txt'))
  staleFile(join(dataDir, 'artifacts/run_live_002/art_unref.txt'))
  staleFile(join(dataDir, 'artifacts/run_gone_003/leftover.bin'))
  staleFile(join(dataDir, 'agent-sessions/sess_live.sqlite'))
  staleFile(join(dataDir, 'agent-sessions/sess_dead.sqlite'))
  staleFile(join(dataDir, 'scratch/tmp/stale.bin'))
  writeFileSync(join(dataDir, 'artifacts/art_fresh.txt'), 'x')
  symlinkSync(join(dataDir, 'artifacts/art_kept.txt'), join(dataDir, 'artifacts/art_link.txt'))
})

afterEach(() => {
  rmSync(dataDir, { recursive: true, force: true })
})

describe('storage-maintenance facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'DEFAULT_INCREMENTAL_VACUUM_PAGES',
      'DEFAULT_MAINTENANCE_INTERVAL_MS',
      'DEFAULT_MAINTENANCE_TTL_POLICY',
      'DEFAULT_OPERATIONS_RETENTION_MS',
      'DEFAULT_ORPHAN_GRACE_MS',
      'DEFAULT_WAL_CHECKPOINT_INTERVAL_MS',
      'StorageMaintenanceController',
      'resolveStorageMaintenancePolicy',
    ])
    assert.deepEqual(Object.keys(orphans).sort(), ['sweepOrphansWithSnapshot'])
    assert.deepEqual(Object.keys(reports).sort(), ['emptyOrphanSweepReport'])
  })

  test('empty orphan report is a fresh zeroed object per call', () => {
    const first = reports.emptyOrphanSweepReport()
    assert.ok(Object.values(first).every(value => value === 0))
    first.scratchFilesDeleted = 9
    assert.equal(reports.emptyOrphanSweepReport().scratchFilesDeleted, 0)
  })
})

describe('orphan sweep through the split modules', () => {
  test('facade sweepOrphansStage deletes only stale unreferenced files with a supplied snapshot', () => {
    const store = { directory: dataDir } as unknown as Store
    const controller = new facade.StorageMaintenanceController({
      store,
      now: () => NOW,
      orphanGraceMs: 60 * 60_000,
    })
    const result = controller.sweepOrphansStage({ now: NOW, liveness: snapshot() })
    assert.equal(result.status, 'ok')
    const report = result.status === 'ok' ? result.value : reports.emptyOrphanSweepReport()

    assert.equal(existsSync(join(dataDir, 'artifacts/art_kept.txt')), true)
    assert.equal(existsSync(join(dataDir, 'artifacts/art_fresh.txt')), true)
    assert.equal(existsSync(join(dataDir, 'artifacts/run_active_001/art_active.txt')), true)
    assert.equal(existsSync(join(dataDir, 'agent-sessions/sess_live.sqlite')), true)
    assert.equal(existsSync(join(dataDir, 'artifacts/art_orphan.txt')), false)
    assert.equal(existsSync(join(dataDir, 'artifacts/run_live_002/art_unref.txt')), false)
    assert.equal(existsSync(join(dataDir, 'artifacts/run_gone_003')), false)
    assert.equal(existsSync(join(dataDir, 'agent-sessions/sess_dead.sqlite')), false)
    assert.equal(existsSync(join(dataDir, 'scratch/tmp')), false)
    assert.equal(existsSync(join(dataDir, 'scratch')), true)

    assert.equal(report.artifactFilesDeleted, 3)
    assert.equal(report.artifactDirsRemoved, 1)
    assert.equal(report.sessionFilesDeleted, 1)
    assert.equal(report.scratchFilesDeleted, 1)
    assert.equal(report.scratchDirsRemoved, 1)
    assert.equal(report.symlinksSkipped, 1)
    assert.equal(report.skippedActiveRuns, 1)
  })

  test('host port routes every reference-checked file deletion through the injected safeUnlinkFile', () => {
    const unlinked: string[] = []
    const report = orphans.sweepOrphansWithSnapshot(
      {
        dataDir,
        scratchDirs: [],
        orphanGraceMs: 60 * 60_000,
        liveScratchDirs: new Set(),
        safeUnlinkFile: path => {
          unlinked.push(path.slice(dataDir.length + 1))
          return { deleted: false, bytes: 0, skippedSymlink: false }
        },
      },
      snapshot(),
      NOW,
    )
    assert.deepEqual(unlinked.sort(), [
      'agent-sessions/sess_dead.sqlite',
      'artifacts/art_orphan.txt',
      'artifacts/run_live_002/art_unref.txt',
    ])
    assert.equal(existsSync(join(dataDir, 'artifacts/art_orphan.txt')), true)
    assert.equal(report.artifactFilesDeleted, 1)
    assert.equal(report.sessionFilesDeleted, 0)
  })
})

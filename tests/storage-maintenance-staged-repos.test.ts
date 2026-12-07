/**
 * Orphan GC vs. live staged `/repos` snapshots: `prepareReposMount` (non-DooD, `KOVO_DATA_DIR` set) stages
 * into `<dataDir>/scratch/kovo-repos-*`, whose name carries neither a run id nor a session id. The sweep must
 * never unlink a registered live snapshot (even with every file past the grace cutoff), yet still reclaim a
 * stale unregistered snapshot left by a crashed process, and stop protecting a snapshot once it is released.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { afterEach, beforeEach, describe, test } from 'node:test'
import { liveStagedScratchDirRegistry } from '../src/server/core/scratch/live-staged-scratch-dirs.ts'
import { prepareReposMount } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { GcLivenessSnapshot } from '../src/server/storage/repos/evidence-pins.ts'
import { StorageMaintenanceController } from '../src/server/storage/storage-maintenance.ts'
import { sweepOrphansWithSnapshot } from '../src/server/storage/storage-maintenance-orphans.ts'
import type { Store } from '../src/server/store.ts'

const GRACE_MS = 30 * 60_000
const STALE_SECONDS = (Date.now() - 2 * 60 * 60_000) / 1000

function emptySnapshot(): GcLivenessSnapshot {
  return {
    activeRunIds: new Set(),
    protectedRunIds: new Set(),
    liveRunIds: new Set(),
    liveTenantSegments: new Set(),
    liveSessionIds: new Set(),
    activeSessionIds: new Set(),
    referencedArtifacts: new Set(),
    referencedBlobs: new Set(),
    pinnedEvidenceIds: new Set(),
    pinnedRunIds: new Set(),
    pins: { pinned: 0, released: 0, expired: 0 },
  }
}

/** Backdate every file and directory under `dir` (children first) past the grace cutoff. */
function backdateTree(dir: string): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) backdateTree(full)
    else utimesSync(full, STALE_SECONDS, STALE_SECONDS)
  }
  utimesSync(dir, STALE_SECONDS, STALE_SECONDS)
}

let root = ''
let dataDir = ''
let repoDir = ''

function sweep() {
  const controller = new StorageMaintenanceController({
    store: { directory: dataDir } as unknown as Store,
    now: () => Date.now(),
    orphanGraceMs: GRACE_MS,
  })
  const result = controller.sweepOrphansStage({ now: Date.now(), liveness: emptySnapshot() })
  assert.equal(result.status, 'ok')
  return result.status === 'ok' ? result.value : assert.fail('sweep faulted')
}

function stageSnapshot() {
  const mount = prepareReposMount(repoDir, { env: { KOVO_DATA_DIR: dataDir } })
  assert.ok(mount?.staged, 'expected a staged /repos snapshot')
  assert.equal(realpathSync(dirname(mount.mountDir)), realpathSync(join(dataDir, 'scratch')))
  assert.match(basename(mount.mountDir), /^kovo-repos-/)
  backdateTree(mount.mountDir)
  return mount
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'kovo-sm-staged-'))
  dataDir = join(root, 'data')
  repoDir = join(root, 'repo')
  mkdirSync(join(repoDir, 'src'), { recursive: true })
  writeFileSync(join(repoDir, 'package.json'), '{}')
  writeFileSync(join(repoDir, 'src', 'index.ts'), 'export {}\n')
})

afterEach(() => {
  rmSync(root, { recursive: true, force: true })
})

describe('orphan sweep protects live staged /repos snapshots', () => {
  test('a live kovo-repos-* snapshot with stale files survives while a stale unregistered one is swept', () => {
    const mount = stageSnapshot()
    assert.equal(liveStagedScratchDirRegistry().has(mount.mountDir), true)
    const crashed = join(dataDir, 'scratch', 'kovo-repos-crashed')
    mkdirSync(join(crashed, 'src'), { recursive: true })
    writeFileSync(join(crashed, 'src', 'index.ts'), 'export {}\n')
    backdateTree(crashed)
    try {
      const report = sweep()
      assert.equal(existsSync(join(mount.mountDir, 'src', 'index.ts')), true)
      assert.equal(existsSync(join(mount.mountDir, 'package.json')), true)
      assert.equal(existsSync(crashed), false)
      assert.ok(report.skippedActiveRuns >= 1)
      assert.ok(report.scratchFilesDeleted >= 1)
    } finally {
      mount.cleanup()
    }
  })

  test('once unregistered (process loss) the stale snapshot is reclaimed after the grace cutoff', () => {
    const mount = stageSnapshot()
    try {
      liveStagedScratchDirRegistry().delete(mount.mountDir)
      const report = sweep()
      assert.equal(existsSync(mount.mountDir), false)
      assert.equal(report.scratchFilesDeleted, 2)
      assert.equal(existsSync(join(dataDir, 'scratch')), true)
    } finally {
      mount.cleanup()
    }
  })

  test('release unregisters the snapshot so protection never outlives the mount', () => {
    const mount = stageSnapshot()
    mount.cleanup()
    assert.equal(liveStagedScratchDirRegistry().has(mount.mountDir), false)
    assert.equal(existsSync(mount.mountDir), false)
  })

  test('live dirs match by resolved path when the data dir is reached through a symlinked ancestor', () => {
    const live = join(root, 'real', 'data', 'scratch', 'kovo-repos-live01')
    mkdirSync(live, { recursive: true })
    writeFileSync(join(live, 'file.ts'), 'x')
    backdateTree(live)
    symlinkSync(join(root, 'real'), join(root, 'alias'))
    const report = sweepOrphansWithSnapshot(
      {
        dataDir: join(root, 'alias', 'data'),
        scratchDirs: [],
        orphanGraceMs: GRACE_MS,
        liveScratchDirs: new Set([realpathSync(live)]),
        safeUnlinkFile: () => assert.fail('scratch sweep never routes through safeUnlinkFile'),
      },
      emptySnapshot(),
      Date.now(),
    )
    assert.equal(existsSync(join(live, 'file.ts')), true)
    assert.equal(report.scratchFilesDeleted, 0)
    assert.equal(report.skippedActiveRuns, 1)
  })
})

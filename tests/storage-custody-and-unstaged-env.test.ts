/**
 * Storage custody ids + unstaged repo secret guard.
 *
 * - `readRepoFile` / `assertConfinedRepoPath` mint every repo read through the single `ScopedRepoPath` jail, so a
 *   plain (unstaged) repo directory refuses `.env`-class secret files and traversal exactly like a staged snapshot.
 * - `sweepOrphansWithSnapshot` parses liveness into separate typed `RunId` / `SessionId` / `BlobRef` sets: session
 *   liveness never protects a run custody dir, referenced blobs survive, unparsed on-disk names are never deleted,
 *   and a protective set holding a non-custody token aborts the sweep before any deletion.
 * - The brand anti-cast gate stays green.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, test } from 'node:test'
import type { GcLivenessSnapshot } from '../src/server/storage/repos/evidence-pins.ts'
import { sweepOrphansWithSnapshot } from '../src/server/storage/storage-maintenance-orphans.ts'
import { assertConfinedRepoPath } from '../src/server/verify/policy-loader.ts'
import { listRepoDir, readRepoFile } from '../src/server/verify/rpc/explore-rpc-repos.ts'

const NOW = Date.UTC(2026, 0, 15)
const STALE_SECONDS = (NOW - 2 * 60 * 60_000) / 1000
const BLOB_KEPT = `blob-${'a'.repeat(64)}`
const BLOB_DEAD = `blob-${'b'.repeat(64)}`

let tmp = ''
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), 'kovo-custody-'))
})
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true })
})

function stale(path: string, body = 'x'): void {
  writeFileSync(path, body)
  utimesSync(path, STALE_SECONDS, STALE_SECONDS)
}

describe('unstaged repo reads go through the ScopedRepoPath jail', () => {
  beforeEach(() => {
    mkdirSync(join(tmp, 'src'))
    writeFileSync(join(tmp, 'src', 'app.ts'), 'export const ok = 1\n')
    writeFileSync(join(tmp, '.env'), 'PLACEHOLDER=1\n')
    writeFileSync(join(tmp, '.env.local'), 'PLACEHOLDER=1\n')
  })

  test('ctx.repos.read rejects .env and traversal fail-closed, reads source', () => {
    const id = (t: string): string => t
    for (const path of ['.env', '/repos/.env', '.env.local', './.env']) {
      assert.throws(() => readRepoFile(tmp, { path }, id), /secret-bearing/, path)
    }
    for (const path of ['../outside.ts', 'src/../../outside.ts']) {
      assert.throws(() => readRepoFile(tmp, { path }, id), /escapes the repository snapshot/, path)
    }
    assert.throws(() => readRepoFile(tmp, { path: 'src/missing.ts' }, id), /not found/)
    const read = readRepoFile(tmp, { path: 'src/app.ts' }, id) as { path: string; content: string }
    assert.equal(read.path, 'src/app.ts')
    assert.match(read.content, /export const ok/)
    const listed = listRepoDir(tmp, {}) as { entries: Array<{ name: string }> }
    assert.ok(listed.entries.some(entry => entry.name === 'src'))
  })

  test('policy-loader confinement refuses secret files on an unstaged repo', () => {
    assert.throws(() => assertConfinedRepoPath(tmp, '.env'), /repo_path_secret/)
    assert.throws(() => assertConfinedRepoPath(tmp, '.env.local'), /repo_path_secret/)
    assert.throws(() => assertConfinedRepoPath(tmp, '../x.ts'), /repo_path_traversal/)
    assert.throws(() => assertConfinedRepoPath(tmp, 'src/missing.ts'), /repo_path_not_found/)
    assert.match(assertConfinedRepoPath(tmp, 'src/app.ts'), /src[\\/]app\.ts$/)
  })
})

function snapshot(overrides: Partial<GcLivenessSnapshot> = {}): GcLivenessSnapshot {
  return {
    activeRunIds: new Set(['run_active']),
    protectedRunIds: new Set(['run_active']),
    liveRunIds: new Set(['run_active']),
    liveTenantSegments: new Set(['tenant_a']),
    liveSessionIds: new Set(['sess_active']),
    activeSessionIds: new Set(['sess_active']),
    referencedArtifacts: new Set(),
    referencedBlobs: new Set([BLOB_KEPT]),
    pinnedEvidenceIds: new Set(),
    pinnedRunIds: new Set(),
    pins: { pinned: 0, released: 0, expired: 0 },
    ...overrides,
  }
}

function host(dataDir: string) {
  return {
    dataDir,
    scratchDirs: [],
    orphanGraceMs: 60 * 60_000,
    liveScratchDirs: new Set<string>(),
    safeUnlinkFile: (path: string) => {
      rmSync(path)
      return { deleted: true, bytes: 1, skippedSymlink: false }
    },
  }
}

describe('orphan sweep keeps RunId and SessionId liveness disjoint', () => {
  beforeEach(() => {
    for (const dir of [
      'scratch/run_active',
      'scratch/sess_active',
      'scratch/stale_tmp',
      'artifacts/sess_active',
      'artifacts/run_active',
      'artifacts/tenant_a/blobs/aa',
      'artifacts/not a custody id',
    ]) {
      mkdirSync(join(tmp, dir), { recursive: true })
    }
    for (const file of [
      'scratch/run_active/f',
      'scratch/sess_active/f',
      'scratch/stale_tmp/f',
      'artifacts/sess_active/f.txt',
      'artifacts/run_active/f.txt',
      `artifacts/tenant_a/blobs/aa/${BLOB_KEPT}.txt`,
      `artifacts/tenant_a/blobs/aa/${BLOB_DEAD}.txt`,
      'artifacts/tenant_a/blobs/aa/legacy-name.txt',
      'artifacts/not a custody id/f.txt',
    ]) {
      stale(join(tmp, file))
    }
  })

  test('session liveness protects scratch only; referenced blobs survive', () => {
    sweepOrphansWithSnapshot(host(tmp), snapshot(), NOW)
    const kept = (rel: string): boolean => existsSync(join(tmp, rel))
    assert.equal(kept('scratch/run_active/f'), true)
    assert.equal(kept('scratch/sess_active/f'), true)
    assert.equal(kept('scratch/stale_tmp'), false)
    // A session id is not a run custody id: an `artifacts/<sessionId>` dir is an orphan run dir.
    assert.equal(kept('artifacts/sess_active'), false)
    assert.equal(kept('artifacts/run_active/f.txt'), true)
    assert.equal(kept(`artifacts/tenant_a/blobs/aa/${BLOB_KEPT}.txt`), true)
    assert.equal(kept(`artifacts/tenant_a/blobs/aa/${BLOB_DEAD}.txt`), false)
    // Names that do not parse as the expected custody id are never deleted.
    assert.equal(kept('artifacts/tenant_a/blobs/aa/legacy-name.txt'), true)
    assert.equal(kept('artifacts/not a custody id/f.txt'), true)
  })

  test('a non-custody protective id aborts the sweep with zero deletions', () => {
    for (const overrides of [
      { protectedRunIds: new Set(['run_active', '../escape']) },
      { activeSessionIds: new Set(['sess active']) },
    ]) {
      assert.throws(
        () => sweepOrphansWithSnapshot(host(tmp), snapshot(overrides), NOW),
        /non-custody id/,
      )
      assert.equal(existsSync(join(tmp, 'scratch/stale_tmp/f')), true)
      assert.equal(existsSync(join(tmp, `artifacts/tenant_a/blobs/aa/${BLOB_DEAD}.txt`)), true)
    }
  })
})

test('brand anti-cast gate passes', () => {
  const res = spawnSync(process.execPath, ['scripts/check-brand-casts.ts'], { encoding: 'utf8' })
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`.slice(-2000))
})

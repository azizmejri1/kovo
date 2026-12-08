/**
 * Council #31 ScopedPath unification: the live staged-scratch registry and the patch-workflow repo plumbing mint
 * every path through the canonical jail (`src/server/core/fs/scoped-path.ts`) — `..` traversal, symlink
 * components/escapes, and H-39 secret paths fail closed, while valid repo/scratch paths resolve under the real root.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { liveStagedScratchDirRegistry } from '../src/server/core/scratch/live-staged-scratch-dirs.ts'
import {
  buildIdentityDiffForDir,
  safeReadRepoFile,
  validateRepoPath,
  workspaceMatchesBackupForPaths,
} from '../src/server/remediation/patch-workflow-git.ts'
import type { ScopedRepoPath } from '../src/shared/brands.ts'

interface Fixture {
  readonly base: string
  readonly reposDir: string
  readonly repo: string
  readonly outside: string
}

function fixture(t: { after: (fn: () => void) => void }): Fixture {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'scoped-remediation-')))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const reposDir = join(base, 'repos')
  const repo = join(reposDir, 'app')
  const outside = join(base, 'outside')
  mkdirSync(join(repo, 'src'), { recursive: true })
  mkdirSync(join(reposDir, '.ssh'))
  mkdirSync(join(outside, 'org-real', 'app'), { recursive: true })
  writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 1\n')
  writeFileSync(join(repo, '.env'), 'K=1\n')
  writeFileSync(join(outside, 'loot.txt'), 'outside\n')
  symlinkSync(join(outside, 'loot.txt'), join(repo, 'escape-file'))
  symlinkSync(outside, join(repo, 'escape-dir'))
  symlinkSync(join(repo, 'src'), join(repo, 'inside-link'))
  symlinkSync(repo, join(reposDir, 'linked-app'))
  symlinkSync(join(outside, 'org-real'), join(reposDir, 'org'))
  return { base, reposDir, repo, outside }
}

test('live staged scratch registry keys valid dirs as canonical scoped scratch paths', t => {
  const { base } = fixture(t)
  const registry = liveStagedScratchDirRegistry()
  const staged = join(base, 'kovo-repos-live')
  mkdirSync(staged)
  t.after(() => registry.delete(staged))
  registry.add(`${staged}/`)
  assert.equal(registry.has(staged), true)
  assert.equal(
    registry.has(`${staged}/`),
    true,
    'non-canonical spelling resolves to the same scoped key',
  )
  assert.equal([...registry].includes(staged), true, 'stored key is the canonical minted path')
  assert.equal(registry.delete(`${staged}/`), true)
  assert.equal(registry.has(staged), false)
})

test('live staged scratch registry rejects traversal, relative, and symlinked dirs fail-closed', t => {
  const { base, repo } = fixture(t)
  const registry = liveStagedScratchDirRegistry()
  const before = registry.size
  const rejected = [
    `${base}/repos/../outside`,
    'relative/kovo-repos-x',
    join(base, 'repos', 'linked-app'),
    join(repo, 'escape-dir', 'kovo-repos-x'),
    `${base}\u0000/x`,
  ]
  for (const dir of rejected) {
    assert.throws(() => registry.add(dir), /Refusing to register/, JSON.stringify(dir))
    assert.equal(registry.has(dir), false)
  }
  assert.equal(registry.size, before, 'no rejected dir was registered')
})

test('validateRepoPath mints the real repo dir as a ScopedRepoPath', t => {
  const { reposDir, repo } = fixture(t)
  const scoped: ScopedRepoPath = validateRepoPath(reposDir, 'app')
  assert.equal(scoped, repo)
  assert.equal(validateRepoPath(reposDir, '/app/'), repo)
})

test('validateRepoPath rejects traversal, symlinked, missing, and secret repos fail-closed', t => {
  const { reposDir } = fixture(t)
  for (const name of [
    '../outside',
    'app/../../outside',
    'linked-app',
    'org/app',
    'missing',
    '.ssh',
    '',
    'app/src/a.ts',
  ]) {
    assert.throws(() => validateRepoPath(reposDir, name), /not found or not patchable/, name)
  }
})

test('safeReadRepoFile reads in-repo files and refuses traversal, symlinks, and secrets', t => {
  const { reposDir } = fixture(t)
  const repoRoot = validateRepoPath(reposDir, 'app')
  assert.equal(safeReadRepoFile(repoRoot, 'src/a.ts'), 'export const a = 1\n')
  assert.equal(
    safeReadRepoFile(repoRoot, 'a/src/a.ts'),
    'export const a = 1\n',
    'diff a/ prefix is normalized',
  )
  for (const rel of [
    '../../outside/loot.txt',
    'src/../../app/src/a.ts',
    'escape-file',
    'escape-dir/loot.txt',
    'inside-link/a.ts',
    '.env',
    'src/missing.ts',
    '',
  ]) {
    assert.equal(safeReadRepoFile(repoRoot, rel), null, rel)
  }
})

test('workspaceMatchesBackupForPaths proves clean only for jailed, matching touched paths', t => {
  const { base, repo } = fixture(t)
  const backup = join(base, 'backup')
  mkdirSync(join(backup, 'src'), { recursive: true })
  writeFileSync(join(backup, 'src', 'a.ts'), 'export const a = 1\n')
  assert.equal(
    workspaceMatchesBackupForPaths(repo, backup, ['src/a.ts', 'src/added-then-reverted.ts']),
    true,
  )
  writeFileSync(join(backup, 'src', 'a.ts'), 'export const a = 2\n')
  assert.equal(workspaceMatchesBackupForPaths(repo, backup, ['src/a.ts']), false)
  for (const rel of ['../outside/loot.txt', 'escape-dir/loot.txt', 'escape-file']) {
    assert.equal(workspaceMatchesBackupForPaths(repo, backup, [rel]), false, rel)
  }
})

test('buildIdentityDiffForDir skips symlinked and secret preferred files', t => {
  const { repo } = fixture(t)
  const diff = buildIdentityDiffForDir(repo, [
    'escape-file',
    '.env',
    '../outside/loot.txt',
    'src/a.ts',
  ])
  assert.ok(diff?.startsWith('--- a/src/a.ts\n+++ b/src/a.ts\n'))
})

test('brand-cast guard stays clean with the scoped-path callers', () => {
  const run = spawnSync(process.execPath, ['scripts/check-brand-casts.ts'], { encoding: 'utf8' })
  assert.equal(run.status, 0, run.stdout.split('\n').slice(-5).join('\n'))
})

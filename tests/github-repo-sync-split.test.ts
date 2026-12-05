/**
 * Facade parity for the `github-repo-sync.ts` module split: the facade keeps exactly the
 * pre-split public surface, re-exports share identity with the sub-module definitions (no
 * clones), and the shared mutable state (operation locks) still behaves as one module.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import * as facade from '../src/server/remediation/github-repo-sync.ts'
import type {
  DirectoryMeasurement,
  GithubSyncOptions,
  MeasureDirectoryOptions,
  OrphanCleanupResult,
  ProjectMountedRepo,
  RepoCommitDiffMining,
  RepoDependency,
  RepoWorkspaceManagerOptions,
  SyncedGithubRepo,
  SyncedRepoFile,
  SyncedRepoSpec,
  UnlinkMountedRepoOptions,
  UnlinkMountedRepoResult,
} from '../src/server/remediation/github-repo-sync.ts'
import * as api from '../src/server/remediation/github-repo-sync-api.ts'
import * as git from '../src/server/remediation/github-repo-sync-git.ts'
import * as helpers from '../src/server/remediation/github-repo-sync-helpers.ts'
import * as types from '../src/server/remediation/github-repo-sync-types.ts'

const PRE_SPLIT_RUNTIME_EXPORTS = [
  'DEFAULT_CLONE_DEPTH',
  'DEFAULT_MAX_PROJECT_DISK_BYTES',
  'DEFAULT_MAX_PROJECT_FILES',
  'DEFAULT_MAX_REPO_DEPTH',
  'DEFAULT_MAX_REPO_DISK_BYTES',
  'DEFAULT_MAX_REPO_FILES',
  'RepoDepthLimitExceededError',
  'RepoDiskQuotaExceededError',
  'RepoFileLimitExceededError',
  'RepoWorkspaceBusyError',
  'RepoWorkspaceManager',
  'buildHardenedGitCloneArgs',
  'cleanupOrphanedRepoDirs',
  'cloneGithubRepos',
  'getSharedRepoWorkspaceManager',
  'isRepoOperationLocked',
  'listMountedRepos',
  'listProjectMountedRepos',
  'measureDirectoryBytes',
  'measureDirectoryUsage',
  'measureProjectDiskBytes',
  'parseDependenciesFromFile',
  'projectReposDir',
  'readRepoCommitDiffs',
  'syncGithubRepos',
  'unlinkProjectMountedRepo',
  'unlinkProjectMountedRepoLocked',
  'verifyAndStripRepoSymlinks',
  'withRepoOperationLock',
] as const

// Compile-time parity: every pre-split public type still resolves through the facade.
type PreSplitPublicTypes = [
  DirectoryMeasurement,
  GithubSyncOptions,
  MeasureDirectoryOptions,
  OrphanCleanupResult,
  ProjectMountedRepo,
  RepoCommitDiffMining,
  RepoDependency,
  RepoWorkspaceManagerOptions,
  SyncedGithubRepo,
  SyncedRepoFile,
  SyncedRepoSpec,
  UnlinkMountedRepoOptions,
  UnlinkMountedRepoResult,
]

test('facade exposes exactly the pre-split runtime export surface', () => {
  const surface: PreSplitPublicTypes | null = null
  assert.equal(surface, null)
  assert.deepEqual(Object.keys(facade).sort(), [...PRE_SPLIT_RUNTIME_EXPORTS].sort())
})

test('facade re-exports are the sub-module definitions (identity, no clones)', () => {
  const owners: Array<[string, Record<string, unknown>]> = [
    ['types', types],
    ['helpers', helpers],
    ['api', api],
    ['git', git],
  ]
  const facadeRecord = facade as Record<string, unknown>
  let reexported = 0
  for (const [label, mod] of owners) {
    for (const name of PRE_SPLIT_RUNTIME_EXPORTS) {
      if (!(name in mod)) continue
      assert.strictEqual(facadeRecord[name], mod[name], `${name} must be re-exported from ${label}`)
      reexported += 1
    }
  }
  assert.ok(
    reexported >= 20,
    `expected most public symbols to live in sub-modules, got ${reexported}`,
  )
  assert.equal(
    new facade.RepoWorkspaceBusyError('REPO_SYNC_IN_PROGRESS', 'owner/repo busy') instanceof
      types.RepoWorkspaceBusyError,
    true,
  )
})

test('operation lock state is shared between facade and sub-modules', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-repo-sync-split-'))
  try {
    assert.equal(facade.isRepoOperationLocked(root, 'acme/widgets'), false)
    const seen = await facade.withRepoOperationLock(root, 'acme/widgets', async () => {
      return [
        helpers.isRepoOperationLocked(root, 'acme/widgets'),
        facade.isRepoOperationLocked(root, 'acme/other'),
      ]
    })
    assert.deepEqual(seen, [true, false])
    assert.equal(helpers.isRepoOperationLocked(root, 'acme/widgets'), false)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('moved pure helpers keep their behavior through the facade', () => {
  const deps = facade.parseDependenciesFromFile(
    'web/package.json',
    JSON.stringify({
      dependencies: { left: '^1.2.3' },
      devDependencies: { right: '~0.4.0', bad: 'latest' },
    }),
  )
  assert.deepEqual(
    deps.map(d => `${d.ecosystem}:${d.package}@${d.version}:${d.sourceFile}`),
    ['npm:left@1.2.3:web/package.json', 'npm:right@0.4.0:web/package.json'],
  )
  assert.equal(facade.projectReposDir('/data', 'proj_1'), join('/data', 'repos', 'proj_1'))
  assert.throws(() => facade.projectReposDir('/data', '../escape'))
  const args = facade.buildHardenedGitCloneArgs({
    repoUrl: 'https://github.com/a/b.git',
    stagingDir: '/tmp/x',
  })
  assert.deepEqual(args.slice(-3), ['--', 'https://github.com/a/b.git', '/tmp/x'])
  assert.equal(args[args.indexOf('--depth') + 1], String(facade.DEFAULT_CLONE_DEPTH))
  assert.ok(args.includes('--no-checkout'))
})

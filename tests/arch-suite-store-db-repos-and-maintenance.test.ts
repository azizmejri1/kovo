/**
 * Storage, database, and repository-manager architecture suite.
 *
 * Consolidates former per-ticket arch files (P4 repository manager / PAT custody / source sync,
 * S1+S2 store DB contracts, S3+S4+S5 storage maintenance, finding codec, and versioned migrations).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { eq } from 'drizzle-orm'
import { resyncProjectRepoInStore, unlinkProjectRepoInStore } from '../src/server/app/rpc/sources.ts'
import { type Finding, type InlineVerifyFeedback, newProject, newRun } from '../src/domain.ts'
import * as tables from '../src/server/storage/schema.ts'
import {
  clearGithubPat,
  getGithubAuthStatus,
  getGithubPatStatus,
  isLegacyFixtureGithubPatFallbackEnabled,
  listAccessibleGithubRepos,
  readGithubVaultCredential,
  resolveFreshGithubCredential,
  saveGithubPat,
  saveGithubVaultCredential,
} from '../src/server/github-auth.ts'
import {
  buildHardenedGitCloneArgs,
  cleanupOrphanedRepoDirs,
  cloneGithubRepos,
  isRepoOperationLocked,
  listMountedRepos,
  projectReposDir,
  readRepoCommitDiffs,
  RepoDiskQuotaExceededError,
  RepoWorkspaceBusyError,
  RepoWorkspaceManager,
  unlinkProjectMountedRepo,
  unlinkProjectMountedRepoLocked,
  verifyAndStripRepoSymlinks,
  withRepoOperationLock,
} from '../src/server/remediation/github-repo-sync.ts'
import { Store, TenantIsolationError } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { DatabaseSync } from 'node:sqlite'
import { MAX_STORED_OOB_REJECTIONS, OobRelay } from '../src/server/storage/oob-relay.ts'
import {
  artifactBucket,
  type MigrationStep,
  runSqliteMigrations,
  SchemaDowngradeError,
  SQLITE_DEFAULT_BUSY_TIMEOUT_MS,
  SQLITE_JOURNAL_SIZE_LIMIT_BYTES,
  STORE_SCHEMA_VERSION,
  tenantBlobFile,
} from '../src/server/storage/store-session.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { createAppRuntime } from '../src/server/app-runtime.ts'
import { FindingCodec, PROMOTED_FINDING_COLUMNS, type RawFindingRow } from '../src/server/core/dedup/finding-codec.ts'
import { DEFAULT_OPERATIONS_RETENTION_MS, StorageMaintenanceController } from '../src/server/storage/storage-maintenance.ts'

// Consolidated from tests/arch-p4-repo-mgr.test.ts.
describe('P4 repository manager and source sync', () => {
  const REPO_ROOT = resolve(import.meta.dirname, '..')
  function makeTempDir(t: test.TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  function runGitSync(cwd: string, args: string[]): string {
    return execFileSync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  }
  function createBareOriginRepo(
    workDir: string,
    owner: string,
    repo: string,
    commits: Array<{
      message: string
      files?: Record<string, string>
      symlinks?: Record<string, string>
    }>,
  ): { originRoot: string; barePath: string; sourcePath: string } {
    const originRoot = join(workDir, 'git-origin')
    const sourcePath = join(workDir, `src-${owner}-${repo}-${randomUUID().slice(0, 6)}`)
    const barePath = join(originRoot, owner, `${repo}.git`)
    mkdirSync(sourcePath, { recursive: true })
    mkdirSync(join(originRoot, owner), { recursive: true })
    execFileSync('git', ['init', '-b', 'main', sourcePath], { stdio: 'ignore' })
    runGitSync(sourcePath, ['config', 'user.email', 'qa@example.test'])
    runGitSync(sourcePath, ['config', 'user.name', 'QA Bot'])
    for (const commit of commits) {
      for (const [relPath, content] of Object.entries(commit.files ?? {})) {
        const fullPath = join(sourcePath, relPath)
        mkdirSync(join(fullPath, '..'), { recursive: true })
        writeFileSync(fullPath, content)
      }
      for (const [relPath, target] of Object.entries(commit.symlinks ?? {})) {
        const fullPath = join(sourcePath, relPath)
        mkdirSync(join(fullPath, '..'), { recursive: true })
        rmSync(fullPath, { force: true })
        symlinkSync(target, fullPath)
      }
      runGitSync(sourcePath, ['add', '-A'])
      runGitSync(sourcePath, ['commit', '-m', commit.message])
    }
    rmSync(barePath, { recursive: true, force: true })
    execFileSync('git', ['clone', '--bare', sourcePath, barePath], { stdio: 'ignore' })
    return { originRoot, barePath, sourcePath }
  }
  function listOsSymlinks(rootDir: string): string[] {
    const found: string[] = []
    const visit = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, entry.name)
        const st = lstatSync(full)
        if (st.isSymbolicLink()) found.push(full)
        else if (st.isDirectory()) visit(full)
      }
    }
    visit(rootDir)
    return found
  }
  function writeTestPat(dir: string, token = 'github_pat_11TEST_REPO_MGR_SECRET_9876543210'): string {
    const patPath = join(dir, 'test-github.pat')
    writeFileSync(patPath, `${token}\n`, { mode: 0o600 })
    chmodSync(patPath, 0o600)
    return patPath
  }
  test('per-repo locking serializes concurrent operations on the same (projectId, repoSlug) while allowing distinct repos in parallel', async t => {
    const dataDir = makeTempDir(t, 'kovo-p4-lock-')
    const reposDir = projectReposDir(dataDir, 'proj-lock')
    mkdirSync(reposDir, { recursive: true })
    const timeline: string[] = []
    let activeSameRepo = 0
    let maxActiveSameRepo = 0
    const hold = (label: string, ms: number) =>
      withRepoOperationLock(reposDir, 'acme/service', async () => {
        assert.equal(isRepoOperationLocked(reposDir, 'acme/service'), true)
        activeSameRepo += 1
        maxActiveSameRepo = Math.max(maxActiveSameRepo, activeSameRepo)
        timeline.push(`${label}:start`)
        await new Promise(resolvePromise => setTimeout(resolvePromise, ms))
        timeline.push(`${label}:end`)
        activeSameRepo -= 1
        return label
      })
    // Distinct repo should NOT block on acme/service
    let siblingCompletedWhileLocked = false
    const first = hold('op1', 60)
    const second = hold('op2', 30)
    const sibling = withRepoOperationLock(reposDir, 'acme/other-service', async () => {
      await new Promise(resolvePromise => setTimeout(resolvePromise, 10))
      if (isRepoOperationLocked(reposDir, 'acme/service')) {
        siblingCompletedWhileLocked = true
      }
      return 'sibling'
    })
    // Aborting a queued waiter must reject immediately without breaking subsequent waiters
    const ac = new AbortController()
    const abortedWaiter = withRepoOperationLock(reposDir, 'acme/service', async () => {
      timeline.push('aborted:should-not-run')
      return 'bad'
    }, { signal: ac.signal })
    const third = hold('op3', 10)
    ac.abort(new Error('caller cancelled'))
    await assert.rejects(() => abortedWaiter, /caller cancelled/)
    const results = await Promise.all([first, second, third, sibling])
    assert.deepEqual(results, ['op1', 'op2', 'op3', 'sibling'])
    assert.equal(maxActiveSameRepo, 1, 'Same repo operations must never overlap')
    assert.equal(siblingCompletedWhileLocked, true, 'Different repo slugs must not block each other')
    assert.deepEqual(timeline, ['op1:start', 'op1:end', 'op2:start', 'op2:end', 'op3:start', 'op3:end'])
    assert.equal(isRepoOperationLocked(reposDir, 'acme/service'), false)
    // Synchronous unlink refuses while lock is held; locked async unlink waits cleanly and succeeds
    const repoDir = join(reposDir, 'acme', 'service')
    mkdirSync(repoDir, { recursive: true })
    writeFileSync(join(repoDir, 'index.ts'), 'export const x = 1\n')
    let releaseLock!: () => void
    const heldGate = new Promise<void>(resolvePromise => { releaseLock = resolvePromise })
    let enteredLock!: () => void
    const enteredPromise = new Promise<void>(resolvePromise => { enteredLock = resolvePromise })
    const holder = withRepoOperationLock(reposDir, 'acme/service', async () => {
      enteredLock()
      await heldGate
    })
    await enteredPromise
    assert.throws(
      () => unlinkProjectMountedRepo(dataDir, 'proj-lock', 'acme/service'),
      err => err instanceof RepoWorkspaceBusyError && err.code === 'REPO_SYNC_IN_PROGRESS',
    )
    const queuedUnlink = unlinkProjectMountedRepoLocked(dataDir, 'proj-lock', 'acme/service')
    releaseLock()
    await holder
    const unlinkRes = await queuedUnlink
    assert.deepEqual(unlinkRes, { unlinked: true, fullName: 'acme/service' })
    assert.equal(existsSync(repoDir), false)
  })
  test('resync and unlink succeed safely while a project has active runs and unlinking purges phantom repo-derived specs', async t => {
    const dir = makeTempDir(t, 'kovo-p4-store-')
    const store = new Store(dir, { ftsMode: 'preview' })
    t.after(() => store.close())
    const project = store.createProject(newProject.parse({
      requestId: randomUUID(),
      name: 'Immutable Snapshot Repo Project',
      seeds: ['https://app.example.test'],
    }))
    const patPath = writeTestPat(dir)
    const { originRoot } = createBareOriginRepo(dir, 'acme', 'demo-app', [
      {
        message: 'initial',
        files: {
          'package.json': JSON.stringify({ name: 'demo-app', dependencies: { express: '^4.19.0' } }),
          'openapi.yaml': 'openapi: 3.1.0\ninfo:\n  title: Demo\n  version: 1.0.0\npaths: {}\n',
        },
      },
    ])
    // Initial sync succeeds with no active runs
    const firstSync = await resyncProjectRepoInStore(store, project.id, 'acme/demo-app', {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    assert.equal(firstSync.fullName, 'acme/demo-app')
    assert.ok(firstSync.specsImported >= 2)
    // Add a stale repo-derived spec AND an unrelated manual spec
    store.upsertProjectSpecRaw(project.id, {
      name: 'acme/demo-app:removed-schema.yaml',
      kind: 'openapi',
      content: 'openapi: 3.0.0\npaths: {}\n',
    })
    store.importProjectSpec({
      requestId: randomUUID(),
      projectId: project.id,
      name: 'manual-notes.md',
      kind: 'notes',
      content: 'Keep this manual spec intact.',
    })
    // Start an active run on the project (transition to running status)
    const run = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify repo re-sync and unlink succeed with active runs under immutable snapshots',
    }))
    store.db.update(tables.runs).set({ status: 'running' }).where(eq(tables.runs.id, run.id)).run()
    assert.equal(store.isRunActive(run.id), true)
    // Because live workers mount immutable per-run staged snapshots (never the live checkout dir),
    // re-sync succeeds cleanly while the run is active and prunes stale repo-derived specs.
    await resyncProjectRepoInStore(store, project.id, 'acme/demo-app', {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    const specsAfterResync = store.listProjectSpecs(project.id).map(s => s.name)
    assert.equal(specsAfterResync.includes('acme/demo-app:removed-schema.yaml'), false)
    assert.equal(specsAfterResync.includes('acme/demo-app:inventory'), true)
    assert.equal(specsAfterResync.includes('manual-notes.md'), true)
    // RepoWorkspaceManager also permits sync and unlink even when activeRunChecker reports an active run.
    const mgr = new RepoWorkspaceManager({
      activeRunChecker: () => [run.id],
    })
    const syncedWhileActive = await mgr.syncRepos(dir, project.id, ['acme/demo-app'], undefined, {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    assert.equal(syncedWhileActive.length, 1)
    assert.deepEqual(listMountedRepos(projectReposDir(dir, project.id)), ['/repos/acme/demo-app'])
    // Unlink succeeds while the run is active, removes the checkout & phantom specs, and preserves manual specs.
    const unlinked = unlinkProjectRepoInStore(store, project.id, 'acme/demo-app')
    assert.deepEqual(unlinked, { unlinked: true, fullName: 'acme/demo-app' })
    assert.deepEqual(listMountedRepos(projectReposDir(dir, project.id)), [])
    const specsAfterUnlink = store.listProjectSpecs(project.id).map(s => s.name)
    assert.deepEqual(specsAfterUnlink, ['manual-notes.md'])
    // Re-sync and unlink via RepoWorkspaceManager while run is still active also succeed cleanly.
    await mgr.syncRepos(dir, project.id, ['acme/demo-app'], undefined, {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    const mgrUnlink = await mgr.unlinkRepo(dir, project.id, 'acme/demo-app')
    assert.deepEqual(mgrUnlink, { unlinked: true, fullName: 'acme/demo-app' })
    assert.deepEqual(listMountedRepos(projectReposDir(dir, project.id)), [])
  })
  test('orphan .tmp-* and .old-* checkout directories are deterministically cleaned up without touching real repos or symlink targets', async t => {
    const work = makeTempDir(t, 'kovo-p4-orphan-')
    const reposDir = projectReposDir(work, 'proj-orphan')
    const outsideSecret = join(work, 'outside-secret')
    mkdirSync(outsideSecret, { recursive: true })
    writeFileSync(join(outsideSecret, 'keep.txt'), 'do-not-touch')
    // Create valid mounted repo + stale orphans + empty-after-cleanup owner + symlink orphan
    mkdirSync(join(reposDir, 'acme', 'live-repo'), { recursive: true })
    writeFileSync(join(reposDir, 'acme', 'live-repo', 'README.md'), '# live\n')
    mkdirSync(join(reposDir, 'acme', '.tmp-live-repo-crashed-1'), { recursive: true })
    writeFileSync(join(reposDir, 'acme', '.tmp-live-repo-crashed-1', 'partial.txt'), 'stale')
    mkdirSync(join(reposDir, 'acme', '.old-live-repo-crashed-2'), { recursive: true })
    mkdirSync(join(reposDir, 'ghost-owner', '.tmp-orphan-only'), { recursive: true })
    mkdirSync(join(reposDir, '.tmp-root-orphan'), { recursive: true })
    symlinkSync(outsideSecret, join(reposDir, 'acme', '.tmp-evil-link'))
    const cleaned = cleanupOrphanedRepoDirs(reposDir)
    assert.deepEqual(cleaned.warnings, [])
    assert.deepEqual(cleaned.removed, [
      '.tmp-root-orphan',
      'acme/.old-live-repo-crashed-2',
      'acme/.tmp-evil-link',
      'acme/.tmp-live-repo-crashed-1',
      'ghost-owner/.tmp-orphan-only',
    ])
    assert.equal(existsSync(join(reposDir, 'acme', 'live-repo', 'README.md')), true)
    assert.equal(existsSync(join(reposDir, 'ghost-owner')), false, 'Empty owner dir should be pruned')
    assert.equal(existsSync(join(outsideSecret, 'keep.txt')), true, 'Symlink target outside root must never be touched')
    // Also verify cloneGithubRepos automatically sweeps stale orphans during sync
    const patPath = writeTestPat(work)
    const { originRoot } = createBareOriginRepo(work, 'acme', 'fresh-repo', [
      { message: 'init', files: { 'README.md': 'hello\n' } },
    ])
    mkdirSync(join(reposDir, 'acme', '.tmp-stale-before-sync'), { recursive: true })
    mkdirSync(join(reposDir, 'acme', '.old-stale-before-sync'), { recursive: true })
    await cloneGithubRepos(['acme/fresh-repo'], reposDir, undefined, {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    assert.equal(existsSync(join(reposDir, 'acme', '.tmp-stale-before-sync')), false)
    assert.equal(existsSync(join(reposDir, 'acme', '.old-stale-before-sync')), false)
    assert.equal(existsSync(join(reposDir, 'acme', 'fresh-repo', 'README.md')), true)
  })
  test('disk quotas enforce pre-clone size cap, per-repo on-disk quota, and per-project combined quota', async t => {
    const work = makeTempDir(t, 'kovo-p4-quota-')
    const patPath = writeTestPat(work)
    const reposDir = projectReposDir(work, 'proj-quota')
    // 1. Pre-clone GitHub API size check rejects oversized repo BEFORE spawning git
    let fetchCalled = false
    const oversizedApiFetch: typeof fetch = async () => {
      fetchCalled = true
      return new Response(JSON.stringify({ size: 2048 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }
    await assert.rejects(
      () => cloneGithubRepos(['acme/huge-repo'], reposDir, undefined, {
        patPath,
        apiBaseUrl: 'https://api.github.test',
        gitBaseUrl: 'https://github.test',
        fetchImpl: oversizedApiFetch,
        maxRepoDiskBytes: 512 * 1024,
      }),
      err => err instanceof RepoDiskQuotaExceededError && err.scope === 'repo' && err.actualBytes === 2048 * 1024,
    )
    assert.equal(fetchCalled, true)
    // 2. Post-clone on-disk per-repo quota rejects oversized checkout and preserves existing mounted checkout
    const { originRoot } = createBareOriginRepo(work, 'acme', 'big-local', [
      {
        message: 'large payload',
        files: {
          'blob.txt': 'A'.repeat(32 * 1024),
        },
      },
    ])
    const existingDir = join(reposDir, 'acme', 'big-local')
    mkdirSync(existingDir, { recursive: true })
    writeFileSync(join(existingDir, 'previous.txt'), 'still-here')
    await assert.rejects(
      () => cloneGithubRepos(['acme/big-local'], reposDir, undefined, {
        patPath,
        gitBaseUrl: `file://${originRoot}`,
        allowLocalFileProtocol: true,
        stripGitMetadata: true,
        maxRepoDiskBytes: 8 * 1024,
      }),
      err => err instanceof RepoDiskQuotaExceededError && err.scope === 'repo',
    )
    assert.equal(readFileSync(join(existingDir, 'previous.txt'), 'utf8'), 'still-here')
    assert.deepEqual(cleanupOrphanedRepoDirs(reposDir).removed, [], 'Failed quota clone must not leave orphan staging dirs')
    // 3. Per-project combined disk quota rejects second repo when sum exceeds maxProjectDiskBytes
    rmSync(existingDir, { recursive: true, force: true })
    const repoA = createBareOriginRepo(work, 'acme', 'repo-a', [
      { message: 'init a', files: { 'data.txt': 'X'.repeat(14 * 1024) } },
    ])
    createBareOriginRepo(work, 'acme', 'repo-b', [
      { message: 'init b', files: { 'data.txt': 'Y'.repeat(14 * 1024) } },
    ])
    const mgr = new RepoWorkspaceManager({
      maxRepoDiskBytes: 32 * 1024,
      maxProjectDiskBytes: 20 * 1024,
    })
    const syncedA = await mgr.syncRepos(work, 'proj-quota', ['acme/repo-a'], undefined, {
      patPath,
      gitBaseUrl: `file://${repoA.originRoot}`,
      allowLocalFileProtocol: true,
      stripGitMetadata: true,
    })
    assert.equal(syncedA.length, 1)
    await assert.rejects(
      () => mgr.syncRepos(work, 'proj-quota', ['acme/repo-b'], undefined, {
        patPath,
        gitBaseUrl: `file://${repoA.originRoot}`,
        allowLocalFileProtocol: true,
        stripGitMetadata: true,
      }),
      err => err instanceof RepoDiskQuotaExceededError && err.scope === 'project',
    )
    assert.deepEqual(listMountedRepos(reposDir), ['/repos/acme/repo-a'])
  })
  test('git hardening enforces shallow --depth 1, disables hooks/submodules/file protocol, and strips escaping symlinks with a sync warning', async t => {
    const work = makeTempDir(t, 'kovo-p4-git-hardening-')
    const patPath = writeTestPat(work)
    // 1. Verify hardened clone argv for production HTTPS origins
    const prodArgs = buildHardenedGitCloneArgs({
      repoUrl: 'https://github.com/acme/app.git',
      stagingDir: '/tmp/stage',
    })
    assert.ok(prodArgs.includes('core.hooksPath=/dev/null'))
    assert.ok(prodArgs.includes('core.fsmonitor=false'))
    assert.ok(prodArgs.includes('core.symlinks=false'))
    assert.ok(prodArgs.includes('protocol.file.allow=never'))
    assert.ok(prodArgs.includes('protocol.ext.allow=never'))
    assert.ok(prodArgs.includes('submodule.recurse=false'))
    assert.ok(prodArgs.includes('fetch.recurseSubmodules=false'))
    assert.ok(prodArgs.includes('--single-branch'))
    assert.ok(prodArgs.includes('--no-tags'))
    assert.ok(prodArgs.includes('--no-recurse-submodules'))
    assert.equal(prodArgs[prodArgs.indexOf('--depth') + 1], '1')
    // 2. Reject file:// git origin when allowLocalFileProtocol is explicitly false
    await assert.rejects(
      () => cloneGithubRepos(['acme/app'], join(work, 'out-no-file'), undefined, {
        patPath,
        gitBaseUrl: `file://${work}`,
        allowLocalFileProtocol: false,
      }),
      /file:\/\/ protocol is disabled/i,
    )
    // 3. Default shallow clone (--depth 1) only fetches 1 commit from a 3-commit origin
    const multiCommit = createBareOriginRepo(work, 'acme', 'shallow-app', [
      { message: 'commit 1', files: { 'a.ts': 'export const v = 1\n' } },
      { message: 'commit 2', files: { 'a.ts': 'export const v = 2\n' } },
      { message: 'commit 3', files: { 'a.ts': 'export const v = 3\n' } },
    ])
    const shallowRepos = await cloneGithubRepos(['acme/shallow-app'], join(work, 'shallow-root'), undefined, {
      patPath,
      gitBaseUrl: `file://${multiCommit.originRoot}`,
      allowLocalFileProtocol: true,
    })
    assert.equal(shallowRepos.length, 1)
    assert.equal(shallowRepos[0]!.gitHistory?.depth, 1)
    const commitCount = Number(runGitSync(shallowRepos[0]!.localPath!, ['rev-list', '--count', 'HEAD']))
    assert.equal(commitCount, 1, 'Default clone must be shallow (--depth 1)')
    // Verify readRepoCommitDiffs works cleanly with hardened --no-ext-diff args
    const diffRes = readRepoCommitDiffs(shallowRepos[0]!.localPath!, { maxCommits: 5 })
    assert.equal(diffRes.available, true)
    assert.equal(diffRes.commitsScanned, 1)
    // 4. Committed escaping symlinks (git mode 120000 -> absolute path / parent-relative dir, like dyad's `.claude`)
    //    are stripped (placeholder files deleted) and surfaced as a warning; repo onboarding still succeeds.
    const evilRepo = createBareOriginRepo(work, 'acme', 'evil-symlink', [
      {
        message: 'add escaping symlinks',
        files: { 'README.md': 'benign\n', 'package.json': '{"name":"evil-symlink","version":"1.0.0"}\n' },
        symlinks: { 'leak.txt': '/etc/passwd', '.claude': '../../shared/.claude' },
      },
    ])
    const evilRoot = join(work, 'evil-root')
    const evilRepos = await cloneGithubRepos(['acme/evil-symlink'], evilRoot, undefined, {
      patPath,
      gitBaseUrl: `file://${evilRepo.originRoot}`,
      allowLocalFileProtocol: true,
    })
    assert.equal(evilRepos.length, 1)
    const evilFinalDir = join(evilRoot, 'acme', 'evil-symlink')
    // Compare realpaths: TMPDIR may contain a symlinked prefix that the sync resolves.
    const evilLocalPath = evilRepos[0]!.localPath
    assert.ok(evilLocalPath, 'synced repo exposes a localPath')
    assert.equal(realpathSync(evilLocalPath), realpathSync(evilFinalDir))
    assert.equal(existsSync(join(evilFinalDir, 'leak.txt')), false, 'escaping mode-120000 placeholder must be deleted')
    assert.equal(existsSync(join(evilFinalDir, '.claude')), false, 'escaping mode-120000 placeholder must be deleted')
    assert.deepEqual(listOsSymlinks(evilFinalDir), [], 'no OS symlink may survive in finalDir')
    assert.equal(readFileSync(join(evilFinalDir, 'README.md'), 'utf8'), 'benign\n')
    assert.ok(existsSync(join(evilFinalDir, 'package.json')))
    const evilFilePaths = evilRepos[0]!.files.map(file => file.path)
    assert.ok(evilFilePaths.includes('package.json'), 'normal repo files are still indexed')
    assert.ok(!evilFilePaths.includes('leak.txt') && !evilFilePaths.includes('.claude'), 'stripped links never indexed')
    for (const file of evilRepos[0]!.files) {
      assert.ok(!file.content.includes('/etc/passwd'), 'escaping placeholder target must never be read as code')
    }
    const escapeWarning = evilRepos[0]!.warnings.find(w => /Stripped 2 symlink\(s\) escaping checkout root/.test(w))
    assert.ok(escapeWarning, `expected escaping-symlink warning, got: ${JSON.stringify(evilRepos[0]!.warnings)}`)
    assert.ok(escapeWarning!.includes('.claude'), 'warning names the stripped .claude link')
    assert.ok(escapeWarning!.includes('leak.txt'), 'warning names the stripped leak.txt link')
    // 5. verifyAndStripRepoSymlinks strips in-tree OS symlinks unconditionally and rejects out-of-tree OS symlinks
    const treeA = join(work, 'tree-intree')
    mkdirSync(treeA, { recursive: true })
    writeFileSync(join(treeA, 'target.txt'), 'ok')
    symlinkSync('./target.txt', join(treeA, 'local-link.txt'))
    const strippedInTree = verifyAndStripRepoSymlinks(treeA)
    assert.deepEqual(strippedInTree.removedSymlinks, ['local-link.txt'])
    assert.deepEqual(strippedInTree.escapingSymlinks, [])
    assert.equal(existsSync(join(treeA, 'local-link.txt')), false)
    assert.equal(existsSync(join(treeA, 'target.txt')), true)
    const treeB = join(work, 'tree-escape')
    mkdirSync(treeB, { recursive: true })
    symlinkSync('/etc/passwd', join(treeB, 'escape-link'))
    assert.throws(
      () => verifyAndStripRepoSymlinks(treeB),
      /symlink escaping checkout root/i,
    )
    assert.equal(existsSync(join(treeB, 'escape-link')), false)
    symlinkSync('/etc/passwd', join(treeB, 'escape-link-2'))
    assert.throws(
      () => verifyAndStripRepoSymlinks(treeB, { rejectEscaping: true }),
      /symlink escaping checkout root/i,
    )
    assert.equal(existsSync(join(treeB, 'escape-link-2')), false)
    // 6. Git mode-120000 placeholders: strict mode throws AND deletes; lenient mode deletes and reports.
    //    Oversized placeholders cannot be proven in-root and are treated as escaping.
    const makeIndexedTree = (name: string, links: Record<string, string>): string => {
      const tree = join(work, name)
      mkdirSync(tree, { recursive: true })
      execFileSync('git', ['init', '-q', '-b', 'main', tree], { stdio: 'ignore' })
      writeFileSync(join(tree, 'app.ts'), 'export const ok = true\n')
      runGitSync(tree, ['add', 'app.ts'])
      for (const [relPath, target] of Object.entries(links)) {
        writeFileSync(join(tree, relPath), target)
        const blob = runGitSync(tree, ['hash-object', '-w', relPath])
        runGitSync(tree, ['update-index', '--add', '--cacheinfo', `120000,${blob},${relPath}`])
      }
      return tree
    }
    const strictTree = makeIndexedTree('tree-git-strict', { 'leak.txt': '/etc/passwd' })
    assert.throws(
      () => verifyAndStripRepoSymlinks(strictTree, { rejectEscaping: true }),
      /symlink escaping checkout root: leak\.txt/i,
    )
    assert.equal(existsSync(join(strictTree, 'leak.txt')), false, 'strict mode still unlinks the placeholder')
    const lenientTree = makeIndexedTree('tree-git-lenient', {
      'leak.txt': '/etc/passwd',
      'oversized-link': `${'a/'.repeat(3000)}target`,
      'inroot-link': 'app.ts',
    })
    const lenient = verifyAndStripRepoSymlinks(lenientTree, { rejectEscaping: false })
    assert.deepEqual([...lenient.escapingSymlinks].sort(), ['leak.txt', 'oversized-link'])
    assert.equal(existsSync(join(lenientTree, 'leak.txt')), false)
    assert.equal(existsSync(join(lenientTree, 'oversized-link')), false)
    assert.equal(existsSync(join(lenientTree, 'inroot-link')), true, 'in-root placeholder is not escaping')
    assert.equal(existsSync(join(lenientTree, 'app.ts')), true)
    // 7. Unreadable git index fails closed even in lenient mode (escaping placeholders could otherwise survive).
    const brokenGitTree = join(work, 'tree-git-broken')
    mkdirSync(brokenGitTree, { recursive: true })
    writeFileSync(join(brokenGitTree, '.git'), `gitdir: ${join(work, 'does-not-exist.git')}\n`)
    assert.throws(
      () => verifyAndStripRepoSymlinks(brokenGitTree, { rejectEscaping: false }),
      /Unable to inspect git index for symlink entries/,
    )
  })
  test('OAuth single-flight refresh isolates caller abort signals, clears cached installations, and rejects unrefreshable expired tokens', async t => {
    const dataDir = makeTempDir(t, 'kovo-p4-oauth-')
    const testClientId = 'Iv23liISOLATIONTEST01'
    const oldAccess = 'ghu_11OLD_ACCESS_TOKEN_FOR_ISOLATION_001'
    const oldRefresh = 'ghr_11OLD_REFRESH_TOKEN_FOR_ISOLATION_002'
    const newAccess = 'ghu_11NEW_ROTATED_ACCESS_TOKEN_ISOL_003'
    const newRefresh = 'ghr_11NEW_ROTATED_REFRESH_TOKEN_ISOL_004'
    saveGithubVaultCredential(dataDir, {
      accessToken: oldAccess,
      refreshToken: oldRefresh,
      expiresAt: new Date(Date.now() + 2 * 60 * 1000).toISOString(),
      refreshTokenExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
      clientId: testClientId,
      login: 'octo-iso',
      authKind: 'github_app_device',
    })
    let refreshFetchCalls = 0
    let fetchSignalAborted = false
    let releaseRefresh!: () => void
    const refreshGate = new Promise<void>(resolvePromise => { releaseRefresh = resolvePromise })
    let refreshStarted!: () => void
    const refreshStartedPromise = new Promise<void>(resolvePromise => { refreshStarted = resolvePromise })
    const mockFetch: typeof fetch = async (_url, init) => {
      refreshFetchCalls += 1
      refreshStarted()
      await refreshGate
      fetchSignalAborted = Boolean(init?.signal?.aborted)
      if (init?.signal?.aborted) {
        throw init.signal.reason ?? new DOMException('Aborted', 'AbortError')
      }
      return new Response(JSON.stringify({
        access_token: newAccess,
        refresh_token: newRefresh,
        expires_in: 28800,
        refresh_token_expires_in: 15897600,
      }), { status: 200, headers: { 'content-type': 'application/json' } })
    }
    const acA = new AbortController()
    const acB = new AbortController()
    // Caller A starts the shared single-flight refresh; Caller B joins it
    const callerA = resolveFreshGithubCredential({ dataDir, fetchImpl: mockFetch, signal: acA.signal })
    await refreshStartedPromise
    const callerB = resolveFreshGithubCredential({ dataDir, fetchImpl: mockFetch, signal: acB.signal })
    // Caller A cancels while refresh is in flight
    acA.abort(new Error('caller A cancelled'))
    await assert.rejects(() => callerA, /caller A cancelled/)
    // Allow shared refresh to complete — Caller B MUST still succeed!
    releaseRefresh()
    const credB = await callerB
    assert.equal(refreshFetchCalls, 1, 'Concurrent callers must share one single-flight refresh')
    assert.equal(fetchSignalAborted, false, 'Caller A abort must NEVER abort the underlying refresh fetch')
    assert.equal(credB.accessToken, newAccess)
    assert.equal(credB.refreshToken, newRefresh)
    const persisted = readGithubVaultCredential(join(dataDir, 'credentials', 'github.pat'))
    assert.equal(persisted.accessToken, newAccess)
    assert.equal(statSync(join(dataDir, 'credentials', 'github.pat')).mode & 0o777, 0o600)
    // Cached installations observed under an older token must be cleared on refresh
    const listFetch: typeof fetch = async input => {
      const u = String(input)
      if (u.includes('/user/installations')) {
        return new Response(JSON.stringify({ installations: [] }), { status: 200 })
      }
      return new Response(JSON.stringify([]), { status: 200 })
    }
    await listAccessibleGithubRepos({ dataDir, fetchImpl: listFetch })
    assert.equal(getGithubAuthStatus(dataDir).needsAppInstall, true)
    // Force another near-expiry refresh and confirm observed installations are cleared
    saveGithubVaultCredential(dataDir, {
      accessToken: newAccess,
      refreshToken: newRefresh,
      expiresAt: new Date(Date.now() + 60 * 1000).toISOString(),
      clientId: testClientId,
      login: 'octo-iso',
      authKind: 'github_app_device',
    })
    // Re-seed observation for newAccess, then trigger refresh
    await listAccessibleGithubRepos({
      dataDir,
      fetchImpl: async input => {
        const u = String(input)
        if (u.includes('/login/oauth/access_token')) {
          return new Response(JSON.stringify({
            access_token: 'ghu_11THIRD_ROTATED_ACCESS_TOKEN_005',
            refresh_token: 'ghr_11THIRD_ROTATED_REFRESH_TOKEN_006',
            expires_in: 28800,
          }), { status: 200 })
        }
        if (u.includes('/user/installations')) {
          return new Response(JSON.stringify({ installations: [{ id: 77, account: { login: 'acme', type: 'Organization' }, repository_selection: 'all' }] }), { status: 200 })
        }
        return new Response(JSON.stringify([]), { status: 200 })
      },
    })
    assert.equal(getGithubAuthStatus(dataDir).installations?.length, 1)
    // Now expire the token with no refresh token -> must reject instead of silently passing through
    const expiredDir = makeTempDir(t, 'kovo-p4-expired-')
    saveGithubVaultCredential(expiredDir, {
      accessToken: 'ghu_11ALREADY_EXPIRED_NO_REFRESH_007',
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
      authKind: 'github_app_device',
    })
    await assert.rejects(
      () => resolveFreshGithubCredential({ dataDir: expiredDir }),
      /expired and cannot be refreshed/i,
    )
  })
  test('production paths do not silently fall back to legacy host fixture PAT unless KOVO_ALLOW_FIXTURE_GITHUB_PAT=1', async t => {
    const work = makeTempDir(t, 'kovo-p4-fixture-')
    const dataDir = join(work, 'workspace')
    mkdirSync(dataDir, { recursive: true })
    const fixturePath = join(work, 'legacy-fixture.pat')
    writeFileSync(fixturePath, 'github_pat_11LEGACY_FIXTURE_TOKEN_SHOULD_NOT_LEAK\n', { mode: 0o600 })
    chmodSync(fixturePath, 0o600)
    const env = withEnv({ KOVO_ALLOW_FIXTURE_GITHUB_PAT: undefined, KOVO_GITHUB_FIXTURE_PAT_PATH: fixturePath })
    let optIn: Disposable | undefined
    t.after(() => {
      optIn?.[Symbol.dispose]()
      env[Symbol.dispose]()
    })
    assert.equal(isLegacyFixtureGithubPatFallbackEnabled(), false)
    assert.deepEqual(getGithubPatStatus(dataDir), { configured: false, source: null, tokenKind: null })
    assert.equal(getGithubAuthStatus(dataDir).configured, false)
    await assert.rejects(
      () => resolveFreshGithubCredential({ dataDir }),
      /GitHub is not connected/i,
    )
    // Save a vault PAT then clear it -> must NOT silently fall back to fixturePath
    saveGithubPat(dataDir, 'github_pat_11REAL_VAULT_PAT_TO_CLEAR_001')
    assert.equal(getGithubPatStatus(dataDir).source, 'vault')
    const cleared = clearGithubPat(dataDir)
    assert.equal(cleared.cleared, true)
    assert.deepEqual(cleared.status, { configured: false, source: null, tokenKind: null })
    // Only explicit dev env opt-in enables legacy fixture fallback
    optIn = withEnv({ KOVO_ALLOW_FIXTURE_GITHUB_PAT: '1' })
    assert.equal(isLegacyFixtureGithubPatFallbackEnabled(), true)
    assert.deepEqual(getGithubPatStatus(dataDir), {
      configured: true,
      source: 'fixture',
      tokenKind: 'fine_grained',
    })
    const cred = await resolveFreshGithubCredential({ dataDir })
    assert.equal(cred.accessToken, 'github_pat_11LEGACY_FIXTURE_TOKEN_SHOULD_NOT_LEAK')
  })
  test('actions-sources.ts keeps zero top-level ./server/* runtime imports for Vite browser safety', () => {
    const src = readFileSync(join(REPO_ROOT, 'src/actions-sources.ts'), 'utf8')
    const topLevelServerValueImports = src
      .split('\n')
      .filter(line => /^\s*import\s+(?!type\b).*['"]\.\/server\//.test(line))
    assert.deepEqual(topLevelServerValueImports, [])
  })
})

// Consolidated from tests/arch-s1s2-store-db.test.ts.
describe('S1+S2 store database contracts', () => {
  function withTempStore(
    t: test.TestContext,
    fn: (ctx: { dir: string; store: Store }) => void | Promise<void>,
  ) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arch-s1s2-'))
    const store = new Store(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    return fn({ dir, store })
  }
  function makeProjectAndRun(store: Store, name: string, origin: string, tenantId?: string) {
    const proj = store.createProject(newProject.parse({
      requestId: randomUUID(),
      name,
      environment: 'public',
      seeds: [origin],
    }))
    if (tenantId) {
      store.setProjectTenant(proj.id, tenantId)
    }
    const createdRun = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: `Assess ${name}`,
      capabilityTier: 1,
    }))
    store.command({ requestId: randomUUID(), runId: createdRun.id, action: 'discover', consent: true })
    const discovered = store.run(createdRun.id)
    store.command({
      requestId: randomUUID(),
      runId: createdRun.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      saveProject: true,
      capabilityTier: 1,
    })
    const run = store.run(createdRun.id)
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'Inspect', 'Verify controls')
    return { projectId: proj.id, runId: run.id, run, worker }
  }
  test('S1: non-default tenant run creation persists project tenantId and never leaks into default tenant', t =>
    withTempStore(t, ({ store }) => {
      const defaultProj = store.createProject(newProject.parse({
        requestId: randomUUID(),
        name: 'Default App',
        environment: 'public',
        seeds: ['https://default.example.test'],
      }))
      const defaultRun = store.createRun(newRun.parse({
        requestId: randomUUID(),
        projectId: defaultProj.id,
        goal: 'Default run',
        capabilityTier: 1,
      }))
      const alphaProj = store.createProject(newProject.parse({
        requestId: randomUUID(),
        name: 'Alpha App',
        environment: 'public',
        seeds: ['https://alpha.example.test'],
      }))
      store.setProjectTenant(alphaProj.id, 'tenant-alpha')
      const alphaRun = store.createRun(newRun.parse({
        requestId: randomUUID(),
        projectId: alphaProj.id,
        goal: 'Alpha run created after tenant assignment',
        capabilityTier: 1,
      }))
      // Persisted SQL column must store 'tenant-alpha' directly, never silently 'default'.
      const rawRow = store.client.prepare('SELECT tenant_id FROM runs WHERE id = ?').get(alphaRun.id) as { tenant_id: string }
      assert.equal(rawRow.tenant_id, 'tenant-alpha')
      assert.equal(store.getRunTenant(alphaRun.id), 'tenant-alpha')
      // listRunsForTenant('default') must NEVER return tenant-alpha's run.
      assert.deepEqual(store.listRunsForTenant('default').map(r => r.id), [defaultRun.id])
      assert.deepEqual(store.listRunsForTenant('tenant-alpha').map(r => r.id), [alphaRun.id])
      // Even if a legacy pre-fix row has runs.tenant_id = 'default' under a tenant-alpha project,
      // COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') still isolates it from 'default'.
      store.client.prepare("UPDATE runs SET tenant_id = 'default' WHERE id = ?").run(alphaRun.id)
      assert.deepEqual(store.listRunsForTenant('default').map(r => r.id), [defaultRun.id])
      assert.deepEqual(store.listRunsForTenant('tenant-alpha').map(r => r.id), [alphaRun.id])
      // setProjectTenant atomically updates both projects and all child runs.
      store.setProjectTenant(alphaProj.id, 'tenant-beta')
      const projTenantRow = store.client.prepare('SELECT tenant_id FROM projects WHERE id = ?').get(alphaProj.id) as { tenant_id: string }
      const runTenantRow = store.client.prepare('SELECT tenant_id FROM runs WHERE id = ?').get(alphaRun.id) as { tenant_id: string }
      assert.equal(projTenantRow.tenant_id, 'tenant-beta')
      assert.equal(runTenantRow.tenant_id, 'tenant-beta')
      assert.deepEqual(store.listRunsForTenant('tenant-alpha'), [])
      assert.deepEqual(store.listRunsForTenant('tenant-beta').map(r => r.id), [alphaRun.id])
      // getProjectTenant & listProjectsForTenant scope strictly by workspace_id.
      const foreignWsId = randomUUID()
      const foreignProjId = randomUUID()
      store.client.prepare(
        'INSERT INTO workspaces (id, name, actor_id, created_at) VALUES (?, ?, ?, ?)',
      ).run(foreignWsId, 'Foreign WS', randomUUID(), Date.now())
      store.client.prepare(
        `INSERT INTO projects (id, workspace_id, tenant_id, name, environment, seeds, default_scope, sandbox_write_allowlist, created_at)
       VALUES (?, ?, ?, 'Foreign Proj', 'public', '["https://foreign.example.test"]', '["https://foreign.example.test"]', '[]', ?)`,
      ).run(foreignProjId, foreignWsId, 'tenant-beta', Date.now())
      assert.throws(() => store.getProjectTenant(foreignProjId), /Unknown project/)
      assert.deepEqual(store.listProjectsForTenant('tenant-beta').map(p => p.id), [alphaProj.id])
    }))
  test('S1: store.forTenant(tenantId) enforces strict repository boundary across reads, writes, and child IDs', t =>
    withTempStore(t, ({ store }) => {
      const tenantA = store.forTenant('tenant-a')
      const tenantB = store.forTenant('tenant-b')
      const defaultScope = store.forTenant('default')
      const projA = tenantA.createProject(newProject.parse({
        requestId: randomUUID(),
        name: 'Tenant A Portal',
        environment: 'public',
        seeds: ['https://a.example.test'],
      }))
      const projB = tenantB.createProject(newProject.parse({
        requestId: randomUUID(),
        name: 'Tenant B Portal',
        environment: 'public',
        seeds: ['https://b.example.test'],
      }))
      const projDefault = store.createProject(newProject.parse({
        requestId: randomUUID(),
        name: 'Desktop Single-Tenant App',
        environment: 'public',
        seeds: ['https://cli.example.test'],
      }))
      assert.equal(tenantA.getProjectTenant(projA.id), 'tenant-a')
      assert.equal(tenantB.getProjectTenant(projB.id), 'tenant-b')
      assert.equal(defaultScope.getProjectTenant(projDefault.id), 'default')
      const runARef = tenantA.createRun(newRun.parse({
        requestId: randomUUID(),
        projectId: projA.id,
        goal: 'Audit Tenant A',
        capabilityTier: 1,
      }))
      tenantA.command({ requestId: randomUUID(), runId: runARef.id, action: 'discover', consent: true })
      const discA = tenantA.run(runARef.id)
      tenantA.command({
        requestId: randomUUID(),
        runId: runARef.id,
        action: 'scope',
        assetIds: discA.candidates.map(c => c.id),
        expectedScopeRevision: discA.scopeRevision,
        consent: true,
        saveProject: true,
        capabilityTier: 1,
      })
      const runA = tenantA.run(runARef.id)
      const workerA = tenantA.makeWorker(runA, 'investigation', runA.candidates[0], 'Worker A', 'Inspect A')
      const stepA = tenantA.addChainStep(runA, {
        title: 'Step A',
        hypothesis: 'Check access controls',
        targetAssetIds: [runA.candidates[0]!.id],
      })
      const approvalA = tenantA.createApprovalRequest(runA, workerA, {
        origin: 'https://a.example.test',
        method: 'POST',
        pathAndQuery: '/api/items',
        rationale: 'Verify state transition',
        requestPreview: 'POST /api/items',
      })
      const exA = tenantA.recordExchange({
        runId: runA.id,
        assignmentId: workerA.id,
        scopeRevision: runA.scopeRevision,
        origin: 'https://a.example.test',
        finalOrigin: 'https://a.example.test',
        redirectOrigins: [],
        method: 'GET',
        pathAndQuery: '/api/secret-a',
        status: 200,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: {},
        body: '{"tenant":"alpha-only-payload"}',
        durationMs: 12,
      })
      const findingA: Finding = {
        id: randomUUID(),
        origin: 'https://a.example.test',
        title: 'Tenant A Proposed Finding',
        status: 'pending',
        severity: 'medium',
        category: 'broken-access-control',
        cwe: 'CWE-639',
        reason: 'Proposed access issue',
        remediation: 'Enforce ownership checks',
        evidenceIds: [],
        exchangeIds: [exA.id],
        scopeRevision: runA.scopeRevision,
      }
      const specA = tenantA.createReplaySpec(runA, workerA, findingA.id, {
        version: 1,
        kind: 'http_chain',
        origin: 'https://a.example.test',
        title: findingA.title,
        category: 'broken-access-control',
        cwe: 'CWE-639',
        severity: 'medium',
        severityRationale: 'Cross-account read',
        impact: 'Unauthorized disclosure',
        remediation: 'Enforce ownership checks',
        recheckInstructions: 'Replay request',
        assertionsJq: '.status == 200',
        spaCatchallControl: false,
        steps: [{
          id: 'probe-1',
          role: 'probe',
          description: 'Fetch secret endpoint',
          request: {
            origin: 'https://a.example.test',
            method: 'GET',
            pathAndQuery: '/api/secret-a',
            followRedirects: false,
          },
        }],
      }, ['https://a.example.test'])
      tenantA.upsertChainFinding(runA, runA.candidates[0]!.id, findingA, specA.id, ['https://a.example.test'])
      // Dashboard & listing views only surface the caller's own tenant.
      assert.deepEqual(tenantA.listWorkspace().projects.map(p => p.id), [projA.id])
      assert.deepEqual(tenantB.listWorkspace().projects.map(p => p.id), [projB.id])
      assert.deepEqual(defaultScope.listWorkspace().projects.map(p => p.id), [projDefault.id])
      assert.deepEqual(tenantA.workspaceSummary().recentRuns.map(r => r.id), [runA.id])
      assert.deepEqual(tenantB.workspaceSummary().recentRuns, [])
      assert.deepEqual(tenantA.runShellSummary(runA.id).runs.map(r => r.id), [runA.id])
      // Every cross-tenant read/write/child-ID operation from Tenant B fails closed with TenantIsolationError.
      const expectDenied = (fn: () => unknown, label: string) => {
        assert.throws(
          fn,
          (err: unknown) => err instanceof TenantIsolationError && err.code === 'TENANT_ISOLATION_DENIED',
          `Expected TenantIsolationError for ${label}`,
        )
      }
      expectDenied(() => tenantB.project(projA.id), 'project')
      expectDenied(() => tenantB.projectDetail(projA.id), 'projectDetail')
      expectDenied(() => tenantB.run(runA.id), 'run')
      expectDenied(() => tenantB.runDetail(runA.id), 'runDetail')
      expectDenied(() => tenantB.runShellSummary(runA.id), 'runShellSummary')
      expectDenied(() => tenantB.updateRun(runA.id, { phase: 'complete' }), 'updateRun')
      expectDenied(() => tenantB.updateWorker(workerA.id, { status: 'canceled' }), 'updateWorker')
      expectDenied(() => tenantB.updateChainStep(stepA.id, { status: 'canceled' }), 'updateChainStep')
      expectDenied(() => tenantB.listBoardMessages(runA.id), 'listBoardMessages')
      expectDenied(() => tenantB.getApprovalRequest(runA.id, approvalA.id), 'getApprovalRequest')
      expectDenied(() => tenantB.getExchange(runA.id, exA.id), 'getExchange')
      expectDenied(() => tenantB.searchExchanges(runA.id, 'alpha'), 'searchExchanges')
      expectDenied(() => tenantB.triageFinding(findingA.id, { status: 'false_positive' }), 'triageFinding')
      expectDenied(() => tenantB.deleteRun(runA.id), 'deleteRun')
      expectDenied(() => tenantB.deleteProject(projA.id), 'deleteProject')
      expectDenied(() => tenantB.createRun(newRun.parse({
        requestId: randomUUID(),
        projectId: projA.id,
        goal: 'Cross-tenant hijack attempt',
        capabilityTier: 1,
      })), 'createRun on foreign project')
    }))
  test('S1: tenant-partitioned blobs isolate Tenant A from Tenant B without cross-tenant directory scans', t =>
    withTempStore(t, ({ dir, store }) => {
      const a = makeProjectAndRun(store, 'Blob Tenant A', 'https://blob-a.example.test', 'tenant-a')
      const b = makeProjectAndRun(store, 'Blob Tenant B', 'https://blob-b.example.test', 'tenant-b')
      const bodyA = '{"secretView":"tenant-a-confidential-body-9182"}'
      const sharedBody = '{"shared":"identical-body-in-both-tenants"}'
      const exA = store.recordExchange({
        runId: a.runId,
        assignmentId: a.worker.id,
        scopeRevision: a.run.scopeRevision,
        origin: 'https://blob-a.example.test',
        finalOrigin: 'https://blob-a.example.test',
        redirectOrigins: [],
        method: 'GET',
        pathAndQuery: '/private',
        status: 200,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: {},
        body: bodyA,
        durationMs: 10,
      })
      const exSharedA = store.recordExchange({
        runId: a.runId,
        assignmentId: a.worker.id,
        scopeRevision: a.run.scopeRevision,
        origin: 'https://blob-a.example.test',
        finalOrigin: 'https://blob-a.example.test',
        redirectOrigins: [],
        method: 'GET',
        pathAndQuery: '/shared',
        status: 200,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: {},
        body: sharedBody,
        durationMs: 10,
      })
      const exSharedB = store.recordExchange({
        runId: b.runId,
        assignmentId: b.worker.id,
        scopeRevision: b.run.scopeRevision,
        origin: 'https://blob-b.example.test',
        finalOrigin: 'https://blob-b.example.test',
        redirectOrigins: [],
        method: 'GET',
        pathAndQuery: '/shared',
        status: 200,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: {},
        body: sharedBody,
        durationMs: 10,
      })
      store.flushNow()
      assert.ok(exA.bodyArtifactId)
      assert.ok(exSharedA.bodyArtifactId)
      assert.equal(exSharedA.bodyArtifactId, exSharedB.bodyArtifactId)
      // Newly written non-default tenant blobs live strictly under artifacts/<tenantId>/blobs/<bucket>/.
      const expectedPathA = tenantBlobFile(dir, 'tenant-a', exA.bodyArtifactId)
      const expectedBucketA = artifactBucket(exA.bodyArtifactId)
      assert.equal(expectedPathA, join(dir, 'artifacts', 'tenant-a', 'blobs', expectedBucketA, `${exA.bodyArtifactId}.txt`))
      assert.equal(existsSync(expectedPathA), true, 'tenant-a blob must be stored under artifacts/tenant-a/blobs/<bucket>/')
      assert.equal(existsSync(join(dir, 'artifacts', `${exA.bodyArtifactId}.txt`)), false, 'must not write flat blob')
      assert.equal(existsSync(join(dir, 'artifacts', a.runId, 'blobs', expectedBucketA, `${exA.bodyArtifactId}.txt`)), false)
      // Tenant A can read its own blob.
      assert.equal(store.forTenant('tenant-a').readBlob(exA.bodyArtifactId), bodyA)
      assert.equal(store.readBlob(exA.bodyArtifactId, a.runId), bodyA)
      // Tenant B (and unscoped default) must NEVER traverse Tenant A's directory to read Tenant A's blob.
      assert.throws(() => store.forTenant('tenant-b').readBlob(exA.bodyArtifactId!), /Artifact not found/)
      assert.throws(() => store.readBlob(exA.bodyArtifactId!, b.runId), /Artifact not found/)
      assert.throws(() => store.readBlob(exA.bodyArtifactId!), /Artifact not found/)
      assert.throws(
        () => store.readBlob(exA.bodyArtifactId!, a.runId, 'tenant-b'),
        (err: unknown) => err instanceof TenantIsolationError,
      )
      // Pruning Tenant A's shared blob removes ONLY Tenant A's partition copy, leaving Tenant B intact.
      const sharedPathA = tenantBlobFile(dir, 'tenant-a', exSharedA.bodyArtifactId)
      const sharedPathB = tenantBlobFile(dir, 'tenant-b', exSharedB.bodyArtifactId!)
      assert.equal(existsSync(sharedPathA), true)
      assert.equal(existsSync(sharedPathB), true)
      store.client.prepare('UPDATE broker_exchanges SET created_at = ? WHERE run_id = ?').run(Date.now() - 120_000, a.runId)
      const pruned = store.pruneExchanges({ runId: a.runId, olderThanMs: 60_000 })
      assert.equal(pruned.blobs, 2)
      assert.equal(existsSync(sharedPathA), false, 'Tenant A blob removed after pruning Tenant A')
      assert.equal(existsSync(sharedPathB), true, 'Tenant B blob must remain untouched')
      assert.equal(store.forTenant('tenant-b').readBlob(exSharedB.bodyArtifactId!), sharedBody)
      // Legacy flat path migration fallback still works for default tenant when not owned by another tenant.
      const legacyId = 'blob-' + 'a'.repeat(64)
      writeFileSync(join(dir, 'artifacts', `${legacyId}.txt`), 'legacy-flat-content', { mode: 0o600 })
      assert.equal(store.readBlob(legacyId), 'legacy-flat-content')
    }))
  test('S2: concurrent appendTenantAuditLog preserves unbroken hash chain and enforces UNIQUE(tenant_id, prev_hash)', async t =>
    withTempStore(t, async ({ dir, store }) => {
      const entries = await Promise.all(
        Array.from({ length: 40 }, (_, i) =>
          Promise.resolve().then(() =>
            store.appendTenantAuditLog({
              tenantId: 'tenant-chain',
              actor: `worker-${i % 4}`,
              action: `event.${i}`,
              resourceKind: 'run',
              resourceId: `run-${i}`,
              outcome: 'allowed',
              detail: { idx: i },
            }),
          ),
        ),
      )
      assert.equal(entries.length, 40)
      const verified = store.verifyTenantAuditLogChain('tenant-chain')
      assert.deepEqual(verified, { valid: true, count: 40 })
      // Verify DB-level UNIQUE(tenant_id, prev_hash) prevents external fork attempts.
      const external = new DatabaseSync(join(dir, 'kovo.sqlite'), { timeout: 5_000 })
      try {
        const latest = external.prepare(
          "SELECT prev_hash FROM tenant_audit_log WHERE tenant_id = 'tenant-chain' ORDER BY seq DESC LIMIT 1",
        ).get() as { prev_hash: string }
        assert.throws(() => {
          external.prepare(
            `INSERT INTO tenant_audit_log
           (id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at)
           VALUES (?, 'tenant-chain', NULL, 'rogue', 'fork', 'run', NULL, 'denied', '{}', ?, ?, ?)`,
          ).run(randomUUID(), latest.prev_hash, 'f'.repeat(64), Date.now())
        }, /UNIQUE constraint failed/)
      } finally {
        external.close()
      }
      assert.deepEqual(store.verifyTenantAuditLogChain('tenant-chain'), { valid: true, count: 40 })
    }))
  test('S2: concurrent suggestCandidateHost, addChainStep, triageFinding, updateProposedFinding & atomic counters never lose updates', async t =>
    withTempStore(t, async ({ store }) => {
      const { runId, run, worker } = makeProjectAndRun(store, 'Concurrency App', 'https://conc.example.test')
      // Capture ONE stale run snapshot shared across concurrent workers.
      const staleRun = store.run(runId)
      // 1. Concurrent suggestCandidateHost with stale run snapshot must preserve ALL suggested hosts.
      const hosts = Array.from({ length: 8 }, (_, i) => `https://sub${i}.conc.example.test`)
      const suggestResults = await Promise.all(
        hosts.map((origin, i) =>
          Promise.resolve().then(() => store.suggestCandidateHost(staleRun, origin, `worker-${i}`)),
        ),
      )
      assert.equal(suggestResults.filter(r => r.added).length, hosts.length)
      const updatedRun = store.run(runId)
      for (const origin of hosts) {
        assert.ok(updatedRun.candidates.some(c => c.origin === origin), `Lost candidate ${origin}`)
      }
      // 2. Concurrent addChainStep assigns strictly unique sequential seq numbers.
      const steps = await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          Promise.resolve().then(() =>
            store.addChainStep(staleRun, {
              title: `Concurrent Step ${i}`,
              hypothesis: `Test hypothesis ${i}`,
              targetAssetIds: [staleRun.candidates[0]!.id],
            }),
          ),
        ),
      )
      const seqs = steps.map(s => s.seq).sort((a, b) => a - b)
      assert.deepEqual(seqs, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
      // 3. Concurrent triageFinding calls preserve disjoint fields (status, severityOverride, notes).
      const findingId = randomUUID()
      const spec = store.createReplaySpec(run, worker, findingId, {
        version: 1,
        kind: 'http_chain',
        origin: 'https://conc.example.test',
        title: 'Concurrent Finding',
        category: 'broken-access-control',
        cwe: 'CWE-639',
        severity: 'medium',
        severityRationale: 'Access boundary',
        impact: 'Unauthorized access',
        remediation: 'Check ownership',
        recheckInstructions: 'Replay request',
        assertionsJq: '.status == 200',
        spaCatchallControl: false,
        steps: [{
          id: 'probe-1',
          role: 'probe',
          description: 'Fetch item 1',
          request: {
            origin: 'https://conc.example.test',
            method: 'GET',
            pathAndQuery: '/api/items/1',
            followRedirects: false,
          },
        }],
      }, ['https://conc.example.test'])
      store.upsertChainFinding(run, run.candidates[0]!.id, {
        id: findingId,
        origin: 'https://conc.example.test',
        title: 'Concurrent Finding',
        status: 'pending',
        severity: 'medium',
        category: 'broken-access-control',
        cwe: 'CWE-639',
        reason: 'Initial hypothesis',
        remediation: 'Check ownership',
        evidenceIds: ['ev-0'],
        exchangeIds: ['ex-0'],
        scopeRevision: run.scopeRevision,
      }, spec.id, ['https://conc.example.test'])
      await Promise.all([
        Promise.resolve().then(() => store.findingsRepo.triageFinding(findingId, { status: 'confirmed_by_operator' })),
        Promise.resolve().then(() => store.findingsRepo.triageFinding(findingId, { severityOverride: 'high' })),
        Promise.resolve().then(() => store.findingsRepo.triageFinding(findingId, { notes: 'Reviewed by analyst team' })),
      ])
      const triagedRow = store.runDetail(runId).findings.find(f => f.id === findingId) as (Finding & {
        operatorTriage?: { status: string; severityOverride: string | null; notes: string }
      }) | undefined
      assert.equal(triagedRow?.operatorTriage?.status, 'confirmed_by_operator')
      assert.equal(triagedRow?.operatorTriage?.severityOverride, 'high')
      assert.equal(triagedRow?.operatorTriage?.notes, 'Reviewed by analyst team')
      // 4. Concurrent updateProposedFinding merges evidenceIds/exchangeIds/chainFactIds without losing updates or operatorTriage.
      await Promise.all([
        Promise.resolve().then(() => store.updateProposedFinding(staleRun, findingId, {
          finding: { evidenceIds: ['ev-1'], exchangeIds: ['ex-1'] },
          counterevidence: 'Checked header variants',
        })),
        Promise.resolve().then(() => store.updateProposedFinding(staleRun, findingId, {
          finding: { evidenceIds: ['ev-2'], chainFactIds: ['fact-2'] },
          confidenceRationale: 'Consistent differential behavior',
        })),
        Promise.resolve().then(() => store.updateProposedFinding(staleRun, findingId, {
          finding: { exchangeIds: ['ex-3'], chainFactIds: ['fact-3'] },
        })),
      ])
      const merged = store.runDetail(runId).findings.find(f => f.id === findingId) as (Finding & {
        operatorTriage?: { status: string; severityOverride: string | null; notes: string }
      }) | undefined
      assert.ok(merged)
      for (const id of ['ev-0', 'ev-1', 'ev-2']) assert.ok(merged.evidenceIds.includes(id), `Missing ${id}`)
      for (const id of ['ex-0', 'ex-1', 'ex-3']) assert.ok(merged.exchangeIds?.includes(id), `Missing ${id}`)
      for (const id of ['fact-2', 'fact-3']) assert.ok(merged.chainFactIds?.includes(id), `Missing ${id}`)
      assert.equal(merged.counterevidence, 'Checked header variants')
      assert.equal(merged.confidenceRationale, 'Consistent differential behavior')
      assert.equal(merged.operatorTriage?.status, 'confirmed_by_operator', 'operatorTriage must survive updateProposedFinding')
      // 5. SQL-atomic counters: leaseAuthorizes uses & boardMembers postsCount.
      store.setEnvironmentMode(staleRun, 'staging_isolated')
      store.grantApprovalLease(staleRun, {
        origin: 'https://conc.example.test',
        method: 'POST',
        pathAndQuery: '/api/orders/1',
      })
      for (let i = 0; i < 5; i += 1) {
        assert.equal(store.leaseAuthorizes(runId, 'https://conc.example.test', 'POST', `/api/orders/${i + 10}`), true)
      }
      const lease = store.listApprovalLeases(runId, 'active')[0]
      assert.equal(lease?.uses, 5)
      for (let i = 0; i < 4; i += 1) {
        store.postBoardMessage(staleRun, {
          authorHandle: 'coordinator',
          authorRole: 'coordinator',
          kind: 'note',
          body: `Progress note ${i}`,
        })
      }
      assert.equal(store.boardMember(runId, 'coordinator')?.postsCount, 4)
    }))
  test('S2: SQLite connection pragmas (WAL, busy_timeout=5000, journal_size_limit=64MiB) & oob_rejections bounded cap', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arch-s2-pragmas-'))
    const store = new Store(dir)
    const relay = new OobRelay({ directory: dir })
    const smallCapDir = mkdtempSync(join(tmpdir(), 'kovo-arch-s2-oobcap-'))
    const smallCapRelay = new OobRelay({ directory: smallCapDir, maxRejections: 25 })
    t.after(() => {
      smallCapRelay.close()
      relay.close()
      store.close()
      rmSync(smallCapDir, { recursive: true, force: true })
      rmSync(dir, { recursive: true, force: true })
    })
    // Verify Store SQLite pragmas.
    const storeJournal = store.client.prepare('PRAGMA journal_mode').get() as { journal_mode: string }
    const storeBusy = store.client.prepare('PRAGMA busy_timeout').get() as { timeout: number }
    const storeLimit = store.client.prepare('PRAGMA journal_size_limit').get() as { journal_size_limit: number }
    assert.equal(storeJournal.journal_mode.toLowerCase(), 'wal')
    assert.equal(Number(storeBusy.timeout), SQLITE_DEFAULT_BUSY_TIMEOUT_MS)
    assert.equal(Number(storeLimit.journal_size_limit), SQLITE_JOURNAL_SIZE_LIMIT_BYTES)
    assert.equal(SQLITE_JOURNAL_SIZE_LIMIT_BYTES, 67_108_864)
    // Verify OobRelay SQLite pragmas on disk.
    const oobCheck = new DatabaseSync(join(dir, 'oob-relay.sqlite'), { readOnly: true })
    try {
      const oobJournal = oobCheck.prepare('PRAGMA journal_mode').get() as { journal_mode: string }
      assert.equal(oobJournal.journal_mode.toLowerCase(), 'wal')
    } finally {
      oobCheck.close()
    }
    // Verify bounded cap on custom maxRejections = 25 (oldest rows evicted, newest 25 retained).
    for (let i = 0; i < 60; i += 1) {
      const res = smallCapRelay.recordCallback({
        token: `invalid-spam-${i}`,
        callbackId: `cb-small-${i}`,
        sourceIp: '203.0.113.9',
      })
      assert.equal(res.accepted, false)
    }
    assert.equal(smallCapRelay.status().rejected, 25)
    const latestSmall = smallCapRelay.rejections(50)
    assert.equal(latestSmall.length, 25)
    assert.equal(latestSmall[0]?.callbackId, 'cb-small-59')
    assert.equal(latestSmall[24]?.callbackId, 'cb-small-35')
    // Verify default MAX_STORED_OOB_REJECTIONS = 5,000 cap under >5,000 spam events.
    assert.equal(MAX_STORED_OOB_REJECTIONS, 5_000)
    for (let i = 0; i < MAX_STORED_OOB_REJECTIONS + 150; i += 1) {
      relay.recordCallback({
        token: 'not-a-valid-token',
        callbackId: `cb-flood-${i}`,
        sourceIp: '198.51.100.42',
      })
    }
    assert.equal(relay.status().rejected, MAX_STORED_OOB_REJECTIONS)
    const latestDefault = relay.rejections(5)
    assert.equal(latestDefault[0]?.callbackId, `cb-flood-${MAX_STORED_OOB_REJECTIONS + 149}`)
  })
})

// Consolidated from tests/arch-s3s4s5-maint.test.ts.
/**
 * Move S3 + S4 + S5 Architectural Tests:
 *  - S3: StorageMaintenanceController (WAL PASSIVE vs idle-only TRUNCATE + incremental_vacuum,
 *        wired artifact-ttl sweeps, bounded operations retention, symlink-safe orphan disk
 *        sweeper across scratch/artifacts/agent-sessions, AppRuntime lifecycle with .unref()
 *        timers, and session.afterCommit rollback safety).
 *  - S4: Canonical FindingCodec & promoted indexed columns (status, severity, cwe, origin,
 *        triage_status), idempotent backfill from legacy JSON-only rows, indexed queryFindings,
 *        and invariant-exact confirmedCount rollups excluding static_verified & superseded rows.
 *  - S5: Transactional versioned MIGRATIONS runner (BEGIN EXCLUSIVE per step, data backfill
 *        before constraints, PRAGMA user_version bump inside tx, upgrade from user_version = 0
 *        and v9 user DB copy, downgrade protection, and atomic rollback on failed step).
 */
describe('S3+S4+S5 storage maintenance, finding codec, and migrations', () => {
  const ORIGIN = 'https://maint.example.test'
  const HOUR_MS = 60 * 60_000
  const DAY_MS = 24 * HOUR_MS
  function makeTempDir(t: test.TestContext, prefix = 'kovo-s3s4s5-'): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => {
      rmSync(dir, { recursive: true, force: true })
    })
    return dir
  }
  function makeTempStore(t: test.TestContext, prefix = 'kovo-s3s4s5-'): { dir: string; store: Store } {
    const dir = makeTempDir(t, prefix)
    const store = new Store(dir)
    t.after(() => {
      try { store.close() } catch { /* already closed */ }
    })
    return { dir, store }
  }
  function setupRun(store: Store, name = 'Maint App', origin = ORIGIN) {
    const proj = store.createProject(newProject.parse({
      requestId: randomUUID(),
      name,
      environment: 'public',
      seeds: [origin],
    }))
    const createdRun = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: `Assess ${name}`,
      capabilityTier: 1,
    }))
    store.command({ requestId: randomUUID(), runId: createdRun.id, action: 'discover', consent: true })
    const discovered = store.run(createdRun.id)
    store.command({
      requestId: randomUUID(),
      runId: createdRun.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      saveProject: true,
      capabilityTier: 1,
    })
    const run = store.run(createdRun.id)
    const asset = run.candidates[0]!
    const worker = store.makeWorker(run, 'investigation', asset, 'Maint Worker', 'Verify controls')
    return { projectId: proj.id, runId: run.id, run, asset, worker }
  }
  function sampleSpec(title: string, origin = ORIGIN): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin,
      title,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Authorization boundary',
      impact: 'Cross-account data read',
      remediation: 'Enforce ownership checks',
      recheckInstructions: 'Replay request chain',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [{
        id: 'probe-1',
        role: 'probe',
        description: 'Read target object',
        request: {
          origin,
          method: 'GET',
          pathAndQuery: '/api/items/1',
          followRedirects: false,
        },
      }],
    } as unknown as DeclarativeReplaySpec
  }
  function confirmedFeedback(): InlineVerifyFeedback {
    return {
      verdict: 'confirmed',
      controlPassed: true,
      assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
      stepStatuses: [{ id: 'probe-1', role: 'probe', status: 200, bodyLen: 16 }],
      retriesRemaining: 0,
    }
  }
  function setOldMtime(path: string, ageMs: number, now = Date.now()): void {
    const ts = new Date(now - ageMs)
    utimesSync(path, ts, ts)
  }
  // ============================================================================
  // Move S3 — StorageMaintenanceController, AppRuntime lifecycle & afterCommit
  // ============================================================================
  test('S3: AppRuntime owns StorageMaintenanceController lifecycle and runs PASSIVE vs idle-only TRUNCATE + incremental_vacuum', async t => {
    const dir = makeTempDir(t, 'kovo-s3-wal-')
    const runtime = createAppRuntime({
      dataDir: dir,
      maintenance: {
        walCheckpointIntervalMs: 60_000,
        maintenanceIntervalMs: 120_000,
        incrementalVacuumPages: 50,
      },
    })
    t.after(async () => {
      if (!runtime.isDisposed) await runtime.dispose()
    })
    // Lazy-init preserved: Store and Maintenance are not created until accessed.
    assert.equal(runtime.hasStore(), false)
    assert.equal(runtime.hasMaintenance(), false)
    const st = runtime.store
    assert.equal(runtime.hasStore(), true)
    assert.equal(runtime.hasMaintenance(), true)
    assert.equal(runtime.maintenance.isRunning(), true)
    // Brand-new DB has incremental auto_vacuum enabled (2 = INCREMENTAL).
    const autoVac = st.client.prepare('PRAGMA auto_vacuum').get() as { auto_vacuum: number }
    assert.equal(Number(autoVac.auto_vacuum), 2, 'new databases must enable PRAGMA auto_vacuum = INCREMENTAL')
    // Generate WAL activity.
    const { runId, run, worker } = setupRun(st, 'WAL App')
    for (let i = 0; i < 20; i += 1) {
      st.recordExchange({
        runId,
        assignmentId: worker.id,
        scopeRevision: run.scopeRevision,
        origin: ORIGIN,
        finalOrigin: ORIGIN,
        redirectOrigins: [],
        method: 'GET',
        pathAndQuery: `/api/wal/${i}`,
        status: 200,
        mediaType: 'application/json',
        reqHeaders: {},
        respHeaders: {},
        body: JSON.stringify({ idx: i, pad: 'x'.repeat(256) }),
        durationMs: 3,
      })
    }
    st.flushNow()
    // With an active RunContext, checkpoint must stay PASSIVE and skip TRUNCATE/incremental_vacuum.
    const runCtx = runtime.createRunContext(runId)
    const activeCkpt = runtime.maintenance.runCheckpoint({ allowTruncate: true })
    assert.equal(activeCkpt.mode, 'passive')
    assert.equal(activeCkpt.activeRuns, 1)
    assert.equal(activeCkpt.incrementalVacuumRan, false)
    // After disposing RunContext (and run not marked running in DB), checkpoint upgrades to TRUNCATE + incremental_vacuum.
    await runCtx.dispose()
    st.updateRun(runId, { status: 'complete' })
    const idleCkpt = runtime.maintenance.runCheckpoint({ allowTruncate: true })
    assert.equal(idleCkpt.mode, 'truncate')
    assert.equal(idleCkpt.activeRuns, 0)
    assert.equal(idleCkpt.incrementalVacuumRan, true)
    assert.equal(idleCkpt.incrementalVacuumPages, 50)
    // AppRuntime.dispose() stops StorageMaintenanceController cleanly before closing Store.
    const disposeReport = await runtime.dispose()
    assert.deepEqual(disposeReport.errors, [])
    assert.equal(disposeReport.maintenanceStopped, true)
    assert.equal(disposeReport.storeClosed, true)
  })
  test('S3: StorageMaintenanceController sweeps TTL, bounds operations retention, and cleans orphans safely without touching active runs or symlinks', t => {
    const { dir, store } = makeTempStore(t, 'kovo-s3-sweep-')
    const now = Date.now()
    const idle = setupRun(store, 'Idle Sweep App', 'https://idle.example.test')
    const active = setupRun(store, 'Active Sweep App', 'https://active.example.test')
    store.updateRun(idle.runId, { status: 'complete' })
    store.updateRun(active.runId, { status: 'running' })
    // 1. Seed aged unreferenced exchange + aged finding-cited exchange + aged evidence (one protected by confirmed finding, one unprotected).
    const agedEx = store.recordExchange({
      runId: idle.runId,
      assignmentId: idle.worker.id,
      scopeRevision: idle.run.scopeRevision,
      origin: 'https://idle.example.test',
      finalOrigin: 'https://idle.example.test',
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery: '/api/old-ex',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{"aged":true}',
      durationMs: 2,
    })
    const protectedEx = store.recordExchange({
      runId: idle.runId,
      assignmentId: idle.worker.id,
      scopeRevision: idle.run.scopeRevision,
      origin: 'https://idle.example.test',
      finalOrigin: 'https://idle.example.test',
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery: '/api/confirmed-ex',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{"confirmed":true}',
      durationMs: 2,
    })
    store.flushNow()
    store.client.prepare('UPDATE broker_exchanges SET created_at = ? WHERE id IN (?, ?)').run(
      now - 20 * DAY_MS,
      agedEx.id,
      protectedEx.id,
    )
    const unprotectedArt = store.addArtifact(idle.run, idle.worker, 'observation', 'Aged observation', 'old-content')
    const protectedArt = store.addArtifact(idle.run, idle.worker, 'verification', 'Confirmed proof', 'keep-this-proof')
    store.client.prepare('UPDATE evidence SET created_at = ? WHERE id IN (?, ?)').run(
      now - 20 * DAY_MS,
      unprotectedArt.id,
      protectedArt.id,
    )
    const confirmedFindingId = randomUUID()
    const spec = store.createReplaySpec(idle.run, idle.worker, confirmedFindingId, sampleSpec('Keep Evidence', 'https://idle.example.test'), ['https://idle.example.test'], {
      verifiedInline: true,
      lastVerificationDiff: confirmedFeedback(),
    })
    store.upsertChainFinding(idle.run, idle.asset.id, {
      id: confirmedFindingId,
      origin: 'https://idle.example.test',
      title: 'Confirmed finding with protected evidence',
      status: 'confirmed',
      severity: 'high',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      reason: 'Verified runtime proof',
      remediation: 'Fix access check',
      evidenceIds: [protectedArt.id],
      exchangeIds: [protectedEx.id],
      scopeRevision: idle.run.scopeRevision,
      verificationTier: 'runtime_confirmed',
    }, spec.id, ['https://idle.example.test'])
    // 2. Seed operations rows: one older than 7 days, one fresh.
    const oldOpId = randomUUID()
    const freshOpId = randomUUID()
    store.operate({ requestId: oldOpId }, () => ({ id: 'old-op-res' }))
    store.operate({ requestId: freshOpId }, () => ({ id: 'fresh-op-res' }))
    store.client.prepare('UPDATE operations SET created_at = ? WHERE id = ?').run(now - 10 * DAY_MS, oldOpId)
    // 3. Seed scratch/, artifacts/, agent-sessions/, tmp/ with:
    //    - stale orphans (MUST be deleted)
    //    - fresh in-flight files inside graceMs (MUST survive)
    //    - active run directories (MUST survive)
    //    - symlinks pointing outside (MUST be skipped and target MUST survive)
    const externalDir = makeTempDir(t, 'kovo-s3-symtarget-')
    const externalFile = join(externalDir, 'do-not-delete.txt')
    writeFileSync(externalFile, 'precious-external-target', 'utf8')
    const scratchRoot = join(dir, 'scratch')
    const staleScratchDir = join(scratchRoot, 'orphan-job-1')
    const activeScratchDir = join(scratchRoot, `run-${active.runId}`)
    const freshScratchFile = join(scratchRoot, 'inflight.tmp')
    mkdirSync(staleScratchDir, { recursive: true })
    mkdirSync(activeScratchDir, { recursive: true })
    const staleScratchFile = join(staleScratchDir, 'dump.txt')
    const activeScratchFile = join(activeScratchDir, 'active-work.txt')
    writeFileSync(staleScratchFile, 'stale-scratch', 'utf8')
    writeFileSync(activeScratchFile, 'active-work', 'utf8')
    writeFileSync(freshScratchFile, 'just-created', 'utf8')
    const scratchSymlink = join(scratchRoot, 'escape-link.txt')
    symlinkSync(externalFile, scratchSymlink)
    setOldMtime(staleScratchFile, 2 * HOUR_MS, now)
    setOldMtime(staleScratchDir, 2 * HOUR_MS, now)
    setOldMtime(activeScratchFile, 2 * HOUR_MS, now)
    setOldMtime(activeScratchDir, 2 * HOUR_MS, now)
    const orphanArtRunDir = join(dir, 'artifacts', 'orphan-deleted-run-999')
    mkdirSync(orphanArtRunDir, { recursive: true })
    const orphanArtFile = join(orphanArtRunDir, 'dead-art.txt')
    writeFileSync(orphanArtFile, 'stale-orphan-artifact', 'utf8')
    setOldMtime(orphanArtFile, 2 * HOUR_MS, now)
    setOldMtime(orphanArtRunDir, 2 * HOUR_MS, now)
    const orphanFlatArt = join(dir, 'artifacts', 'unreferenced-flat-1.txt')
    writeFileSync(orphanFlatArt, 'orphan-flat-artifact', 'utf8')
    setOldMtime(orphanFlatArt, 2 * HOUR_MS, now)
    const activeArtDir = join(dir, 'artifacts', active.runId)
    mkdirSync(activeArtDir, { recursive: true })
    const activeArtFile = join(activeArtDir, 'in-flight-active.txt')
    writeFileSync(activeArtFile, 'active-run-artifact', 'utf8')
    setOldMtime(activeArtFile, 2 * HOUR_MS, now)
    const sessionsRoot = join(dir, 'agent-sessions')
    mkdirSync(sessionsRoot, { recursive: true })
    const staleSessionDb = join(sessionsRoot, 'orphan-session-xyz.sqlite')
    const liveSessionDb = join(sessionsRoot, `${idle.worker.sessionId}.sqlite`)
    const freshSessionDb = join(sessionsRoot, 'brand-new-session.sqlite')
    writeFileSync(staleSessionDb, 'stale-session-db', 'utf8')
    writeFileSync(liveSessionDb, 'live-session-db', 'utf8')
    writeFileSync(freshSessionDb, 'fresh-session-db', 'utf8')
    setOldMtime(staleSessionDb, 2 * HOUR_MS, now)
    setOldMtime(liveSessionDb, 2 * HOUR_MS, now)
    // Safe default (R3-H-16): without explicit ttlPolicy or KOVO_*_TTL_DAYS, TTL pruning is OFF so
    // transcripts & evidence are never silently deleted, while operations/orphans/WAL maintenance runs.
    const defaultMaint = new StorageMaintenanceController({
      store,
      dataDir: dir,
      getActiveRunIds: () => [active.runId],
      env: {},
      operationsRetentionMs: DEFAULT_OPERATIONS_RETENTION_MS,
      orphanGraceMs: 30 * 60_000,
      now: () => now,
    })
    assert.equal(defaultMaint.effectiveTtlPolicy(), false, 'exchange/artifact TTL must be OFF by default')
    const report = defaultMaint.runMaintenanceCycle({ now })
    assert.deepEqual(report.errors, [])
    assert.equal(report.ttl, null, 'default maintenance cycle must skip TTL pruning when retention is not configured')
    assert.equal(store.getExchange(idle.runId, agedEx.id).body, '{"aged":true}')
    assert.equal(store.getExchange(idle.runId, protectedEx.id).body, '{"confirmed":true}')
    assert.equal(store.artifact(idle.runId, unprotectedArt.id).content, 'old-content')
    assert.equal(store.artifact(idle.runId, protectedArt.id).content, 'keep-this-proof')
    // Operations retention bounded to 7 days.
    assert.equal(report.operations.deleted, 1)
    const remainingOps = (store.client.prepare('SELECT id FROM operations').all() as Array<{ id: string }>).map(r => r.id)
    assert.equal(remainingOps.includes(oldOpId), false)
    assert.equal(remainingOps.includes(freshOpId), true)
    // Orphan sweep cleaned stale scratch/artifacts/agent-sessions while protecting active runs, in-flight files, live refs, and symlinks!
    assert.equal(existsSync(staleScratchFile), false)
    assert.equal(existsSync(staleScratchDir), false)
    assert.equal(existsSync(activeScratchFile), true, 'active run scratch dir must never be deleted')
    assert.equal(existsSync(freshScratchFile), true, 'in-flight file inside grace window must never be deleted')
    assert.equal(existsSync(externalFile), true, 'symlink target outside scratch must never be deleted')
    assert.ok(report.orphans.symlinksSkipped >= 1)
    assert.equal(existsSync(orphanArtFile), false)
    assert.equal(existsSync(orphanArtRunDir), false)
    assert.equal(existsSync(orphanFlatArt), false)
    assert.equal(existsSync(activeArtFile), true, 'active run artifact dir must never be deleted')
    assert.equal(existsSync(staleSessionDb), false)
    assert.equal(existsSync(liveSessionDb), true, 'DB-referenced session DB must never be deleted')
    assert.equal(existsSync(freshSessionDb), true, 'recent in-flight session DB inside grace window must survive')
    // Because active run was running, checkpoint stayed PASSIVE.
    assert.equal(report.checkpoint.mode, 'passive')
    assert.equal(report.checkpoint.activeRuns, 1)
    // Explicit opt-in TTL policy prunes ONLY unreferenced aged exchanges & unprotected artifacts on
    // terminal runs while preserving confirmed-finding exchanges (row, FTS, blob) and artifacts!
    const optInMaint = new StorageMaintenanceController({
      store,
      dataDir: dir,
      getActiveRunIds: () => [active.runId],
      ttlPolicy: {
        exchangeTtlMs: 14 * DAY_MS,
        artifactTtlMs: 14 * DAY_MS,
        tempFileTtlMs: HOUR_MS,
        preserveConfirmedEvidence: true,
      },
      operationsRetentionMs: DEFAULT_OPERATIONS_RETENTION_MS,
      orphanGraceMs: 30 * 60_000,
      now: () => now,
    })
    const optInReport = optInMaint.runMaintenanceCycle({ now })
    assert.deepEqual(optInReport.errors, [])
    assert.equal(optInReport.ttl?.exchangesDeleted, 1, 'only the unreferenced aged exchange is pruned')
    assert.equal(optInReport.ttl?.artifactsDeleted, 1, 'only the unreferenced aged artifact is pruned')
    assert.equal(optInReport.ttl?.artifactFilesDeleted, 1)
    assert.equal(store.getExchange(idle.runId, protectedEx.id).body, '{"confirmed":true}', 'confirmed-finding exchange & blob MUST survive TTL pruning')
    assert.equal(store.artifact(idle.runId, protectedArt.id).content, 'keep-this-proof', 'confirmed-finding artifact MUST survive TTL pruning')
  })
  test('S3: session.afterCommit runs disk deletions strictly AFTER COMMIT and discards them on ROLLBACK or savepoint rollback', t => {
    const { dir, store } = makeTempStore(t, 'kovo-s3-aftercommit-')
    const rollbackFile = join(dir, 'artifacts', 'rollback-protected.txt')
    const innerRollbackFile = join(dir, 'artifacts', 'savepoint-rollback.txt')
    const commitFile = join(dir, 'artifacts', 'committed-delete.txt')
    writeFileSync(rollbackFile, 'must-survive-rollback', 'utf8')
    writeFileSync(innerRollbackFile, 'must-survive-savepoint-rollback', 'utf8')
    writeFileSync(commitFile, 'should-be-unlinked-after-commit', 'utf8')
    // 1. Outermost transaction rollback must NOT execute afterCommit hooks.
    let rollbackHookRan = false
    assert.throws(() => {
      store.transaction(() => {
        store.session.afterCommit(() => {
          rollbackHookRan = true
          rmSync(rollbackFile, { force: true })
        })
        throw new Error('simulated failure before commit')
      })
    }, /simulated failure before commit/)
    assert.equal(rollbackHookRan, false)
    assert.equal(existsSync(rollbackFile), true, 'disk file must NOT be deleted when SQLite transaction rolls back')
    // 2. Nested savepoint rollback discards inner afterCommit while outer COMMIT runs outer afterCommit strictly AFTER commit.
    const order: string[] = []
    store.transaction(() => {
      order.push('outer-tx-body')
      store.session.afterCommit(() => {
        order.push('outer-after-commit')
        rmSync(commitFile, { force: true })
      })
      assert.equal(existsSync(commitFile), true, 'file must still exist before COMMIT')
      try {
        store.transaction(() => {
          store.session.afterCommit(() => {
            order.push('inner-after-commit-should-not-run')
            rmSync(innerRollbackFile, { force: true })
          })
          throw new Error('inner savepoint abort')
        })
      } catch { /* expected savepoint rollback */ }
      order.push('outer-tx-end')
    })
    assert.deepEqual(order, ['outer-tx-body', 'outer-tx-end', 'outer-after-commit'])
    assert.equal(existsSync(innerRollbackFile), true, 'rolled-back savepoint must not delete its disk file')
    assert.equal(existsSync(commitFile), false, 'committed outer transaction must execute afterCommit file deletion')
    // 3. purgeExpiredArtifacts respects enclosing transaction rollback via session.afterCommit.
    const { runId, run, worker } = setupRun(store, 'TTL Rollback App')
    store.updateRun(runId, { status: 'complete' })
    const art = store.addArtifact(run, worker, 'observation', 'Rollback-safe artifact', 'preserve-me')
    store.client.prepare('UPDATE evidence SET created_at = ? WHERE id = ?').run(Date.now() - 10 * DAY_MS, art.id)
    assert.throws(() => {
      store.transaction(() => {
        store.purgeArtifactsByTtl({
          runId,
          artifactTtlMs: DAY_MS,
          skipActiveRuns: false,
        })
        throw new Error('abort ttl batch')
      })
    }, /abort ttl batch/)
    // Both DB row and disk file survived the rollback intact!
    assert.equal(store.artifact(runId, art.id).content, 'preserve-me')
  })
  // ============================================================================
  // Move S4 — Canonical FindingCodec, Promoted Indexed Columns & confirmedCount
  // ============================================================================
  test('S4: FindingCodec keeps promoted indexed columns in lockstep with JSON and produces invariant-exact confirmedCount rollups', t => {
    const { store } = makeTempStore(t, 'kovo-s4-codec-')
    const { projectId, runId, run, asset, worker } = setupRun(store, 'Codec App')
    // Verify promoted columns and indexes exist on findings.
    const cols = new Set(
      (store.client.prepare('PRAGMA table_info(findings)').all() as Array<{ name: string }>).map(r => r.name),
    )
    for (const col of PROMOTED_FINDING_COLUMNS) {
      assert.equal(cols.has(col), true, `findings must have promoted column ${col}`)
    }
    const indexes = new Set(
      (store.client.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'findings'").all() as Array<{ name: string }>)
        .map(r => r.name),
    )
    for (const idx of ['findings_run_verified', 'findings_run_status_severity', 'findings_run_triage', 'findings_run_origin_cwe']) {
      assert.equal(indexes.has(idx), true, `findings must have index ${idx}`)
    }
    // 1. Confirmed runtime finding
    const confirmedId = randomUUID()
    const confirmedSpec = store.createReplaySpec(run, worker, confirmedId, sampleSpec('Confirmed IDOR'), [ORIGIN], {
      verifiedInline: true,
      lastVerificationDiff: confirmedFeedback(),
    })
    store.upsertChainFinding(run, asset.id, {
      id: confirmedId,
      origin: ORIGIN,
      title: 'Confirmed IDOR',
      status: 'confirmed',
      severity: 'high',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      reason: 'Cross-user read verified',
      remediation: 'Enforce ownership',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      verificationTier: 'runtime_confirmed',
      fingerprintHash: 'fp-confirmed-1',
    }, confirmedSpec.id, [ORIGIN])
    // 2. Static advisory finding (MUST NOT be counted in confirmedCount!)
    const staticId = randomUUID()
    const staticSpec = store.createReplaySpec(run, worker, staticId, sampleSpec('Static Advisory'), [ORIGIN])
    store.upsertChainFinding(run, asset.id, {
      id: staticId,
      origin: ORIGIN,
      title: 'Static Advisory',
      status: 'static_verified',
      severity: 'medium',
      category: 'injection-input',
      cwe: 'CWE-79',
      reason: 'Static code pattern',
      remediation: 'Encode output',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      verificationTier: 'static_verified',
      fingerprintHash: 'fp-static-1',
    }, staticSpec.id, [ORIGIN])
    // 3. Superseded confirmed finding (MUST NOT be counted in confirmedCount or findingCount!)
    const supersededId = randomUUID()
    const supersededSpec = store.createReplaySpec(run, worker, supersededId, sampleSpec('Superseded Confirmed'), [ORIGIN], {
      verifiedInline: true,
      lastVerificationDiff: confirmedFeedback(),
    })
    store.upsertChainFinding(run, asset.id, {
      id: supersededId,
      origin: ORIGIN,
      title: 'Superseded Confirmed',
      status: 'confirmed',
      severity: 'critical',
      category: 'broken-access-control',
      cwe: 'CWE-284',
      reason: 'Superseded duplicate',
      remediation: 'Enforce authorization',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      verificationTier: 'runtime_confirmed',
      supersededByFindingId: confirmedId,
      fingerprintHash: 'fp-superseded-1',
    }, supersededSpec.id, [ORIGIN])
    // 4. Pending finding -> triage it -> verify promoted triage_status updates atomically.
    const pendingId = randomUUID()
    const pendingSpec = store.createReplaySpec(run, worker, pendingId, sampleSpec('Pending Lead'), [ORIGIN])
    store.upsertChainFinding(run, asset.id, {
      id: pendingId,
      origin: ORIGIN,
      title: 'Pending Lead',
      status: 'pending',
      severity: 'low',
      category: 'misconfig-exposure',
      cwe: 'CWE-200',
      reason: 'Needs runtime verification',
      remediation: 'Restrict debug output',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      fingerprintHash: 'fp-pending-1',
    }, pendingSpec.id, [ORIGIN])
    store.findingsRepo.triageFinding(pendingId, { status: 'accepted_risk', notes: 'Approved by security team' })
    // Verify raw SQL promoted columns match JSON 1:1.
    const rawConfirmed = store.client.prepare('SELECT * FROM findings WHERE id = ?').get(confirmedId) as unknown as RawFindingRow
    assert.equal(rawConfirmed.status, 'confirmed')
    assert.equal(rawConfirmed.severity, 'high')
    assert.equal(rawConfirmed.cwe, 'CWE-639')
    assert.equal(rawConfirmed.origin, ORIGIN)
    assert.equal(rawConfirmed.triage_status, 'open')
    const decodedConfirmed = FindingCodec.fromRow(rawConfirmed)
    assert.equal(decodedConfirmed.id, confirmedId)
    assert.equal(decodedConfirmed.status, 'confirmed')
    assert.equal(decodedConfirmed.verificationStatus, 'runtime_confirmed')
    const rawPending = store.client.prepare('SELECT * FROM findings WHERE id = ?').get(pendingId) as unknown as RawFindingRow
    assert.equal(rawPending.triage_status, 'accepted_risk')
    assert.equal(FindingCodec.fromRow(rawPending).operatorTriage?.status, 'accepted_risk')
    // Verify indexed queryFindings filters cleanly without scanning JSON.
    assert.deepEqual(store.queryFindings(runId, { status: 'confirmed' }).map(f => f.id), [confirmedId])
    assert.deepEqual(store.queryFindings(runId, { triageStatus: 'accepted_risk' }).map(f => f.id), [pendingId])
    assert.deepEqual(store.queryFindings(runId, { cwe: 'CWE-79', origin: ORIGIN }).map(f => f.id), [staticId])
    assert.equal(store.queryFindings(runId, { includeSuperseded: true }).length, 4)
    assert.equal(store.queryFindings(runId).length, 3)
    // Verify dashboard confirmedCount rollups exclude static_verified & superseded!
    assert.equal(store.confirmedFindingCount(runId), 1)
    const ws = store.workspaceSummary()
    const projSummary = ws.projects.find(p => p.id === projectId)!
    assert.equal(projSummary.latestRun?.confirmedCount, 1, 'workspaceSummary latestRun must count ONLY runtime_confirmed non-superseded findings')
    assert.equal(projSummary.latestRun?.findingCount, 3)
    assert.equal(ws.recentRuns[0]?.confirmedCount, 1)
    const detail = store.projectDetail(projectId)
    assert.equal(detail.runs[0]?.confirmedCount, 1, 'projectDetail must count ONLY runtime_confirmed non-superseded findings')
    assert.equal(detail.runs[0]?.findingCount, 3)
    // Demoting confirmed finding via contradicting replay diff updates BOTH JSON and promoted status column!
    store.incrementReplaySpecAttempt(confirmedSpec.id, {
      verdict: 'inconclusive',
      controlPassed: false,
      stepStatuses: [{ id: 'probe-1', role: 'probe', status: 403, bodyLen: 0 }],
      retriesRemaining: 0,
    })
    const afterDemote = store.client.prepare('SELECT status, verification_class FROM findings WHERE id = ?').get(confirmedId) as {
      status: string
      verification_class: string
    }
    assert.equal(afterDemote.status, 'inconclusive')
    assert.equal(afterDemote.verification_class, 'open_proof_gap')
    assert.equal(store.confirmedFindingCount(runId), 0)
    assert.equal(store.workspaceSummary().projects[0]?.latestRun?.confirmedCount, 0)
  })
  test('S4: FindingCodec.backfillPromotedColumns is idempotent on legacy JSON-only rows', t => {
    const { store } = makeTempStore(t, 'kovo-s4-backfill-')
    const { runId, run, asset, worker } = setupRun(store, 'Backfill App')
    const fid = randomUUID()
    const spec = store.createReplaySpec(run, worker, fid, sampleSpec('Legacy Row'), [ORIGIN])
    store.upsertChainFinding(run, asset.id, {
      id: fid,
      origin: ORIGIN,
      title: 'Legacy Row',
      status: 'pending',
      severity: 'high',
      category: 'injection-input',
      cwe: 'CWE-89',
      reason: 'Needs replay',
      remediation: 'Parameterize query',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
    }, spec.id, [ORIGIN])
    store.findingsRepo.triageFinding(fid, { status: 'false_positive' })
    // Simulate stale/default promoted columns left over from a pre-v10 schema.
    store.client.prepare(
      "UPDATE findings SET status = 'pending', severity = 'medium', cwe = NULL, origin = '', triage_status = 'open' WHERE id = ?",
    ).run(fid)
    const changedFirst = FindingCodec.backfillPromotedColumns(store.client)
    assert.equal(changedFirst, 1)
    const changedSecond = FindingCodec.backfillPromotedColumns(store.client)
    assert.equal(changedSecond, 0, 'backfill must be strictly idempotent')
    const row = store.client.prepare('SELECT status, severity, cwe, origin, triage_status FROM findings WHERE id = ?').get(fid) as {
      status: string
      severity: string
      cwe: string | null
      origin: string
      triage_status: string
    }
    assert.deepEqual({ ...row }, {
      status: 'pending',
      severity: 'high',
      cwe: 'CWE-89',
      origin: ORIGIN,
      triage_status: 'false_positive',
    })
  })
  // ============================================================================
  // Move S5 — Transactional Versioned MIGRATIONS Runner
  // ============================================================================
  test('S5: transactional MIGRATIONS runner upgrades legacy user_version = 0 DB (including static_verified+confirmed wedge) and skips on subsequent boots', t => {
    const { dir, store } = makeTempStore(t, 'kovo-s5-legacy0-')
    const { runId, run, asset } = setupRun(store, 'Legacy V0 App')
    const legacyStaticId = randomUUID()
    const legacyOpId = randomUUID()
    store.operate({ requestId: legacyOpId }, () => ({ id: 'op-v0' }))
    store.close()
    // Simulate a pre-v6 / user_version = 0 database missing provenance, verification_class,
    // promoted finding columns, and operations.created_at — WITH a wedging static_verified+confirmed row!
    const raw = new DatabaseSync(join(dir, 'kovo.sqlite'))
    raw.exec(`
    PRAGMA foreign_keys = OFF;
    DROP TABLE findings;
    CREATE TABLE findings (
      id TEXT PRIMARY KEY NOT NULL,
      run_id TEXT NOT NULL REFERENCES runs(id),
      asset_id TEXT NOT NULL,
      goal_revision INTEGER NOT NULL,
      check_id TEXT NOT NULL DEFAULT 'hsts',
      case_id TEXT NOT NULL DEFAULT '',
      finding_kind TEXT NOT NULL DEFAULT 'baseline_check',
      replay_spec_id TEXT,
      source_origins TEXT NOT NULL,
      verification_tier TEXT,
      fingerprint_hash TEXT,
      superseded_by_finding_id TEXT,
      counterevidence TEXT,
      confidence_rationale TEXT,
      severity_change_conditions TEXT,
      code_locations TEXT,
      finding TEXT NOT NULL
    );
    DROP TABLE operations;
    CREATE TABLE operations (
      id TEXT PRIMARY KEY NOT NULL,
      workspace_id TEXT NOT NULL REFERENCES workspaces(id),
      fingerprint TEXT NOT NULL,
      result TEXT NOT NULL
    );
    PRAGMA user_version = 0;
  `)
    const wsId = (raw.prepare('SELECT id FROM workspaces LIMIT 1').get() as { id: string }).id
    raw.prepare('INSERT INTO operations (id, workspace_id, fingerprint, result) VALUES (?, ?, ?, ?)').run(
      legacyOpId,
      wsId,
      'legacy-fp',
      '{"id":"op-v0"}',
    )
    const wedgingFinding: Finding = {
      id: legacyStaticId,
      origin: ORIGIN,
      title: 'Legacy Static Row Marked Confirmed',
      status: 'confirmed',
      severity: 'high',
      category: 'injection-input',
      cwe: 'CWE-79',
      reason: 'Static match from pre-v6 schema',
      remediation: 'Sanitize output',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      verificationTier: 'static_verified',
    }
    raw.prepare(`
    INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins, verification_tier, finding)
    VALUES (?, ?, ?, ?, 'chain', ?, 'multi_step_chain', ?, 'static_verified', ?)
  `).run(legacyStaticId, runId, asset.id, run.goalRevision, legacyStaticId, JSON.stringify([ORIGIN]), JSON.stringify(wedgingFinding))
    raw.close()
    // Reopen with Store: transactional migrations v1..v10 must normalize data BEFORE CHECK constraints and backfill promoted columns!
    const upgraded = new Store(dir)
    assert.equal(upgraded.migrationReport.fromVersion, 0)
    assert.equal(upgraded.migrationReport.toVersion, STORE_SCHEMA_VERSION)
    assert.equal(upgraded.migrationReport.applied.length, STORE_SCHEMA_VERSION)
    const stamped = (upgraded.client.prepare('PRAGMA user_version').get() as { user_version: number }).user_version
    assert.equal(Number(stamped), STORE_SCHEMA_VERSION)
    const migratedRow = upgraded.client.prepare(
      'SELECT status, severity, cwe, origin, triage_status, verification_class FROM findings WHERE id = ?',
    ).get(legacyStaticId) as {
      status: string
      severity: string
      cwe: string | null
      origin: string
      triage_status: string
      verification_class: string
    }
    assert.equal(migratedRow.status, 'static_verified', 'legacy static_verified+confirmed row must be normalized to static_verified')
    assert.equal(migratedRow.verification_class, 'static_advisory')
    assert.equal(migratedRow.severity, 'high')
    assert.equal(migratedRow.cwe, 'CWE-79')
    assert.equal(migratedRow.origin, ORIGIN)
    assert.equal(migratedRow.triage_status, 'open')
    assert.equal(upgraded.confirmedFindingCount(runId), 0)
    const opRow = upgraded.client.prepare('SELECT created_at FROM operations WHERE id = ?').get(legacyOpId) as { created_at: number }
    assert.ok(opRow.created_at > 0, 'legacy operations row must backfill created_at')
    upgraded.close()
    // Reopening an already-migrated DB is an instant no-op with zero migrations applied.
    const reopened = new Store(dir)
    t.after(() => reopened.close())
    assert.equal(reopened.migrationReport.fromVersion, STORE_SCHEMA_VERSION)
    assert.equal(reopened.migrationReport.toVersion, STORE_SCHEMA_VERSION)
    assert.equal(reopened.migrationReport.applied.length, 0)
  })
  test('S5: downgrade protection refuses newer user_version and failed migration rolls back atomically', t => {
    // 1. Downgrade protection on Store open (must throw SchemaDowngradeError and release process lock).
    const dir = makeTempDir(t, 'kovo-s5-downgrade-')
    const seeded = new Store(dir)
    seeded.close()
    const futureDb = new DatabaseSync(join(dir, 'kovo.sqlite'))
    futureDb.exec(`PRAGMA user_version = ${STORE_SCHEMA_VERSION + 5};`)
    futureDb.close()
    assert.throws(
      () => new Store(dir),
      (err: unknown) => err instanceof SchemaDowngradeError
        && err.code === 'SCHEMA_DOWNGRADE_REFUSED'
        && err.dbVersion === STORE_SCHEMA_VERSION + 5
        && err.supportedVersion === STORE_SCHEMA_VERSION,
    )
    // Process lock must have been cleanly released so restoring version allows reopening!
    const restored = new DatabaseSync(join(dir, 'kovo.sqlite'))
    restored.exec(`PRAGMA user_version = ${STORE_SCHEMA_VERSION};`)
    restored.close()
    const okStore = new Store(dir)
    t.after(() => okStore.close())
    assert.equal(okStore.migrationReport.toVersion, STORE_SCHEMA_VERSION)
    // 2. Atomic rollback on failed migration step (neither DDL/rows nor user_version persists).
    const rollbackDir = makeTempDir(t, 'kovo-s5-txrollback-')
    const dbPath = join(rollbackDir, 'mig.sqlite')
    const raw = new DatabaseSync(dbPath)
    t.after(() => raw.close())
    const steps: MigrationStep[] = [
      {
        version: 1,
        name: 'create_alpha',
        up(ctx) {
          ctx.client.exec('CREATE TABLE alpha (id INTEGER PRIMARY KEY, val TEXT NOT NULL);')
          ctx.client.prepare('INSERT INTO alpha (id, val) VALUES (1, ?)').run('ok')
        },
      },
      {
        version: 2,
        name: 'failing_beta',
        up(ctx) {
          ctx.client.exec('CREATE TABLE beta (id INTEGER PRIMARY KEY);')
          ctx.client.prepare('INSERT INTO alpha (id, val) VALUES (2, ?)').run('should-rollback')
          throw new Error('boom mid-migration')
        },
      },
    ]
    assert.throws(() => runSqliteMigrations(raw, steps), /Migration v2 \(failing_beta\) failed: boom mid-migration/)
    // Step 1 stayed committed, Step 2 completely rolled back (including user_version staying at 1).
    const versionAfterFail = Number((raw.prepare('PRAGMA user_version').get() as { user_version: number }).user_version)
    assert.equal(versionAfterFail, 1, 'PRAGMA user_version must roll back atomically on failed migration step')
    const betaExists = raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'beta'").get()
    assert.equal(betaExists, undefined, 'DDL from failed migration step must be rolled back')
    const alphaRows = raw.prepare('SELECT id FROM alpha ORDER BY id').all() as Array<{ id: number }>
    assert.deepEqual(alphaRows.map(r => r.id), [1], 'DML from failed migration step must be rolled back')
  })
  test('S5: upgrades a copy of existing pre-v10 user database (~/guardian-user-data/kovo.sqlite) losslessly when present', t => {
    const sourceDb = join(homedir(), 'guardian-user-data', 'kovo.sqlite')
    if (!existsSync(sourceDb)) {
      t.skip('host user kovo.sqlite not present')
      return
    }
    const copyDir = makeTempDir(t, 'kovo-s5-userdb-copy-')
    const destDb = join(copyDir, 'kovo.sqlite')
    copyFileSync(sourceDb, destDb)
    // Also copy WAL/SHM if present so snapshot is consistent before opening.
    for (const suffix of ['-wal', '-shm']) {
      if (existsSync(sourceDb + suffix)) {
        copyFileSync(sourceDb + suffix, destDb + suffix)
      }
    }
    const pre = new DatabaseSync(destDb, { readOnly: true })
    const preFindings = Number((pre.prepare('SELECT count(*) AS c FROM findings').get() as { c: number }).c)
    const preRuns = Number((pre.prepare('SELECT count(*) AS c FROM runs').get() as { c: number }).c)
    pre.close()
    const upgraded = new Store(copyDir)
    t.after(() => upgraded.close())
    assert.equal(upgraded.migrationReport.toVersion, STORE_SCHEMA_VERSION)
    const postFindings = Number((upgraded.client.prepare('SELECT count(*) AS c FROM findings').get() as { c: number }).c)
    const postRuns = Number((upgraded.client.prepare('SELECT count(*) AS c FROM runs').get() as { c: number }).c)
    assert.equal(postFindings, preFindings, 'upgrade must preserve 100% of existing findings')
    assert.equal(postRuns, preRuns, 'upgrade must preserve 100% of existing runs')
    const integrity = upgraded.client.prepare('PRAGMA integrity_check').get() as { integrity_check: string }
    assert.equal(integrity.integrity_check, 'ok')
    // Every finding row has backfilled promoted columns matching its JSON payload.
    const mismatched = upgraded.client.prepare(`
    SELECT count(*) AS c FROM findings
    WHERE status <> coalesce(json_extract(finding, '$.status'), 'pending')
       OR origin <> trim(coalesce(json_extract(finding, '$.origin'), ''))
  `).get() as { c: number }
    assert.equal(Number(mismatched.c), 0, 'all existing findings must have aligned promoted columns after upgrade')
  })
})

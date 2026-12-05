/**
 * Hardened shallow-clone pipeline (split from `github-repo-sync.ts`): per-repo staging clone,
 * pre-checkout quota / attribute inspection, bounded materialization, working-tree indexing, and the
 * atomic quota-checked swap into `repos/<owner>/<repo>`.
 */
import { randomUUID } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, realpathSync, renameSync, rmSync } from 'node:fs'
import { join, resolve, sep } from 'node:path'
import { DEFAULT_GITHUB_API_BASE_URL, resolveFreshGithubCredential } from '../github-auth.ts'
import type { CommitDiffSignal } from '../discovery/graph/program-graph.ts'
import type { NamedSecret } from '../redact.ts'
import { runKeyedExclusive } from '../run-safety-budgets.ts'
import {
  DEFAULT_CLONE_DEPTH,
  DEFAULT_MAX_PROJECT_DISK_BYTES,
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_DISK_BYTES,
  DEFAULT_MAX_REPO_FILES,
  type GithubSyncOptions,
  type PreCheckoutTreeSummary,
  RepoDiskQuotaExceededError,
  type SyncedGithubRepo,
} from './github-repo-sync-types.ts'
import {
  buildHardenedGitCloneArgs,
  checkGithubPreflightRepoSize,
  defaultCloneTimeoutMs,
  defaultMaxCommitDiffs,
  inspectGitAttributesBeforeCheckout,
  readRepoCommitDiffs,
  runGit,
  sanitizeGitMetadata,
  stripStagingRepoSymlinks,
} from './github-repo-sync-git.ts'
import { parseRepoFullName, withRepoOperationLock } from './github-repo-sync-helpers.ts'
import {
  activeStagingDirs,
  cleanupOrphanedRepoDirs,
  measureDirectoryUsage,
  measureProjectDiskBytes,
} from './github-repo-sync-api.ts'
import { githubRepoSyncHost } from './github-repo-sync-host.ts'
import { walkClonedRepo } from './github-repo-sync-walk.ts'
import {
  inspectGitTreeBeforeCheckout,
  materializeGitTreeBounded,
} from './github-repo-sync-snapshot.ts'

export const defaultMaxFileBytes = 512 * 1024
const defaultHistoryDepth = DEFAULT_CLONE_DEPTH

/** Run-wide clone limits resolved once (options, then env overrides, then defaults) before any disk write. */
interface CloneRunLimits {
  gitBase: string
  gitBaseUrl: URL
  allowLocalFileProtocol: boolean
  maxFileBytes: number
  cloneTimeoutMs: number
  historyDepth: number
  stripGitMetadata: boolean
  maxCommitDiffs: number
  maxRepoDiskBytes: number
  maxProjectDiskBytes: number
  maxRepoFiles: number
  maxProjectFiles: number
  maxRepoDepth: number
}

interface CloneRunContext extends CloneRunLimits {
  resolvedRoot: string
  shouldPreflightSize: boolean
  apiBase: string
  fetchFn: typeof fetch
  options: GithubSyncOptions
  signal?: AbortSignal
}

/** Per-repo credential material: every value to redact plus the authenticated git child env. */
interface RepoCloneAuth {
  secrets: NamedSecret[]
  gitEnv: NodeJS.ProcessEnv
}

/** Per-repo staging layout under the resolved clone root. */
interface RepoCloneTarget {
  fullName: string
  owner: string
  repo: string
  finalDir: string
  stagingDir: string
  backupDir: string
}

/** Result of the `--no-checkout` clone + pre-checkout quota inspection + bounded materialization. */
interface StagedRepoCheckout {
  defaultBranch: string
  commitSha: string | undefined
  gitDirPath: string
  gitDirUsage: Awaited<ReturnType<typeof measureDirectoryUsage>>
}

function resolveCloneRunLimits(options: GithubSyncOptions): CloneRunLimits {
  const { isTestRuntime, parsePositiveEnvBytes } = githubRepoSyncHost()
  const gitBase = (options.gitBaseUrl ?? 'https://github.com').replace(/\/+$/, '')
  const gitBaseUrl = new URL(gitBase)
  if (!['https:', 'http:', 'file:'].includes(gitBaseUrl.protocol)) {
    throw new Error(`Unsupported Git base protocol: ${gitBaseUrl.protocol}`)
  }
  const allowLocalFileProtocol =
    gitBaseUrl.protocol === 'file:' &&
    (options.allowLocalFileProtocol === true ||
      (options.allowLocalFileProtocol !== false && isTestRuntime()))
  if (gitBaseUrl.protocol === 'file:' && !allowLocalFileProtocol) {
    throw new Error('Git file:// protocol is disabled outside explicit test mode.')
  }

  const maxFileBytes = Math.max(
    1024,
    Math.min(options.maxFileBytes ?? defaultMaxFileBytes, 2 * 1024 * 1024),
  )
  const cloneTimeoutMs = Math.max(
    5_000,
    Math.min(options.cloneTimeoutMs ?? defaultCloneTimeoutMs, 600_000),
  )
  const historyDepth = Math.max(
    1,
    Math.min(Math.floor(options.historyDepth ?? defaultHistoryDepth), 100),
  )
  const stripGitMetadata = options.stripGitMetadata === true
  const maxCommitDiffs = Math.max(
    0,
    Math.min(Math.floor(options.maxCommitDiffs ?? defaultMaxCommitDiffs), 200),
  )
  const maxRepoDiskBytes = Math.max(
    1024,
    Math.floor(
      options.maxRepoDiskBytes ??
        parsePositiveEnvBytes('KOVO_MAX_REPO_DISK_BYTES') ??
        DEFAULT_MAX_REPO_DISK_BYTES,
    ),
  )
  const maxProjectDiskBytes = Math.max(
    1024,
    Math.floor(
      options.maxProjectDiskBytes ??
        parsePositiveEnvBytes('KOVO_MAX_PROJECT_DISK_BYTES') ??
        DEFAULT_MAX_PROJECT_DISK_BYTES,
    ),
  )
  const maxRepoFiles = Math.max(
    1,
    Math.floor(
      options.maxRepoFiles ??
        parsePositiveEnvBytes('KOVO_MAX_REPO_FILES') ??
        DEFAULT_MAX_REPO_FILES,
    ),
  )
  const maxProjectFiles = Math.max(DEFAULT_MAX_PROJECT_FILES, maxRepoFiles)
  const maxRepoDepth = Math.max(
    0,
    Math.floor(
      options.maxRepoDepth ??
        parsePositiveEnvBytes('KOVO_MAX_REPO_DEPTH') ??
        DEFAULT_MAX_REPO_DEPTH,
    ),
  )
  return {
    gitBase,
    gitBaseUrl,
    allowLocalFileProtocol,
    maxFileBytes,
    cloneTimeoutMs,
    historyDepth,
    stripGitMetadata,
    maxCommitDiffs,
    maxRepoDiskBytes,
    maxProjectDiskBytes,
    maxRepoFiles,
    maxProjectFiles,
    maxRepoDepth,
  }
}

export async function cloneGithubRepos(
  repoFullNames: readonly string[],
  targetRootDir: string,
  signal?: AbortSignal,
  options: GithubSyncOptions = {},
): Promise<SyncedGithubRepo[]> {
  signal?.throwIfAborted()
  if (!targetRootDir || /[\0,\r\n]/.test(targetRootDir)) {
    throw new Error('Invalid repository clone root directory.')
  }

  const limits = resolveCloneRunLimits(options)

  mkdirSync(targetRootDir, { recursive: true, mode: 0o755 })
  chmodSync(targetRootDir, 0o755)
  const resolvedRoot = realpathSync(targetRootDir)

  // Sweep orphaned `.tmp-*` / `.old-*` directories left behind by crashed syncs.
  cleanupOrphanedRepoDirs(resolvedRoot)

  const shouldPreflightSize =
    limits.gitBaseUrl.protocol !== 'file:' &&
    options.preflightSizeCheck !== false &&
    (Boolean(options.apiBaseUrl) || limits.gitBaseUrl.hostname === 'github.com')
  const apiBase = (options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL).replace(/\/+$/, '')
  const fetchFn = githubRepoSyncHost().resolveFetch(options.fetchImpl)
  const ctx: CloneRunContext = {
    ...limits,
    resolvedRoot,
    shouldPreflightSize,
    apiBase,
    fetchFn,
    options,
    signal,
  }

  const results: SyncedGithubRepo[] = []
  let firstError: unknown = null

  for (const rawName of repoFullNames) {
    signal?.throwIfAborted()
    const { fullName, owner, repo } = parseRepoFullName(rawName)

    const runSingleRepo = async (): Promise<SyncedGithubRepo> => {
      return await withRepoOperationLock(
        resolvedRoot,
        fullName,
        () => cloneSingleRepoLocked(ctx, fullName, owner, repo),
        { signal },
      )
    }

    try {
      results.push(await runSingleRepo())
    } catch (err) {
      if (!options.continueOnError || repoFullNames.length <= 1) {
        throw err
      }
      if (!firstError) firstError = err
      options.onRepoError?.(fullName, err instanceof Error ? err : new Error(String(err)))
    }
  }

  if (results.length === 0 && firstError) {
    throw firstError
  }

  return results
}

/** Resolve fresh credentials, run the optional size preflight, and build the hardened git child env. */
async function resolveRepoCloneAuth(
  ctx: CloneRunContext,
  fullName: string,
): Promise<RepoCloneAuth> {
  const { options, signal, gitBaseUrl } = ctx
  // Resolve fresh credentials per repo so long multi-repo batches pick up rotated tokens.
  const cred = await resolveFreshGithubCredential({
    dataDir: options.dataDir,
    patPath: options.patPath,
    githubBaseUrl: options.githubBaseUrl,
    fetchImpl: options.fetchImpl,
    signal,
  })
  const pat = cred.accessToken
  const basicAuth = Buffer.from(`x-access-token:${pat}`, 'utf8').toString('base64')
  const secrets: NamedSecret[] = [
    { value: pat, placeholder: '[redacted]' },
    { value: basicAuth, placeholder: '[redacted]' },
    ...(cred.refreshToken ? [{ value: cred.refreshToken, placeholder: '[redacted]' }] : []),
  ]

  if (ctx.shouldPreflightSize) {
    await checkGithubPreflightRepoSize({
      fullName,
      pat,
      apiBase: ctx.apiBase,
      fetchFn: ctx.fetchFn,
      maxRepoDiskBytes: ctx.maxRepoDiskBytes,
      signal,
    })
  }

  const gitEnv: NodeJS.ProcessEnv = {
    ...githubRepoSyncHost().gitProcessEnv(),
    GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: 'echo',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
  }
  if (gitBaseUrl.protocol === 'https:' || gitBaseUrl.protocol === 'http:') {
    gitEnv.GIT_CONFIG_COUNT = '2'
    gitEnv.GIT_CONFIG_KEY_0 = `http.${gitBaseUrl.origin}/.extraHeader`
    gitEnv.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${basicAuth}`
    gitEnv.GIT_CONFIG_KEY_1 = 'core.symlinks'
    gitEnv.GIT_CONFIG_VALUE_1 = 'false'
  } else {
    gitEnv.GIT_CONFIG_COUNT = '1'
    gitEnv.GIT_CONFIG_KEY_0 = 'core.symlinks'
    gitEnv.GIT_CONFIG_VALUE_0 = 'false'
  }
  return { secrets, gitEnv }
}

async function cloneSingleRepoLocked(
  ctx: CloneRunContext,
  fullName: string,
  owner: string,
  repo: string,
): Promise<SyncedGithubRepo> {
  const { resolvedRoot, signal } = ctx
  signal?.throwIfAborted()

  const auth = await resolveRepoCloneAuth(ctx, fullName)

  const ownerDir = join(resolvedRoot, owner)
  const finalDir = join(ownerDir, repo)
  if (!resolve(finalDir).startsWith(resolvedRoot + sep)) {
    throw new Error(`Resolved clone path escapes root directory: ${fullName}`)
  }

  mkdirSync(ownerDir, { recursive: true, mode: 0o755 })
  chmodSync(ownerDir, 0o755)

  const stagingDir = join(ownerDir, `.tmp-${repo}-${randomUUID()}`)
  const backupDir = join(ownerDir, `.old-${repo}-${randomUUID()}`)
  const resolvedStaging = resolve(stagingDir)
  const resolvedBackup = resolve(backupDir)
  activeStagingDirs.add(resolvedStaging)
  activeStagingDirs.add(resolvedBackup)

  const target: RepoCloneTarget = { fullName, owner, repo, finalDir, stagingDir, backupDir }
  const warnings: string[] = []

  try {
    const staged = await stageRepoCheckout(ctx, auth, target)
    return await finalizeStagedRepo(ctx, auth, target, staged, warnings)
  } finally {
    try {
      rmSync(stagingDir, { recursive: true, force: true })
    } catch {
      /* best-effort */
    }
    try {
      rmSync(backupDir, { recursive: true, force: true })
    } catch {
      /* best-effort */
    }
    activeStagingDirs.delete(resolvedStaging)
    activeStagingDirs.delete(resolvedBackup)
  }
}

/**
 * Steps 1-5: `--no-checkout` clone, HEAD resolution, `.git` sanitize, pre-checkout project / `.git`
 * quota, streamed tree + `.gitattributes` inspection, then ONE bounded working-tree materialization.
 */
async function stageRepoCheckout(
  ctx: CloneRunContext,
  auth: RepoCloneAuth,
  target: RepoCloneTarget,
): Promise<StagedRepoCheckout> {
  const {
    signal,
    cloneTimeoutMs,
    maxRepoDiskBytes,
    maxProjectDiskBytes,
    maxRepoFiles,
    maxRepoDepth,
  } = ctx
  const { gitEnv, secrets } = auth
  const { fullName, owner, repo, stagingDir } = target
  const repoUrl = `${ctx.gitBase}/${owner}/${repo}.git`

  // 1. Clone with `--no-checkout` so zero working-tree files hit disk before quota inspection.
  const cloneArgs = buildHardenedGitCloneArgs({
    repoUrl,
    stagingDir,
    depth: ctx.historyDepth,
    allowLocalFileProtocol: ctx.allowLocalFileProtocol,
    noCheckout: true,
  })
  await runGit(cloneArgs, gitEnv, secrets, signal, cloneTimeoutMs)

  let defaultBranch = 'main'
  let commitSha: string | undefined
  let hasHead = false
  const revParsePrefix = [
    '-C',
    stagingDir,
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    'protocol.file.allow=never',
    '-c',
    'protocol.ext.allow=never',
    '-c',
    'submodule.recurse=false',
  ]
  try {
    const br = await runGit(
      [...revParsePrefix, 'rev-parse', '--abbrev-ref', 'HEAD'],
      gitEnv,
      secrets,
      signal,
      10_000,
    )
    if (br.stdout.trim() && br.stdout.trim() !== 'HEAD') defaultBranch = br.stdout.trim()
  } catch {
    /* fallback to main */
  }
  try {
    const sha = await runGit(
      [...revParsePrefix, 'rev-parse', '--short', 'HEAD'],
      gitEnv,
      secrets,
      signal,
      10_000,
    )
    if (sha.stdout.trim()) {
      commitSha = sha.stdout.trim()
      hasHead = true
    }
  } catch {
    /* empty repo / unborn HEAD */
  }

  // 2. Sanitize `.git` metadata BEFORE inspecting or checking out anything.
  const gitDirPath = join(stagingDir, '.git')
  sanitizeGitMetadata(gitDirPath)

  // 3. Measure existing project disk usage and `.git` store asynchronously before checkout.
  const existingOtherBytesPre = await measureProjectDiskBytes(ctx.resolvedRoot, {
    excludeRepo: fullName,
    maxDepth: maxRepoDepth,
    maxFiles: ctx.maxProjectFiles,
    signal,
  })
  const gitDirUsage = await measureDirectoryUsage(gitDirPath, {
    maxDepth: Math.max(maxRepoDepth, 16),
    maxFiles: Math.max(maxRepoFiles, 1000),
    maxBytes: ctx.stripGitMetadata ? Math.max(maxRepoDiskBytes, 1024 * 1024) : maxRepoDiskBytes,
    scope: 'repo',
    targetLabel: fullName,
    signal,
  })
  const baseGitBytes = ctx.stripGitMetadata ? 0 : gitDirUsage.bytes
  if (baseGitBytes > maxRepoDiskBytes) {
    throw new RepoDiskQuotaExceededError('repo', fullName, baseGitBytes, maxRepoDiskBytes)
  }
  if (existingOtherBytesPre + baseGitBytes > maxProjectDiskBytes) {
    throw new RepoDiskQuotaExceededError(
      'project',
      fullName,
      existingOtherBytesPre + baseGitBytes,
      maxProjectDiskBytes,
    )
  }

  // 4. Stream `git ls-tree -r -t -l -z HEAD` to enforce uncompressed blob bytes, file/inode cap,
  //    and max directory depth, and inspect `.gitattributes` BEFORE writing any working-tree file to disk.
  const treeSummary: PreCheckoutTreeSummary = hasHead
    ? await inspectGitTreeBeforeCheckout({
        stagingDir,
        fullName,
        gitEnv,
        secrets,
        maxRepoDiskBytes,
        maxProjectDiskBytes,
        existingProjectBytes: existingOtherBytesPre,
        baseGitBytes,
        maxRepoFiles,
        maxRepoDepth,
        signal,
        timeoutMs: cloneTimeoutMs,
      })
    : { blobBytes: 0, fileCount: 0, inodeCount: 0, maxDepth: 0, blobs: [], gitattributesBlobs: [] }

  if (hasHead && treeSummary.gitattributesBlobs.length > 0) {
    await inspectGitAttributesBeforeCheckout({
      stagingDir,
      fullName,
      gitEnv,
      secrets,
      gitattributesBlobs: treeSummary.gitattributesBlobs,
      signal,
      timeoutMs: cloneTimeoutMs,
    })
  }

  ctx.options.onBeforeCheckout?.({
    stagingDir,
    blobBytes: treeSummary.blobBytes,
    fileCount: treeSummary.fileCount,
    inodeCount: treeSummary.inodeCount,
    maxDepth: treeSummary.maxDepth,
  })

  // 5. Materialize working tree via ONE attribute-neutralized, streaming byte-accounted primitive
  //    after pre-checkout tree quota, `.gitattributes`, file/inode, and depth checks pass.
  if (hasHead) {
    await materializeGitTreeBounded({
      stagingDir,
      fullName,
      gitEnv,
      secrets,
      blobs: treeSummary.blobs,
      maxRepoDiskBytes,
      maxProjectDiskBytes,
      existingProjectBytes: existingOtherBytesPre,
      baseGitBytes,
      signal,
      timeoutMs: cloneTimeoutMs,
    })
  }

  return { defaultBranch, commitSha, gitDirPath, gitDirUsage }
}

/**
 * Post-checkout: strip symlinks, walk + index the tree, mine bounded history, enforce the
 * post-checkout quotas, atomically swap the staged tree into place, and build the synced record.
 */
async function finalizeStagedRepo(
  ctx: CloneRunContext,
  auth: RepoCloneAuth,
  target: RepoCloneTarget,
  staged: StagedRepoCheckout,
  warnings: string[],
): Promise<SyncedGithubRepo> {
  const {
    signal,
    resolvedRoot,
    stripGitMetadata,
    maxRepoDiskBytes,
    maxProjectDiskBytes,
    maxRepoFiles,
    maxRepoDepth,
  } = ctx
  const { fullName, owner, repo, finalDir, stagingDir, backupDir } = target
  const { defaultBranch, commitSha, gitDirPath, gitDirUsage } = staged

  // Strip every OS symlink and escaping git mode-120000 placeholder before walking/indexing or swapping.
  stripStagingRepoSymlinks(stagingDir, warnings)

  // Walk full tree: enforce permissions for uid 10001:10001 and extract dependencies/schemas.
  const walked = walkClonedRepo(stagingDir, auth.secrets, ctx.maxFileBytes, warnings)

  // Mine security-relevant diffs from the bounded history before any optional cleanup.
  const mined =
    ctx.maxCommitDiffs > 0
      ? readRepoCommitDiffs(stagingDir, { maxCommits: ctx.maxCommitDiffs })
      : { available: false, commitsScanned: 0, commitDiffs: [] as CommitDiffSignal[] }
  if (stripGitMetadata) {
    rmSync(gitDirPath, { recursive: true, force: true })
  }

  // Defense-in-depth async post-checkout enforcement (depth, file/inode cap, per-repo & per-project bytes).
  const postCheckoutMaxFiles = stripGitMetadata
    ? maxRepoFiles
    : maxRepoFiles + Math.min(gitDirUsage.fileCount, 1000)
  const stagedUsage = await measureDirectoryUsage(stagingDir, {
    maxDepth: maxRepoDepth,
    maxFiles: postCheckoutMaxFiles,
    maxBytes: maxRepoDiskBytes,
    scope: 'repo',
    targetLabel: fullName,
    signal,
  })
  if (stagedUsage.bytes > maxRepoDiskBytes) {
    throw new RepoDiskQuotaExceededError('repo', fullName, stagedUsage.bytes, maxRepoDiskBytes)
  }
  // Authoritative project-quota check + swap share one per-root mutex (no stale-quota race across parallel syncs).
  await runKeyedExclusive(`repo-project-quota:${resolvedRoot}`, async () => {
    const existingOtherBytes = await measureProjectDiskBytes(resolvedRoot, {
      excludeRepo: fullName,
      maxDepth: maxRepoDepth,
      maxFiles: ctx.maxProjectFiles,
      signal,
    })
    if (existingOtherBytes + stagedUsage.bytes > maxProjectDiskBytes) {
      throw new RepoDiskQuotaExceededError(
        'project',
        fullName,
        existingOtherBytes + stagedUsage.bytes,
        maxProjectDiskBytes,
      )
    }
    // Atomically swap staged directory into final destination
    let movedOld = false
    try {
      if (existsSync(finalDir)) {
        renameSync(finalDir, backupDir)
        movedOld = true
      }
      renameSync(stagingDir, finalDir)
      if (movedOld) rmSync(backupDir, { recursive: true, force: true })
    } catch (swapErr) {
      if (movedOld && !existsSync(finalDir) && existsSync(backupDir)) {
        try {
          renameSync(backupDir, finalDir)
        } catch {
          /* ignore */
        }
      }
      throw swapErr
    }
  })

  const mountPath = `/repos/${owner}/${repo}`
  const specs = githubRepoSyncHost().buildClonedRepoSpecs({
    fullName,
    defaultBranch,
    commitSha,
    mountPath,
    treeCount: walked.treeCount,
    topLevelDirs: walked.topLevelDirs,
    topLevelFiles: walked.topLevelFiles,
    manifestPaths: walked.manifestPaths,
    schemaFiles: walked.schemaFiles,
    dependencies: walked.dependencies,
  })

  return {
    fullName,
    defaultBranch,
    private: true,
    description: null,
    language: null,
    treeCount: walked.treeCount,
    files: walked.files,
    dependencies: walked.dependencies,
    specs,
    warnings,
    mountPath,
    localPath: finalDir,
    commitSha,
    topLevelDirs: walked.topLevelDirs,
    gitHistory: {
      depth: ctx.historyDepth,
      commitsScanned: mined.commitsScanned,
      commitDiffs: mined.commitDiffs,
      metadataPreserved: !stripGitMetadata,
    },
  }
}

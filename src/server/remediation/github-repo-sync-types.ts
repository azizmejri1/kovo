/** Public types, quota defaults and quota/busy error classes for GitHub repo sync (split from `github-repo-sync.ts`). */
import type { CommitDiffSignal } from '../discovery/graph/program-graph.ts'

export interface RepoDependency {
  ecosystem: string
  package: string
  version: string
  sourceFile: string
}

export interface SyncedRepoFile {
  path: string
  category: 'manifest' | 'lockfile' | 'openapi' | 'graphql' | 'route' | 'config'
  size: number
  truncated: boolean
  content: string
}

export interface SyncedRepoSpec {
  name: string
  kind: 'openapi' | 'graphql' | 'routes' | 'notes'
  content: string
}

export interface SyncedGithubRepo {
  fullName: string
  defaultBranch: string
  private: boolean
  description: string | null
  language: string | null
  treeCount: number
  files: SyncedRepoFile[]
  dependencies: RepoDependency[]
  specs: SyncedRepoSpec[]
  warnings: string[]
  mountPath?: string
  localPath?: string
  commitSha?: string
  topLevelDirs?: string[]
  /** Bounded git history retained for code-first regression mining. */
  gitHistory?: {
    depth: number
    commitsScanned: number
    commitDiffs: CommitDiffSignal[]
    metadataPreserved: boolean
  }
}

export interface GithubSyncOptions {
  dataDir?: string
  patPath?: string
  apiBaseUrl?: string
  githubBaseUrl?: string
  gitBaseUrl?: string
  cloneDir?: string
  fetchImpl?: typeof fetch
  maxFilesPerRepo?: number
  maxFileBytes?: number
  maxRepoBytes?: number
  cloneTimeoutMs?: number
  /** Bounded clone history depth (default 1 for shallow clone). `.git` is preserved unless explicitly stripped. */
  historyDepth?: number
  /** Mine security-relevant diffs, then remove `.git` from the mounted checkout. */
  stripGitMetadata?: boolean
  /** Maximum commits inspected for diffs during sync (default 20). */
  maxCommitDiffs?: number
  /** Maximum on-disk size in bytes allowed for a single cloned repository (default 256 MiB). */
  maxRepoDiskBytes?: number
  /** Maximum combined on-disk size in bytes allowed across all mounted repos for one project (default 1 GiB). */
  maxProjectDiskBytes?: number
  /** Maximum file count (inode cap) allowed for a single cloned repository (default 50,000). */
  maxRepoFiles?: number
  /** Maximum directory nesting depth allowed inside a repository tree (default 32). */
  maxRepoDepth?: number
  /** Optional observability hook invoked after pre-checkout tree quota checks pass and immediately before `git checkout`. */
  onBeforeCheckout?: (info: {
    stagingDir: string
    blobBytes: number
    fileCount: number
    inodeCount: number
    maxDepth: number
  }) => void
  /** Explicitly allow or disallow `file://` git origins (disabled in production; allowed in test runtime unless false). */
  allowLocalFileProtocol?: boolean
  /** Whether to query GitHub `/repos/<owner>/<repo>` size metadata prior to cloning when using HTTP(S) origins. */
  preflightSizeCheck?: boolean
  /** Active-run guard invoked inside the per-repo lock before mutating or swapping checkouts. */
  assertNoActiveRuns?: (repoFullName: string) => void | Promise<void>
  /** When true on multi-repo batches, isolate individual repo failures instead of aborting remaining repos. */
  continueOnError?: boolean
  /** Optional callback invoked for each per-repo error when `continueOnError` is true. */
  onRepoError?: (repoFullName: string, error: Error) => void
}

export interface RepoCommitDiffMining {
  available: boolean
  reason?: string
  commitsScanned: number
  commitDiffs: CommitDiffSignal[]
}

export const DEFAULT_CLONE_DEPTH = 1
export const DEFAULT_MAX_REPO_DISK_BYTES = 1024 * 1024 * 1024
export const DEFAULT_MAX_PROJECT_DISK_BYTES = 1024 * 1024 * 1024
// kovo-cap: physical:REPO_FILE_COUNT_INODE_GUARD — regular-file quota bounds checkout inodes per repo.
export const DEFAULT_MAX_REPO_FILES = 50_000
// kovo-cap: physical:REPO_FILE_COUNT_INODE_GUARD — regular-file quota bounds mounted-repo inodes per project.
export const DEFAULT_MAX_PROJECT_FILES = 200_000
export const DEFAULT_MAX_REPO_DEPTH = 32

export class RepoWorkspaceBusyError extends Error {
  readonly code: 'REPO_ACTIVE_RUN_LOCKED' | 'REPO_SYNC_IN_PROGRESS'
  readonly status = 409
  readonly activeRunIds: string[]

  constructor(
    code: 'REPO_ACTIVE_RUN_LOCKED' | 'REPO_SYNC_IN_PROGRESS',
    message: string,
    activeRunIds: readonly string[] = [],
  ) {
    super(message)
    this.name = 'RepoWorkspaceBusyError'
    this.code = code
    this.activeRunIds = [...activeRunIds]
  }
}

export class RepoDiskQuotaExceededError extends Error {
  readonly code = 'REPO_DISK_QUOTA_EXCEEDED'
  readonly status = 413
  readonly scope: 'repo' | 'project'
  readonly repoFullName: string
  readonly actualBytes: number
  readonly quotaBytes: number

  constructor(
    scope: 'repo' | 'project',
    repoFullName: string,
    actualBytes: number,
    quotaBytes: number,
  ) {
    const scopeLabel =
      scope === 'repo'
        ? `Repository "${repoFullName}"`
        : `Project repositories including "${repoFullName}"`
    super(
      `${scopeLabel} exceeded the ${scope} disk quota (${actualBytes} bytes > ${quotaBytes} bytes limit).`,
    )
    this.name = 'RepoDiskQuotaExceededError'
    this.scope = scope
    this.repoFullName = repoFullName
    this.actualBytes = actualBytes
    this.quotaBytes = quotaBytes
  }
}

export class RepoDepthLimitExceededError extends Error {
  readonly code = 'REPO_DEPTH_LIMIT_EXCEEDED'
  readonly status = 413
  readonly target: string
  readonly depth: number
  readonly maxDepth: number
  readonly offendingPath?: string

  constructor(target: string, depth: number, maxDepth: number, offendingPath?: string) {
    super(
      `Repository "${target}" exceeded the maximum directory depth (${depth} > ${maxDepth} limit${offendingPath ? ` at "${offendingPath}"` : ''}).`,
    )
    this.name = 'RepoDepthLimitExceededError'
    this.target = target
    this.depth = depth
    this.maxDepth = maxDepth
    this.offendingPath = offendingPath
  }
}

export class RepoFileLimitExceededError extends Error {
  readonly code = 'REPO_FILE_LIMIT_EXCEEDED'
  readonly status = 413
  readonly scope: 'repo' | 'project' | 'directory'
  readonly target: string
  readonly actualFiles: number
  readonly maxFiles: number

  constructor(
    scope: 'repo' | 'project' | 'directory',
    target: string,
    actualFiles: number,
    maxFiles: number,
  ) {
    super(
      `Repository "${target}" exceeded the ${scope} file/inode cap (${actualFiles} > ${maxFiles} limit).`,
    )
    this.name = 'RepoFileLimitExceededError'
    this.scope = scope
    this.target = target
    this.actualFiles = actualFiles
    this.maxFiles = maxFiles
  }
}

export interface OrphanCleanupResult {
  removed: string[]
  warnings: string[]
}

export interface ProjectMountedRepo {
  fullName: string
  mountPath: string
  branch: string | null
  commitSha: string | null
  sizeBytes: number
  updatedAt: number
}

export interface UnlinkMountedRepoResult {
  unlinked: boolean
  fullName: string
}

export interface MeasureDirectoryOptions {
  /** Maximum allowed directory nesting depth below `dirPath` (default `DEFAULT_MAX_REPO_DEPTH` = 32). */
  maxDepth?: number
  /** Maximum allowed regular files (default `DEFAULT_MAX_REPO_FILES` = 50,000). */
  maxFiles?: number
  /** Maximum allowed total entries / inodes (files + directories + symlinks; default `maxFiles * 2`). */
  maxInodes?: number
  /** Optional early-abort byte ceiling; throws `RepoDiskQuotaExceededError` as soon as exceeded. */
  maxBytes?: number
  /** Scope label used in quota errors (default `'repo'`). */
  scope?: 'repo' | 'project'
  /** Target label (repo fullName or path) used in thrown errors. */
  targetLabel?: string
  /** Bounded async concurrency for filesystem stat operations (default 32). */
  concurrency?: number
  /** Optional abort signal. */
  signal?: AbortSignal
}

export interface DirectoryMeasurement {
  bytes: number
  fileCount: number
  inodeCount: number
  maxDepth: number
}

export interface UnlinkMountedRepoOptions {
  activeRunIds?: readonly string[]
  assertNoActiveRuns?: () => void
}

export interface GitTreeBlobEntry {
  mode: string
  oid: string
  size: number
  relPath: string
}

export interface PreCheckoutTreeSummary {
  blobBytes: number
  fileCount: number
  inodeCount: number
  maxDepth: number
  blobs: GitTreeBlobEntry[]
  gitattributesBlobs: GitTreeBlobEntry[]
}

export interface RepoWorkspaceManagerOptions {
  maxRepoDiskBytes?: number
  maxProjectDiskBytes?: number
  maxRepoFiles?: number
  maxRepoDepth?: number
  shallowDepth?: number
  /** @deprecated No-op: worker containers mount immutable per-run snapshots, so active runs never block re-sync or unlink. */
  activeRunChecker?: (projectId: string) => readonly string[] | Promise<readonly string[]>
}

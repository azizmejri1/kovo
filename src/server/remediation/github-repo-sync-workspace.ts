/**
 * Repo workspace lifecycle manager and the GitHub REST (no-clone) sync path, split from
 * `github-repo-sync.ts`. Repo-content policy (path classification, dependency parsing, spec
 * windows) is reached through the facade-bound host port.
 */
import { DEFAULT_GITHUB_API_BASE_URL, resolveFreshGithubCredential } from '../github-auth.ts'
import { type NamedSecret, redact } from '../redact.ts'
import {
  DEFAULT_CLONE_DEPTH,
  DEFAULT_MAX_PROJECT_DISK_BYTES,
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_DISK_BYTES,
  DEFAULT_MAX_REPO_FILES,
  type GithubSyncOptions,
  type OrphanCleanupResult,
  type ProjectMountedRepo,
  type RepoDependency,
  type RepoWorkspaceManagerOptions,
  type SyncedGithubRepo,
  type SyncedRepoFile,
  type UnlinkMountedRepoOptions,
  type UnlinkMountedRepoResult,
} from './github-repo-sync-types.ts'
import { parseRepoFullName, withRepoOperationLock } from './github-repo-sync-helpers.ts'
import {
  cleanupOrphanedRepoDirs,
  listProjectMountedRepos,
  measureProjectDiskBytes,
  projectReposDir,
  unlinkProjectMountedRepoUnlocked,
} from './github-repo-sync-api.ts'
import { cloneGithubRepos, defaultMaxFileBytes } from './github-repo-sync-clone.ts'
import { githubRepoSyncHost } from './github-repo-sync-host.ts'

const defaultMaxFilesPerRepo = 40
const defaultMaxRepoBytes = 2 * 1024 * 1024

/**
 * Coordinates repository workspace lifecycle under `repos/<projectId>/<owner>/<repo>`:
 * per-repo operation locks, orphan `.tmp-*`/`.old-*` GC, shallow hardened clones,
 * and per-repo / per-project disk quotas.
 */
export class RepoWorkspaceManager {
  readonly maxRepoDiskBytes: number
  readonly maxProjectDiskBytes: number
  readonly maxRepoFiles: number
  readonly maxRepoDepth: number
  readonly shallowDepth: number

  constructor(options: RepoWorkspaceManagerOptions = {}) {
    this.maxRepoDiskBytes = options.maxRepoDiskBytes ?? DEFAULT_MAX_REPO_DISK_BYTES
    this.maxProjectDiskBytes = options.maxProjectDiskBytes ?? DEFAULT_MAX_PROJECT_DISK_BYTES
    this.maxRepoFiles = options.maxRepoFiles ?? DEFAULT_MAX_REPO_FILES
    this.maxRepoDepth = options.maxRepoDepth ?? DEFAULT_MAX_REPO_DEPTH
    this.shallowDepth = Math.max(
      1,
      Math.min(Math.floor(options.shallowDepth ?? DEFAULT_CLONE_DEPTH), 100),
    )
  }

  async withLock<T>(
    dataDir: string,
    projectId: string,
    repoSlug: string,
    fn: () => Promise<T> | T,
    signal?: AbortSignal,
  ): Promise<T> {
    return await withRepoOperationLock(projectReposDir(dataDir, projectId), repoSlug, fn, {
      signal,
    })
  }

  /**
   * @deprecated No-op: live Docker workers always mount immutable per-run snapshots via
   * `prepareReposMount`, so re-syncing or unlinking a repo never corrupts live worker mounts.
   */
  async assertNoActiveRuns(
    _projectId: string,
    _action: 're-sync' | 'unlink',
    _repoSlug: string,
  ): Promise<void> {
    // Intentionally a no-op: per-run immutable repo snapshots decouple host checkout mutations from live runs.
  }

  cleanupOrphans(dataDir: string, projectId: string): OrphanCleanupResult {
    return cleanupOrphanedRepoDirs(projectReposDir(dataDir, projectId))
  }

  listRepos(dataDir: string, projectId: string): ProjectMountedRepo[] {
    return listProjectMountedRepos(dataDir, projectId)
  }

  async measureProjectBytes(dataDir: string, projectId: string): Promise<number> {
    return await measureProjectDiskBytes(projectReposDir(dataDir, projectId), {
      maxDepth: this.maxRepoDepth,
      maxFiles: Math.max(DEFAULT_MAX_PROJECT_FILES, this.maxRepoFiles),
    })
  }

  async syncRepos(
    dataDir: string,
    projectId: string,
    repoFullNames: readonly string[],
    signal?: AbortSignal,
    options: GithubSyncOptions = {},
  ): Promise<SyncedGithubRepo[]> {
    const cloneDir = projectReposDir(dataDir, projectId)
    return await cloneGithubRepos(repoFullNames, cloneDir, signal, {
      dataDir,
      historyDepth: this.shallowDepth,
      maxRepoDiskBytes: this.maxRepoDiskBytes,
      maxProjectDiskBytes: this.maxProjectDiskBytes,
      maxRepoFiles: this.maxRepoFiles,
      maxRepoDepth: this.maxRepoDepth,
      ...options,
    })
  }

  async unlinkRepo(
    dataDir: string,
    projectId: string,
    repoSlug: string,
    options: UnlinkMountedRepoOptions & { signal?: AbortSignal } = {},
  ): Promise<UnlinkMountedRepoResult> {
    const { fullName } = parseRepoFullName(repoSlug)
    return await this.withLock(
      dataDir,
      projectId,
      fullName,
      () => unlinkProjectMountedRepoUnlocked(dataDir, projectId, fullName, options),
      options.signal,
    )
  }
}

export async function syncGithubRepos(
  repoFullNames: readonly string[],
  signal?: AbortSignal,
  options: GithubSyncOptions = {},
): Promise<SyncedGithubRepo[]> {
  if (options.cloneDir) {
    return cloneGithubRepos(repoFullNames, options.cloneDir, signal, options)
  }

  const { classifyRepoPath, parseDependenciesFromFile, deduplicateDependencies, buildRepoSpecs } =
    githubRepoSyncHost()
  signal?.throwIfAborted()
  const apiBase = (options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL).replace(/\/+$/, '')
  const fetchFn = githubRepoSyncHost().resolveFetch(options.fetchImpl)
  const maxFilesPerRepo = Math.max(
    1,
    Math.min(options.maxFilesPerRepo ?? defaultMaxFilesPerRepo, 80),
  )
  const maxFileBytes = Math.max(
    1024,
    Math.min(options.maxFileBytes ?? defaultMaxFileBytes, 2 * 1024 * 1024),
  )
  const maxRepoBytes = Math.max(
    4096,
    Math.min(options.maxRepoBytes ?? defaultMaxRepoBytes, 8 * 1024 * 1024),
  )

  const results: SyncedGithubRepo[] = []

  for (const rawName of repoFullNames) {
    signal?.throwIfAborted()
    const { fullName } = parseRepoFullName(rawName)

    const cred = await resolveFreshGithubCredential({
      dataDir: options.dataDir,
      patPath: options.patPath,
      githubBaseUrl: options.githubBaseUrl,
      fetchImpl: options.fetchImpl,
      signal,
    })
    const pat = cred.accessToken
    const secrets: NamedSecret[] = [
      { value: pat, placeholder: '[redacted]' },
      ...(cred.refreshToken ? [{ value: cred.refreshToken, placeholder: '[redacted]' }] : []),
    ]
    const headers: Record<string, string> = {
      Authorization: `Bearer ${pat}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'Kovo/2 read-only repo connector',
    }

    const githubGetJson = async <T>(path: string): Promise<T> => {
      const reqSignal = signal
        ? AbortSignal.any([signal, AbortSignal.timeout(20_000)])
        : AbortSignal.timeout(20_000)
      const res = await fetchFn(`${apiBase}${path}`, { method: 'GET', headers, signal: reqSignal })
      if (!res.ok) {
        const body = redact(await res.text().catch(() => ''), secrets).slice(0, 240)
        throw new Error(`GitHub API GET ${path} failed (${res.status}): ${body}`)
      }
      return (await res.json()) as T
    }

    const warnings: string[] = []
    const repoMeta = await githubGetJson<{
      default_branch?: string
      private?: boolean
      description?: string | null
      language?: string | null
    }>(`/repos/${fullName}`)

    const defaultBranch = repoMeta.default_branch || 'main'
    const treeResp = await githubGetJson<{
      truncated?: boolean
      tree?: Array<{ path?: string; type?: string; sha?: string; size?: number }>
    }>(`/repos/${fullName}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`)

    if (treeResp.truncated) {
      warnings.push('GitHub git tree response was truncated due to repository size.')
    }

    const candidates: Array<{
      path: string
      sha: string
      size: number
      category: SyncedRepoFile['category']
      priority: number
    }> = []
    for (const entry of treeResp.tree ?? []) {
      if (entry.type !== 'blob' || !entry.path || !entry.sha) continue
      const classified = classifyRepoPath(entry.path)
      if (!classified) continue
      candidates.push({
        path: entry.path,
        sha: entry.sha,
        size: entry.size ?? 0,
        category: classified.category,
        priority: classified.priority,
      })
    }

    // Prioritize manifests/lockfiles/schemas first, then shallower route/middleware files.
    candidates.sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority
      const depthDiff = a.path.split('/').length - b.path.split('/').length
      if (depthDiff !== 0) return depthDiff
      return a.size - b.size
    })

    const files: SyncedRepoFile[] = []
    const allDependencies: RepoDependency[] = []
    let repoBytes = 0

    for (const candidate of candidates.slice(0, maxFilesPerRepo)) {
      signal?.throwIfAborted()
      if (repoBytes >= maxRepoBytes) {
        warnings.push(`Reached bounded repository byte cap (${maxRepoBytes} bytes).`)
        break
      }
      if (candidate.size > maxFileBytes * 4 && candidate.category !== 'lockfile') {
        warnings.push(`Skipped oversized file ${candidate.path} (${candidate.size} bytes).`)
        continue
      }

      try {
        const blob = await githubGetJson<{ content?: string; encoding?: string }>(
          `/repos/${fullName}/git/blobs/${encodeURIComponent(candidate.sha)}`,
        )
        if (!blob.content) continue
        const decoded =
          blob.encoding === 'base64'
            ? Buffer.from(blob.content.replace(/\s+/g, ''), 'base64').toString('utf8')
            : blob.content

        // Extract dependencies before truncation/redaction of lockfile preview (lockfiles don't contain PATs, and we never return raw secrets).
        if (candidate.category === 'manifest' || candidate.category === 'lockfile') {
          allDependencies.push(...parseDependenciesFromFile(candidate.path, decoded))
        }

        const remaining = Math.max(0, maxRepoBytes - repoBytes)
        const limit = Math.min(maxFileBytes, remaining)
        const truncated = decoded.length > limit
        const safeContent = redact(truncated ? decoded.slice(0, limit) : decoded, secrets)
        repoBytes += Buffer.byteLength(safeContent)
        files.push({
          path: candidate.path,
          category: candidate.category,
          size: candidate.size,
          truncated,
          content: safeContent,
        })
      } catch (err) {
        warnings.push(
          `Failed to read ${candidate.path}: ${redact(err instanceof Error ? err.message : String(err), secrets)}`,
        )
      }
    }

    const dependencies = deduplicateDependencies(allDependencies)

    results.push({
      fullName,
      defaultBranch,
      private: Boolean(repoMeta.private),
      description: repoMeta.description
        ? redact(repoMeta.description, secrets).slice(0, 300)
        : null,
      language: repoMeta.language ?? null,
      treeCount: treeResp.tree?.length ?? 0,
      files,
      dependencies,
      specs: buildRepoSpecs(fullName, files, dependencies),
      warnings,
    })
  }

  return results
}

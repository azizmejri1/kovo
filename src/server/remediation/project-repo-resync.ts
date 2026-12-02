/**
 * Single authoritative "re-sync one linked repo into a project" primitive (shallow `historyDepth: 1`
 * clone via `syncGithubRepos` + repo-derived spec upsert + stale-spec purge + `repo.resynced` event).
 *
 * Shared by the manual per-repo Re-sync RPC (`app/rpc/sources.ts`) and the automatic scan-start sync
 * (`./scan-start-repo-sync.ts`) so the clone / spec-invalidation logic never forks into two paths.
 */
import * as drizzle from 'drizzle-orm'
import * as tables from '../storage/schema.ts'
import type { Store } from '../store.ts'
import { projectReposDir, syncGithubRepos } from './github-repo-sync.ts'
import type { GithubSyncOptions } from './github-repo-sync.ts'

export type ProjectRepoResyncStore = Pick<Store, 'db' | 'directory' | 'event' | 'listProjectSpecs' | 'project' | 'upsertProjectSpecRaw'>

export interface ProjectRepoResyncOptions extends GithubSyncOptions {
  signal?: AbortSignal
  /**
   * HEAD SHA of the cached checkout before this sync. When set and `skipSpecsIfUnchanged` is true,
   * an unchanged HEAD skips repo-derived spec re-extraction (specs from that commit are already current).
   */
  previousCommitSha?: string | null
  skipSpecsIfUnchanged?: boolean
}

export interface ProjectRepoResyncResult {
  fullName: string
  defaultBranch: string
  commitSha: string | null
  filesCount: number
  dependenciesCount: number
  specsImported: number
  /** True when HEAD was unchanged and spec re-extraction was skipped. */
  specsUnchanged: boolean
  warnings: string[]
}

/** `git rev-parse --short` lengths can differ between reads; treat a prefix match as the same commit. */
function sameCommitSha(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false
  const x = a.trim().toLowerCase()
  const y = b.trim().toLowerCase()
  if (x.length < 7 || y.length < 7) return x === y
  return x.startsWith(y) || y.startsWith(x)
}

/** Delete `<fullName>:*` repo-derived specs for a project, keeping `keepNames`. Returns the removed count. */
export function purgeRepoDerivedSpecs(
  db: Pick<Store, 'db' | 'listProjectSpecs'>,
  projectId: string,
  fullName: string,
  keepNames?: ReadonlySet<string>,
): number {
  const prefix = `${fullName}:`
  let removed = 0
  for (const spec of db.listProjectSpecs(projectId)) {
    if (!spec.name.startsWith(prefix)) continue
    if (keepNames && keepNames.has(spec.name)) continue
    db.db
      .delete(tables.projectSpecs)
      .where(drizzle.and(
        drizzle.eq(tables.projectSpecs.projectId, projectId),
        drizzle.eq(tables.projectSpecs.id, spec.id),
      ))
      .run()
    removed += 1
  }
  return removed
}

export async function resyncProjectRepo(
  db: ProjectRepoResyncStore,
  projectId: string,
  repoSlug: string,
  options: ProjectRepoResyncOptions = {},
): Promise<ProjectRepoResyncResult> {
  db.project(projectId)
  const { signal, previousCommitSha, skipSpecsIfUnchanged, ...syncOptions } = options
  const synced = await syncGithubRepos([repoSlug], signal, {
    dataDir: db.directory,
    cloneDir: projectReposDir(db.directory, projectId),
    historyDepth: 1,
    ...syncOptions,
  })
  const repo = synced[0]
  if (!repo) {
    throw new Error(`Repository "${repoSlug}" could not be synced.`)
  }
  const specsUnchanged = Boolean(skipSpecsIfUnchanged) && sameCommitSha(previousCommitSha, repo.commitSha)
  let specsImported = 0
  let staleSpecsRemoved = 0
  if (!specsUnchanged) {
    const importedNames = new Set<string>()
    for (const spec of repo.specs) {
      db.upsertProjectSpecRaw(projectId, { name: spec.name, kind: spec.kind, content: spec.content })
      importedNames.add(spec.name)
      specsImported += 1
    }
    staleSpecsRemoved = purgeRepoDerivedSpecs(db, projectId, repo.fullName, importedNames)
  }
  db.event(null, 'repo.resynced', `Re-synced repository ${repo.fullName}.`, {
    projectId,
    repoSlug: repo.fullName,
    commitSha: repo.commitSha ?? null,
    specsImported,
    staleSpecsRemoved,
    specsUnchanged,
    dependenciesExtracted: repo.dependencies.length,
  })
  return {
    fullName: repo.fullName,
    defaultBranch: repo.defaultBranch,
    commitSha: repo.commitSha ?? null,
    filesCount: repo.files.length,
    dependenciesCount: repo.dependencies.length,
    specsImported,
    specsUnchanged,
    warnings: repo.warnings,
  }
}

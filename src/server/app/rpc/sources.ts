/**
 * RPC handlers for project sources: mounted GitHub repos (list / unlink / re-sync) and spec editing
 * (`src/actions-sources.ts`). Repo-derived specs are named `<owner>/<repo>:<path>` and purged on unlink.
 */
import * as drizzle from 'drizzle-orm'
import { and, eq, ne } from 'drizzle-orm'
import { assetOriginForEnvironment } from '../../../domain.ts'
import { redact } from '../../redact.ts'
import {
  listProjectMountedRepos,
  projectReposDir,
  syncGithubRepos,
  unlinkProjectMountedRepo,
  unlinkProjectMountedRepoLocked,
} from '../../remediation/github-repo-sync.ts'
import type { GithubSyncOptions, UnlinkMountedRepoResult } from '../../remediation/github-repo-sync.ts'
import * as tables from '../../storage/schema.ts'
import type { Store } from '../../store.ts'
import type { ActionContext } from '../action-context.ts'

export { actionContext } from '../action-context.ts'
export { readProjectSpec } from './projects.ts'

interface UpdateProjectSpecInput {
  requestId: string
  projectId: string
  specId: string
  name: string
  kind: 'openapi' | 'graphql' | 'routes' | 'notes'
  origin?: string | null
  content: string
}

function purgeRepoDerivedSpecs(
  db: Store,
  projectId: string,
  fullName: string,
  drizzle: typeof import('drizzle-orm'),
  tables: typeof import('../../storage/schema.ts'),
  keepNames?: ReadonlySet<string>,
): number {
  const prefix = `${fullName}:`
  const specs = db.listProjectSpecs(projectId)
  let removed = 0
  for (const spec of specs) {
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

/**
 * Unlink a mounted repo and purge its repo-derived specs, emitting `repo.unlinked` when anything changed.
 * `unlinked` carries the outcome of an already-performed, lock-serialized unlink (the async RPC path);
 * omitted, this performs the synchronous unlocked unlink, which fails busy while a sync holds the lock.
 */
export function unlinkProjectRepoInStore(
  db: Store,
  projectId: string,
  repoSlug: string,
  unlinked?: UnlinkMountedRepoResult,
) {
  let result = unlinked
  if (!result) {
    db.project(projectId)
    result = unlinkProjectMountedRepo(db.directory, projectId, repoSlug)
  }
  const removedSpecsCount = purgeRepoDerivedSpecs(db, projectId, result.fullName, drizzle, tables)
  if (result.unlinked || removedSpecsCount > 0) {
    db.event(null, 'repo.unlinked', `Unlinked repository ${result.fullName}.`, {
      projectId,
      repoSlug: result.fullName,
      removedSpecsCount,
    })
  }
  return result
}

export async function resyncProjectRepoInStore(
  db: Store,
  projectId: string,
  repoSlug: string,
  options: GithubSyncOptions = {},
) {
  db.project(projectId)
  const synced = await syncGithubRepos([repoSlug], undefined, {
    dataDir: db.directory,
    cloneDir: projectReposDir(db.directory, projectId),
    historyDepth: 1,
    ...options,
  })
  const repo = synced[0]
  if (!repo) {
    throw new Error(`Repository "${repoSlug}" could not be synced.`)
  }
  let specsImported = 0
  const importedNames = new Set<string>()
  for (const spec of repo.specs) {
    db.upsertProjectSpecRaw(projectId, {
      name: spec.name,
      kind: spec.kind,
      content: spec.content,
    })
    importedNames.add(spec.name)
    specsImported += 1
  }
  const staleSpecsRemoved = purgeRepoDerivedSpecs(db, projectId, repo.fullName, drizzle, tables, importedNames)
  db.event(null, 'repo.resynced', `Re-synced repository ${repo.fullName}.`, {
    projectId,
    repoSlug: repo.fullName,
    specsImported,
    staleSpecsRemoved,
    dependenciesExtracted: repo.dependencies.length,
  })
  return {
    fullName: repo.fullName,
    defaultBranch: repo.defaultBranch,
    commitSha: repo.commitSha ?? null,
    filesCount: repo.files.length,
    dependenciesCount: repo.dependencies.length,
    specsImported,
    warnings: repo.warnings,
  }
}

export function updateProjectSpecInStore(
  db: Store,
  input: UpdateProjectSpecInput,
) {
  return db.operate(input, () => {
    const project = db.project(input.projectId)
    const existing = db.getProjectSpec(project.id, input.specId)
    const rawOrigin = input.origin?.trim() ?? ''
    const normalizedOrigin = rawOrigin
      ? assetOriginForEnvironment(project.environment).parse(rawOrigin)
      : null
    const cleanName = redact(input.name.trim())
    if (!cleanName) {
      throw new Error('Spec name is required.')
    }
    const cleanContent = redact(input.content)

    const collision = db.db
      .select({ id: tables.projectSpecs.id })
      .from(tables.projectSpecs)
      .where(and(
        eq(tables.projectSpecs.projectId, project.id),
        eq(tables.projectSpecs.name, cleanName),
        ne(tables.projectSpecs.id, existing.id),
      ))
      .get()
    if (collision) {
      throw new Error(`Another spec named "${cleanName}" already exists in this project.`)
    }

    const updated = db.db
      .update(tables.projectSpecs)
      .set({
        name: cleanName,
        kind: input.kind,
        origin: normalizedOrigin,
        content: cleanContent,
      })
      .where(and(
        eq(tables.projectSpecs.id, existing.id),
        eq(tables.projectSpecs.projectId, project.id),
      ))
      .returning()
      .get()
    if (!updated) {
      throw new Error('Project spec not found.')
    }

    db.event(null, 'spec.updated', `Updated project spec ${updated.name}.`, {
      projectId: project.id,
      specId: updated.id,
      kind: updated.kind,
    })

    return {
      id: updated.id,
      projectId: updated.projectId,
      name: updated.name,
      kind: updated.kind,
      origin: updated.origin,
      bytes: Buffer.byteLength(updated.content, 'utf8'),
      createdAt: updated.createdAt,
    }
  })
}

export async function listProjectRepos({ store }: ActionContext, data: { projectId: string }) {
  const db = store()
  db.project(data.projectId)
  return listProjectMountedRepos(db.directory, data.projectId)
}

export async function unlinkProjectRepo({ store }: ActionContext, data: { projectId: string; repoSlug: string }) {
  const db = store()
  db.project(data.projectId)
  const result = await unlinkProjectMountedRepoLocked(db.directory, data.projectId, data.repoSlug)
  return unlinkProjectRepoInStore(db, data.projectId, data.repoSlug, result)
}

export async function resyncProjectRepo({ store }: ActionContext, data: { projectId: string; repoSlug: string }) {
  return resyncProjectRepoInStore(store(), data.projectId, data.repoSlug)
}

export async function updateProjectSpec({ store }: ActionContext, data: UpdateProjectSpecInput) {
  return updateProjectSpecInStore(store(), data)
}

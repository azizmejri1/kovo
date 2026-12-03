/** RPC handlers for the GitHub connector: auth status, device flow, PAT, repo listing + sync (`src/actions.ts`). */
import { recordGithubConnectedTelemetry, recordReposConnectedTelemetry } from '../../orchestration/telemetry/telemetry-hooks.ts'
import type { ActionContext } from '../action-context.ts'

function getGithubStatus({ store, vcs }: ActionContext) {
  return vcs.authStatus(store().directory)
}

async function startDeviceFlow({ store, vcs }: ActionContext, data: { clientId?: string } | undefined) {
  const db = store()
  return vcs.startDeviceFlow({
    dataDir: db.directory,
    ...(data?.clientId ? { clientId: data.clientId } : {}),
  })
}

async function pollDeviceFlow({ store, vcs }: ActionContext, data: { flowId: string }) {
  const db = store()
  const result = await vcs.pollDeviceFlow(data.flowId, { dataDir: db.directory })
  if (result.status === 'authorized') recordGithubConnectedTelemetry(db)
  return result
}

function cancelDeviceFlow({ vcs }: ActionContext, data: { flowId: string }) {
  return vcs.cancelDeviceFlow(data.flowId)
}

async function saveGithubToken({ store, vcs }: ActionContext, data: { token: string }) {
  const db = store()
  vcs.saveToken(db.directory, data.token)
  try {
    const listed = await vcs.listRepos({ dataDir: db.directory })
    recordGithubConnectedTelemetry(db)
    return {
      status: vcs.authStatus(db.directory),
      repos: listed.repos,
      defaultSelected: vcs.defaultSelectedRepoNames(listed.repos),
      truncated: listed.truncated,
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to verify GitHub token.'
    if (msg.includes('HTTP 401')) {
      vcs.clearToken(db.directory)
    }
    throw new Error(msg)
  }
}

function clearGithubToken({ store, vcs }: ActionContext) {
  const db = store()
  const res = vcs.clearToken(db.directory)
  return {
    cleared: res.cleared,
    status: vcs.authStatus(db.directory),
  }
}

async function listGithubRepositories({ store, vcs }: ActionContext) {
  const db = store()
  const status = vcs.authStatus(db.directory)
  if (!status.configured) {
    return { status, repos: [], defaultSelected: [], truncated: false }
  }
  const listed = await vcs.listRepos({ dataDir: db.directory })
  return {
    status: vcs.authStatus(db.directory),
    repos: listed.repos,
    defaultSelected: vcs.defaultSelectedRepoNames(listed.repos),
    truncated: listed.truncated,
  }
}

async function syncGithubRepositories({ store, vcs }: ActionContext, data: { projectId: string; repos: string[] }) {
  const db = store()
  db.project(data.projectId)
  const synced = await vcs.syncRepos(data.repos, undefined, {
    dataDir: db.directory,
    cloneDir: vcs.reposDir(db.directory, data.projectId),
  })
  if (synced.length > 0) recordReposConnectedTelemetry(db, synced.length)
  let specsImported = 0
  let dependenciesExtracted = 0
  const warnings: string[] = []
  for (const repo of synced) {
    dependenciesExtracted += repo.dependencies.length
    warnings.push(...repo.warnings)
    for (const spec of repo.specs) {
      db.upsertProjectSpecRaw(data.projectId, {
        name: spec.name,
        kind: spec.kind,
        content: spec.content,
      })
      specsImported += 1
    }
  }
  return {
    repos: synced.map(r => ({
      fullName: r.fullName,
      defaultBranch: r.defaultBranch,
      filesCount: r.files.length,
      dependenciesCount: r.dependencies.length,
      specsCount: r.specs.length,
    })),
    specsImported,
    dependenciesExtracted,
    warnings,
  }
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const githubRpc = Object.freeze({
  getGithubStatus,
  startDeviceFlow,
  pollDeviceFlow,
  cancelDeviceFlow,
  saveGithubToken,
  clearGithubToken,
  listGithubRepositories,
  syncGithubRepositories,
})

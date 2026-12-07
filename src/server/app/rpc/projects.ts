/** RPC handlers for workspace/project settings, scope assets, imports, and specs (`src/actions.ts`). */
import type { z } from 'zod'
import { assetOriginForEnvironment, isLocalLabEnvEnabled } from '../../../domain.ts'
import type { importProjectSpec } from '../../../domain.ts'
import { listProjectPersonas } from '../../boundary/custody/vault.ts'
import { stratifiedPersonaSlots } from '../../persona-privilege.ts'
import { listModelProfiles, modelReady } from '../../runtime/llm/model-settings.ts'
import { deleteProjectWithActiveGuard } from '../../store.ts'
import type { Store } from '../../store.ts'
import type { ActionContext } from '../action-context.ts'

type ProjectsRepo = Store['projectsRepo']

function workspaceData({ store, vcs }: ActionContext) {
  const db = store()
  const githubPatStatus = vcs.authStatus(db.directory)
  const summary = db.workspaceSummary()

  const profiles = listModelProfiles(db)
  const hasModel = modelReady(db)
  const enabledProfiles = profiles.filter(p => p.enabled)
  const poolHealth: 'healthy' | 'degraded' | 'unconfigured' = !hasModel
    ? 'unconfigured'
    : enabledProfiles.length > 0 && enabledProfiles.every(p => p.healthState === 'closed')
      ? 'healthy'
      : 'degraded'

  return {
    ...summary,
    hasModel,
    poolHealth,
    hasGithubPat: githubPatStatus.configured,
    githubPatStatus,
  }
}

function projectData({ store, vcs }: ActionContext, data: { projectId: string }) {
  const db = store()
  const githubPatStatus = vcs.authStatus(db.directory)
  return {
    ...db.projectDetail(data.projectId),
    hasModel: modelReady(db),
    hasGithubPat: githubPatStatus.configured,
    githubPatStatus,
    localLabEnvEnabled: isLocalLabEnvEnabled(),
    // Owner A / Member A / Owner B readiness from the crawler's own selector (non-secret metadata only).
    personaSlots: stratifiedPersonaSlots(listProjectPersonas(db, data.projectId)),
  }
}

function updateWorkspace({ store }: ActionContext, data: Parameters<ProjectsRepo['updateWorkspaceName']>[0]) {
  return store().projectsRepo.updateWorkspaceName(data)
}

function createProject({ store }: ActionContext, data: Parameters<Store['createProject']>[0]) {
  return store().createProject(data)
}

function updateProject({ store }: ActionContext, data: Parameters<ProjectsRepo['updateProject']>[0]) {
  return store().projectsRepo.updateProject(data)
}

function removeProject(
  { store, execution }: ActionContext,
  data: { projectId: string; stopActive?: boolean },
) {
  const exec = execution()
  return deleteProjectWithActiveGuard(store(), exec, exec.labRunner, data)
}

function addProjectAsset({ store }: ActionContext, data: Parameters<Store['addProjectAsset']>[0]) {
  return store().addProjectAsset(data)
}

function updateProjectAsset({ store }: ActionContext, data: Parameters<ProjectsRepo['updateProjectAsset']>[0]) {
  return store().projectsRepo.updateProjectAsset(data)
}

function clearProjectAssetAccessPolicy(
  { store }: ActionContext,
  data: Parameters<ProjectsRepo['clearProjectAssetAccessPolicy']>[0],
) {
  return store().projectsRepo.clearProjectAssetAccessPolicy(data)
}

function removeProjectAsset({ store }: ActionContext, data: Parameters<ProjectsRepo['deleteProjectAsset']>[0]) {
  return store().projectsRepo.deleteProjectAsset(data)
}

function updateProjectAssetScope({ store }: ActionContext, data: Parameters<Store['updateProjectAssetScope']>[0]) {
  return store().updateProjectAssetScope(data)
}

function bulkUpdateProjectAssetScope(
  { store }: ActionContext,
  data: Parameters<ProjectsRepo['bulkUpdateProjectAssetScope']>[0],
) {
  return store().projectsRepo.bulkUpdateProjectAssetScope(data)
}

function bulkRemoveProjectAssets(
  { store }: ActionContext,
  data: Parameters<ProjectsRepo['bulkRemoveProjectAssets']>[0],
) {
  return store().projectsRepo.bulkRemoveProjectAssets(data)
}

function importProjectDns({ store }: ActionContext, data: Parameters<Store['importProjectDns']>[0]) {
  return store().importProjectDns(data)
}

function importProjectAccessPolicy(
  { store }: ActionContext,
  data: Parameters<Store['importProjectAccessPolicy']>[0],
) {
  return store().importProjectAccessPolicy(data)
}

function importSpec({ store }: ActionContext, data: z.output<typeof importProjectSpec>) {
  const db = store()
  if (data.origin) {
    const project = db.project(data.projectId)
    const origin = assetOriginForEnvironment(project.environment).parse(data.origin)
    return db.importProjectSpec({ ...data, origin })
  }
  return db.importProjectSpec(data)
}

export function readProjectSpec({ store }: ActionContext, data: { projectId: string; specId: string }) {
  return store().getProjectSpec(data.projectId, data.specId)
}

function removeProjectSpec({ store }: ActionContext, data: Parameters<Store['deleteProjectSpec']>[0]) {
  return store().deleteProjectSpec(data)
}

function updateProjectLabConfig({ store }: ActionContext, data: Parameters<Store['updateProjectLabConfig']>[0]) {
  return store().updateProjectLabConfig(data)
}

function updateProjectSandboxAllowlist(
  { store }: ActionContext,
  data: Parameters<Store['updateProjectSandboxWriteAllowlist']>[0],
) {
  return store().updateProjectSandboxWriteAllowlist(data)
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const projectsRpc = Object.freeze({
  workspaceData,
  projectData,
  updateWorkspace,
  createProject,
  updateProject,
  removeProject,
  addProjectAsset,
  updateProjectAsset,
  clearProjectAssetAccessPolicy,
  removeProjectAsset,
  updateProjectAssetScope,
  bulkUpdateProjectAssetScope,
  bulkRemoveProjectAssets,
  importProjectDns,
  importProjectAccessPolicy,
  importSpec,
  readProjectSpec,
  removeProjectSpec,
  updateProjectLabConfig,
  updateProjectSandboxAllowlist,
})

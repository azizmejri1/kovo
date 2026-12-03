/**
 * TanStack Start server functions (thin RPC shims). Each export keeps its name, HTTP method, and
 * client-safe `.validator(...)` schema here; every `.handler(...)` delegates to the app-layer RPC module
 * in `src/server/app/rpc/**` with the default `ActionContext`. Handler-only imports are stripped from
 * the client bundle by the TanStack Start compiler.
 */
import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { importAccessPolicy } from './access-policy.ts'
import {
  approvedEndpointPatternSchema,
  createPersona,
  deletePersona,
  id,
  importDnsInventory,
  importProjectSpec,
  labConfigSchema,
  maxProjectSeeds,
  newProject,
  newRun,
  projectAsset,
  providerSettings,
  runCommand,
  shortText,
  updatePersona as updatePersonaSchema,
} from './domain.ts'
import { actionContext } from './server/app/action-context.ts'
import { githubRpc } from './server/app/rpc/github.ts'
import { labRpc } from './server/app/rpc/lab.ts'
import { modelsRpc } from './server/app/rpc/models.ts'
import { personasRpc } from './server/app/rpc/personas.ts'
import { projectsRpc } from './server/app/rpc/projects.ts'
import { reportsRpc } from './server/app/rpc/reports.ts'
import { runProjectionRpc } from './server/app/rpc/run-projection.ts'
import { runsRpc } from './server/app/rpc/runs.ts'
import { peekKovoUpdateStatus } from './server/app/update-check.ts'

// `updateStatus` is a non-blocking peek at the cached GitHub release check (null while the cache is
// cold; a background refresh is kicked off), so the shell's root loader never waits on the network.
export const workspaceData = createServerFn({ method: 'GET' })
  .handler(() => ({ ...projectsRpc.workspaceData(actionContext()), updateStatus: peekKovoUpdateStatus() }))

// --- Model Profiles (Multi-Profile Failover Pool) ---

export const modelData = createServerFn({ method: 'GET' }).handler(() => modelsRpc.modelData())

export const listModels = createServerFn({ method: 'GET' }).handler(() => modelsRpc.listModels())

export const testModel = createServerFn({ method: 'POST' }).validator(providerSettings)
  .handler(({ data }) => modelsRpc.testModel(actionContext(), data))

export const saveModel = createServerFn({ method: 'POST' }).validator(providerSettings)
  .handler(({ data }) => modelsRpc.saveModel(actionContext(), data))

export const toggleModelProfile = createServerFn({ method: 'POST' })
  .validator(z.object({ profileId: id, enabled: z.boolean() }))
  .handler(({ data }) => modelsRpc.toggleModelProfile(actionContext(), data))

export const removeModelProfile = createServerFn({ method: 'POST' })
  .validator(z.object({ profileId: id }))
  .handler(({ data }) => modelsRpc.removeModelProfile(data))

/** Ranked failover order (index 0 = Primary): every pool profile exactly once. */
const modelProfileOrder = z.object({
  order: z.array(id).min(1).max(100)
    .refine(ids => new Set(ids).size === ids.length, 'Each model profile may appear only once in the failover order.'),
})

export const setModelProfilePriorities = createServerFn({ method: 'POST' })
  .validator(modelProfileOrder)
  .handler(({ data }) => modelsRpc.setModelProfilePriorities(actionContext(), data))

// --- Projects, Assets, Specs, GitHub Sync & Personas ---

export const projectData = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id }))
  .handler(({ data }) => projectsRpc.projectData(actionContext(), data))

export const updateWorkspaceAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    workspaceId: id.optional(),
    name: shortText,
  }))
  .handler(({ data }) => projectsRpc.updateWorkspace(actionContext(), data))

export const createProject = createServerFn({ method: 'POST' }).validator(newProject)
  .handler(({ data }) => projectsRpc.createProject(actionContext(), data))

export const updateProjectAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    name: shortText.optional(),
    environment: z.enum(['public', 'local-lab']).optional(),
    seeds: z.array(z.string().trim().min(1).max(253)).min(1).max(maxProjectSeeds).optional(),
  }))
  .handler(({ data }) => projectsRpc.updateProject(actionContext(), data))

export const removeProject = createServerFn({ method: 'POST' })
  .validator(z.object({
    projectId: id,
    stopActive: z.boolean().optional(),
  }))
  .handler(({ data }) => projectsRpc.removeProject(actionContext(), data))

export const addProjectAsset = createServerFn({ method: 'POST' }).validator(projectAsset)
  .handler(({ data }) => projectsRpc.addProjectAsset(actionContext(), data))

export const updateProjectAssetAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetId: id,
    origin: z.string().trim().min(1).max(253).optional(),
    source: shortText.optional(),
    thirdParty: z.boolean().optional(),
  }))
  .handler(({ data }) => projectsRpc.updateProjectAsset(actionContext(), data))

export const clearProjectAssetAccessPolicyAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetId: id,
  }))
  .handler(({ data }) => projectsRpc.clearProjectAssetAccessPolicy(actionContext(), data))

export const removeProjectAsset = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetId: id,
  }))
  .handler(({ data }) => projectsRpc.removeProjectAsset(actionContext(), data))

export const updateProjectAssetScope = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetId: id,
    includeSubdomains: z.boolean().optional(),
    approveInDefaultScope: z.boolean().optional(),
  }))
  .handler(({ data }) => projectsRpc.updateProjectAssetScope(actionContext(), data))

export const bulkUpdateProjectAssetScopeAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetIds: z.array(id).min(1).max(2000),
    includeSubdomains: z.boolean().optional(),
    approveInDefaultScope: z.boolean().optional(),
  }))
  .handler(({ data }) => projectsRpc.bulkUpdateProjectAssetScope(actionContext(), data))

export const bulkRemoveProjectAssetsAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetIds: z.array(id).min(1).max(2000),
  }))
  .handler(({ data }) => projectsRpc.bulkRemoveProjectAssets(actionContext(), data))

export const importProjectDns = createServerFn({ method: 'POST' }).validator(importDnsInventory)
  .handler(({ data }) => projectsRpc.importProjectDns(actionContext(), data))

export const importProjectAccessPolicy = createServerFn({ method: 'POST' }).validator(importAccessPolicy)
  .handler(({ data }) => projectsRpc.importProjectAccessPolicy(actionContext(), data))

export const importSpec = createServerFn({ method: 'POST' }).validator(importProjectSpec)
  .handler(({ data }) => projectsRpc.importSpec(actionContext(), data))

export const readProjectSpec = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id, specId: id }))
  .handler(({ data }) => projectsRpc.readProjectSpec(actionContext(), data))

export const removeProjectSpec = createServerFn({ method: 'POST' })
  .validator(z.object({ requestId: id, projectId: id, specId: id }))
  .handler(({ data }) => projectsRpc.removeProjectSpec(actionContext(), data))

export const getGithubStatus = createServerFn({ method: 'GET' })
  .handler(() => githubRpc.getGithubStatus(actionContext()))

export const startGithubDeviceFlowAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    clientId: z.string().trim().min(6, 'Enter a valid GitHub App Client ID.').max(128).optional(),
  }).optional())
  .handler(({ data }) => githubRpc.startDeviceFlow(actionContext(), data))

export const pollGithubDeviceFlowAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    flowId: z.string().trim().min(1).max(128),
  }))
  .handler(({ data }) => githubRpc.pollDeviceFlow(actionContext(), data))

export const cancelGithubDeviceFlowAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    flowId: z.string().trim().min(1).max(128),
  }))
  .handler(({ data }) => githubRpc.cancelDeviceFlow(actionContext(), data))

export const saveGithubToken = createServerFn({ method: 'POST' })
  .validator(z.object({
    token: z.string().trim().min(10, 'Enter a valid GitHub personal access token.').max(512),
  }))
  .handler(({ data }) => githubRpc.saveGithubToken(actionContext(), data))

export const clearGithubToken = createServerFn({ method: 'POST' })
  .handler(() => githubRpc.clearGithubToken(actionContext()))

export const listGithubRepositories = createServerFn({ method: 'GET' })
  .handler(() => githubRpc.listGithubRepositories(actionContext()))

export const syncGithubRepositories = createServerFn({ method: 'POST' })
  .validator(z.object({
    projectId: id,
    repos: z.array(z.string().trim().regex(/^[a-zA-Z0-9_.-]{1,100}\/[a-zA-Z0-9_.-]{1,100}$/)).min(1).max(20),
  }))
  .handler(({ data }) => githubRpc.syncGithubRepositories(actionContext(), data))

export const listPersonas = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id }))
  .handler(({ data }) => personasRpc.listPersonas(actionContext(), data))

export const registerPersona = createServerFn({ method: 'POST' }).validator(createPersona)
  .handler(({ data }) => personasRpc.registerPersona(actionContext(), data))

export const updatePersona = createServerFn({ method: 'POST' }).validator(updatePersonaSchema)
  .handler(({ data }) => personasRpc.updatePersona(actionContext(), data))

export const removePersona = createServerFn({ method: 'POST' }).validator(deletePersona)
  .handler(({ data }) => personasRpc.removePersona(actionContext(), data))

export const testPersonaAuthAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    projectId: id,
    personaId: id,
    origin: z.string().trim().min(1).max(253).optional(),
    path: z.string().trim().startsWith('/').max(256).optional(),
  }))
  .handler(({ data }) => personasRpc.checkPersonaAuth(actionContext(), data))

export const readWorkerSessionAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, workerId: id }))
  .handler(({ data }) => runsRpc.readRunWorkerSession(actionContext(), data))

// --- Runs, Commands, Exchanges, Artifacts & Reports ---

export const runData = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => runProjectionRpc.runData(actionContext(), data))

export const readRunEventsPage = createServerFn({ method: 'GET' })
  .validator(z.object({
    runId: id,
    beforeId: z.number().int().positive().optional(),
    afterId: z.number().int().nonnegative().optional(),
    limit: z.number().int().min(1).max(1000).optional(),
  }))
  .handler(({ data }) => runProjectionRpc.readRunEventsPage(actionContext(), data))

export const readRunDetailSlice = createServerFn({ method: 'GET' })
  .validator(z.object({
    runId: id,
    section: z.enum(['exchanges', 'messages', 'facts', 'evidence', 'endpoints', 'boardMessages']),
    offset: z.number().int().min(0).default(0),
    limit: z.number().int().min(1).max(1000).default(200),
  }))
  .handler(({ data }) => runProjectionRpc.readRunDetailSlice(actionContext(), data))

// Run workspace shell: the run switcher (every run in the workspace, newest first, with
// project names) and true totals for lists the run detail caps (exchanges, events).
export const runShellData = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => runProjectionRpc.runShellData(actionContext(), data))

export const createRun = createServerFn({ method: 'POST' }).validator(newRun)
  .handler(({ data }) => runsRpc.createRun(actionContext(), data))

export const removeRun = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    stopActive: z.boolean().optional(),
  }))
  .handler(({ data }) => runsRpc.removeRun(actionContext(), data))

export const commandRun = createServerFn({ method: 'POST' }).validator(runCommand)
  .handler(({ data }) => runsRpc.commandRun(actionContext(), data))

export const readArtifact = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, artifactId: id }))
  .handler(({ data }) => runsRpc.readArtifact(actionContext(), data))

export const readExchange = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, exchangeId: id }))
  .handler(({ data }) => runsRpc.readExchange(actionContext(), data))

export const searchRunExchanges = createServerFn({ method: 'GET' })
  .validator(z.object({
    runId: id,
    query: z.string().max(300),
    origin: z.string().max(256).optional(),
    limit: z.number().int().min(1).max(100).optional(),
  }))
  .handler(({ data }) => runsRpc.searchRunExchanges(actionContext(), data))

export const readGraphDigest = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, digestId: id }))
  .handler(({ data }) => runsRpc.readGraphDigest(actionContext(), data))

export const downloadReportMarkdown = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, reportId: id }))
  .handler(({ data }) => reportsRpc.downloadReportMarkdown(actionContext(), data))

export const exportSarifAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, reportId: id.optional() }))
  .handler(({ data }) => reportsRpc.exportSarif(actionContext(), data))

export const generatePatchAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    findingId: id,
    repo: z.string().trim().min(1).max(200).optional(),
  }))
  .handler(({ data }) => reportsRpc.generatePatch(actionContext(), data))

export const updateProjectLabConfigAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    labConfig: labConfigSchema.nullable(),
  }))
  .handler(({ data }) => projectsRpc.updateProjectLabConfig(actionContext(), data))

export const updateProjectSandboxAllowlistAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    sandboxWriteAllowlist: z.array(approvedEndpointPatternSchema).max(100),
  }))
  .handler(({ data }) => projectsRpc.updateProjectSandboxAllowlist(actionContext(), data))

export const startRunLabAction = createServerFn({ method: 'POST' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => labRpc.startRunLab(actionContext(), data))

export const stopRunLabAction = createServerFn({ method: 'POST' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => labRpc.stopRunLab(actionContext(), data))

export const checkRunLabHealthAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => labRpc.checkRunLabHealth(actionContext(), data))

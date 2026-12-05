/**
 * Tenant-scoped repository boundary behind `Store.forTenant(tenantId)`: strict tenant isolation on
 * every project, run, child-entity, and content-addressed blob read/write. Extracted from the
 * `store.ts` facade (each section builder stays small); the returned shape is `TenantScopedStore`.
 */
import { cancelOobDrainForRun } from '../core/ports/oob-drain.ts'
import { FindingsRepository } from './repos/findings.ts'
import { RunsRepository } from './repos/runs.ts'
import { ProjectsRepository } from './store-projects.ts'
import { projectDetailWithRollups, workspaceSummaryWithRollups } from './store-facade-rollups.ts'
import { TenantScopedSession, type DbSession } from './store-session.ts'

/** Projects (with per-run finding rollups on the summary/detail projections). */
function tenantProjects(
  session: TenantScopedSession,
  projectsRepo: ProjectsRepository,
  findingsRepo: FindingsRepository,
) {
  return {
    project: (...args: Parameters<ProjectsRepository['project']>) => projectsRepo.project(...args),
    listWorkspace: () => projectsRepo.listWorkspace(),
    workspaceSummary: (...args: Parameters<ProjectsRepository['workspaceSummary']>) =>
      workspaceSummaryWithRollups(projectsRepo, findingsRepo, ...args),
    projectDetail: (...args: Parameters<ProjectsRepository['projectDetail']>) =>
      projectDetailWithRollups(projectsRepo, findingsRepo, ...args),
    createProject: (...args: Parameters<ProjectsRepository['createProject']>) =>
      projectsRepo.createProject(...args),
    updateProject: (...args: Parameters<ProjectsRepository['updateProject']>) =>
      projectsRepo.updateProject(...args),
    deleteProject: (...args: Parameters<ProjectsRepository['deleteProject']>) =>
      projectsRepo.deleteProject(...args),
    listProjectSpecs: (...args: Parameters<ProjectsRepository['listProjectSpecs']>) =>
      projectsRepo.listProjectSpecs(...args),
    listProjectSpecsFull: (...args: Parameters<ProjectsRepository['listProjectSpecsFull']>) =>
      projectsRepo.listProjectSpecsFull(...args),
    getProjectSpec: (...args: Parameters<ProjectsRepository['getProjectSpec']>) =>
      projectsRepo.getProjectSpec(...args),
    importProjectSpec: (...args: Parameters<ProjectsRepository['importProjectSpec']>) =>
      projectsRepo.importProjectSpec(...args),
    upsertProjectSpecRaw: (...args: Parameters<ProjectsRepository['upsertProjectSpecRaw']>) =>
      projectsRepo.upsertProjectSpecRaw(...args),
    deleteProjectSpec: (...args: Parameters<ProjectsRepository['deleteProjectSpec']>) =>
      projectsRepo.deleteProjectSpec(...args),
    addProjectAsset: (...args: Parameters<ProjectsRepository['addProjectAsset']>) =>
      projectsRepo.addProjectAsset(...args),
    updateProjectAsset: (...args: Parameters<ProjectsRepository['updateProjectAsset']>) =>
      projectsRepo.updateProjectAsset(...args),
    updateProjectAssetScope: (...args: Parameters<ProjectsRepository['updateProjectAssetScope']>) =>
      projectsRepo.updateProjectAssetScope(...args),
    deleteProjectAsset: (...args: Parameters<ProjectsRepository['deleteProjectAsset']>) =>
      projectsRepo.deleteProjectAsset(...args),
    getProjectTenant: (...args: Parameters<ProjectsRepository['getProjectTenant']>) =>
      projectsRepo.getProjectTenant(...args),
    listProjectsForTenant: () => projectsRepo.listProjectsForTenant(session.tenantId),
  }
}

function tenantRuns(session: TenantScopedSession, runsRepo: RunsRepository) {
  return {
    run: (...args: Parameters<RunsRepository['run']>) => runsRepo.run(...args),
    runDetail: (...args: Parameters<RunsRepository['runDetail']>) => runsRepo.runDetail(...args),
    runShellSummary: (...args: Parameters<RunsRepository['runShellSummary']>) =>
      runsRepo.runShellSummary(...args),
    createRun: (...args: Parameters<RunsRepository['createRun']>) => runsRepo.createRun(...args),
    updateRun: (...args: Parameters<RunsRepository['updateRun']>) => runsRepo.updateRun(...args),
    deleteRun: (...args: Parameters<RunsRepository['deleteRun']>) => {
      cancelOobDrainForRun(args[0])
      return runsRepo.deleteRun(...args)
    },
    command: (...args: Parameters<RunsRepository['command']>) => runsRepo.command(...args),
    listRunsForTenant: () => runsRepo.listRunsForTenant(session.tenantId),
    getRunTenant: (...args: Parameters<RunsRepository['getRunTenant']>) =>
      runsRepo.getRunTenant(...args),
    assertRunTenantAccess: (runId: string, actor?: string) =>
      runsRepo.assertRunTenantAccess(runId, session.tenantId, actor),
    appendTenantAuditLog: (
      input: Omit<Parameters<RunsRepository['appendTenantAuditLog']>[0], 'tenantId'> & {
        tenantId?: string
      },
    ) => runsRepo.appendTenantAuditLog({ ...input, tenantId: input.tenantId ?? session.tenantId }),
    listTenantAuditLog: (options?: Parameters<RunsRepository['listTenantAuditLog']>[1]) =>
      runsRepo.listTenantAuditLog(session.tenantId, options),
    verifyTenantAuditLogChain: () => runsRepo.verifyTenantAuditLogChain(session.tenantId),
    workerList: (...args: Parameters<RunsRepository['workerList']>) => runsRepo.workerList(...args),
    worker: (...args: Parameters<RunsRepository['worker']>) => runsRepo.worker(...args),
    makeWorker: (...args: Parameters<RunsRepository['makeWorker']>) => runsRepo.makeWorker(...args),
    updateWorker: (...args: Parameters<RunsRepository['updateWorker']>) =>
      runsRepo.updateWorker(...args),
    listChainSteps: (...args: Parameters<RunsRepository['listChainSteps']>) =>
      runsRepo.listChainSteps(...args),
    addChainStep: (...args: Parameters<RunsRepository['addChainStep']>) =>
      runsRepo.addChainStep(...args),
    updateChainStep: (...args: Parameters<RunsRepository['updateChainStep']>) =>
      runsRepo.updateChainStep(...args),
    suggestCandidateHost: (...args: Parameters<RunsRepository['suggestCandidateHost']>) =>
      runsRepo.suggestCandidateHost(...args),
    admitDynamicOrigin: (...args: Parameters<RunsRepository['admitDynamicOrigin']>) =>
      runsRepo.admitDynamicOrigin(...args),
    boardMember: (...args: Parameters<RunsRepository['boardMember']>) =>
      runsRepo.boardMember(...args),
    listBoardMembers: (...args: Parameters<RunsRepository['listBoardMembers']>) =>
      runsRepo.listBoardMembers(...args),
    upsertBoardMember: (...args: Parameters<RunsRepository['upsertBoardMember']>) =>
      runsRepo.upsertBoardMember(...args),
    postBoardMessage: (...args: Parameters<RunsRepository['postBoardMessage']>) =>
      runsRepo.postBoardMessage(...args),
    listBoardMessages: (...args: Parameters<RunsRepository['listBoardMessages']>) =>
      runsRepo.listBoardMessages(...args),
    getApprovalRequest: (...args: Parameters<RunsRepository['getApprovalRequest']>) =>
      runsRepo.getApprovalRequest(...args),
    listApprovalRequests: (...args: Parameters<RunsRepository['listApprovalRequests']>) =>
      runsRepo.listApprovalRequests(...args),
    createApprovalRequest: (...args: Parameters<RunsRepository['createApprovalRequest']>) =>
      runsRepo.createApprovalRequest(...args),
    decideApproval: (...args: Parameters<RunsRepository['decideApproval']>) =>
      runsRepo.decideApproval(...args),
    grantApprovalLease: (...args: Parameters<RunsRepository['grantApprovalLease']>) =>
      runsRepo.grantApprovalLease(...args),
    listApprovalLeases: (...args: Parameters<RunsRepository['listApprovalLeases']>) =>
      runsRepo.listApprovalLeases(...args),
    leaseAuthorizes: (...args: Parameters<RunsRepository['leaseAuthorizes']>) =>
      runsRepo.leaseAuthorizes(...args),
    writeReport: (...args: Parameters<RunsRepository['writeReport']>) =>
      runsRepo.writeReport(...args),
    eventsAfter: (...args: Parameters<RunsRepository['eventsAfter']>) =>
      runsRepo.eventsAfter(...args),
    isRunActive: (...args: Parameters<RunsRepository['isRunActive']>) =>
      runsRepo.isRunActive(...args),
    hasExplicitEnvironmentMode: (
      ...args: Parameters<RunsRepository['hasExplicitEnvironmentMode']>
    ) => runsRepo.hasExplicitEnvironmentMode(...args),
  }
}

function tenantFindings(findingsRepo: FindingsRepository) {
  return {
    artifact: (...args: Parameters<FindingsRepository['artifact']>) =>
      findingsRepo.artifact(...args),
    addArtifact: (...args: Parameters<FindingsRepository['addArtifact']>) =>
      findingsRepo.addArtifact(...args),
    recordExchange: (...args: Parameters<FindingsRepository['recordExchange']>) =>
      findingsRepo.recordExchange(...args),
    getExchange: (...args: Parameters<FindingsRepository['getExchange']>) =>
      findingsRepo.getExchange(...args),
    searchExchanges: (...args: Parameters<FindingsRepository['searchExchanges']>) =>
      findingsRepo.searchExchanges(...args),
    pruneExchanges: (...args: Parameters<FindingsRepository['pruneExchanges']>) =>
      findingsRepo.pruneExchanges(...args),
    prune: (...args: Parameters<FindingsRepository['prune']>) => findingsRepo.prune(...args),
    addFact: (...args: Parameters<FindingsRepository['addFact']>) => findingsRepo.addFact(...args),
    listFacts: (...args: Parameters<FindingsRepository['listFacts']>) =>
      findingsRepo.listFacts(...args),
    createReplaySpec: (...args: Parameters<FindingsRepository['createReplaySpec']>) =>
      findingsRepo.createReplaySpec(...args),
    getReplaySpec: (...args: Parameters<FindingsRepository['getReplaySpec']>) =>
      findingsRepo.getReplaySpec(...args),
    listReplaySpecs: (...args: Parameters<FindingsRepository['listReplaySpecs']>) =>
      findingsRepo.listReplaySpecs(...args),
    upsertChainFinding: (...args: Parameters<FindingsRepository['upsertChainFinding']>) =>
      findingsRepo.upsertChainFinding(...args),
    upsertFindingRecord: (...args: Parameters<FindingsRepository['upsertFindingRecord']>) =>
      findingsRepo.upsertFindingRecord(...args),
    updateProposedFinding: (...args: Parameters<FindingsRepository['updateProposedFinding']>) =>
      findingsRepo.updateProposedFinding(...args),
    triageFinding: (...args: Parameters<FindingsRepository['triageFinding']>) =>
      findingsRepo.triageFinding(...args),
    queryFindings: (...args: Parameters<FindingsRepository['queryFindings']>) =>
      findingsRepo.queryFindings(...args),
    confirmedFindingCount: (...args: Parameters<FindingsRepository['confirmedFindingCount']>) =>
      findingsRepo.confirmedFindingCount(...args),
    enforceConfirmationEvidence: (
      ...args: Parameters<FindingsRepository['enforceConfirmationEvidence']>
    ) => findingsRepo.enforceConfirmationEvidence(...args),
    upsertCoverageEntry: (...args: Parameters<FindingsRepository['upsertCoverageEntry']>) =>
      findingsRepo.upsertCoverageEntry(...args),
    listCoverageEntries: (...args: Parameters<FindingsRepository['listCoverageEntries']>) =>
      findingsRepo.listCoverageEntries(...args),
    upsertEndpoint: (...args: Parameters<FindingsRepository['upsertEndpoint']>) =>
      findingsRepo.upsertEndpoint(...args),
    listEndpoints: (...args: Parameters<FindingsRepository['listEndpoints']>) =>
      findingsRepo.listEndpoints(...args),
    updateEndpointCoverage: (...args: Parameters<FindingsRepository['updateEndpointCoverage']>) =>
      findingsRepo.updateEndpointCoverage(...args),
    listPatchProposals: (...args: Parameters<FindingsRepository['listPatchProposals']>) =>
      findingsRepo.listPatchProposals(...args),
    getPatchProposal: (...args: Parameters<FindingsRepository['getPatchProposal']>) =>
      findingsRepo.getPatchProposal(...args),
    updatePatchProposalReview: (
      ...args: Parameters<FindingsRepository['updatePatchProposalReview']>
    ) => findingsRepo.updatePatchProposalReview(...args),
  }
}

/**
 * Return a tenant-scoped repository boundary enforcing strict tenant isolation. Single-tenant
 * CLI/desktop callers can keep using `Store` directly (defaulting to `'default'`).
 */
export function buildTenantScopedStore(base: DbSession, tenantId: string) {
  const session = new TenantScopedSession(base, tenantId)
  const projectsRepo = new ProjectsRepository(session)
  const findingsRepo = new FindingsRepository(session)
  const runsRepo = new RunsRepository(session, projectsRepo, findingsRepo)
  return {
    tenantId: session.tenantId,
    workspace: session.workspace,
    directory: session.directory,
    session: session as DbSession,
    projectsRepo,
    findingsRepo,
    runsRepo,
    flushNow: () => session.flushNow(),
    transaction: <T>(
      fn: () => T,
      options?: { behavior?: 'deferred' | 'immediate' | 'exclusive' },
    ) => session.transaction(fn, options),
    afterCommit: (fn: () => void) => session.afterCommit(fn),
    writeBlob: (
      content: string,
      secrets?: Parameters<DbSession['writeBlob']>[1],
      runId?: string,
      durable?: boolean,
    ) => session.writeBlob(content, secrets, runId, durable, session.tenantId),
    readBlob: (blobId: string, runId?: string) => session.readBlob(blobId, runId, session.tenantId),
    ...tenantProjects(session, projectsRepo, findingsRepo),
    ...tenantRuns(session, runsRepo),
    ...tenantFindings(findingsRepo),
  }
}

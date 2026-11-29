/** RPC handlers for approval decisions/leases, run labels, and re-run presets (`src/actions-run-controls.ts`). */
import { randomUUID } from 'node:crypto'
import type { approvalScopes } from '../../../domain.ts'
import type { ActionContext } from '../action-context.ts'

interface DecideApprovalInput {
  requestId?: string
  runId: string
  approvalId: string
  decision: 'approved' | 'denied'
  scope?: (typeof approvalScopes)[number]
  expiresInMs?: number
  maxUses?: number
  crossPersona?: boolean
}

function decideApproval({ runs, execution }: ActionContext, data: DecideApprovalInput) {
  const result = runs().command({
    requestId: data.requestId ?? randomUUID(),
    runId: data.runId,
    action: 'decide_approval',
    approvalId: data.approvalId,
    decision: data.decision,
    ...(data.scope ? { scope: data.scope } : {}),
    ...(data.expiresInMs !== undefined ? { expiresInMs: data.expiresInMs } : {}),
    ...(data.maxUses !== undefined ? { maxUses: data.maxUses } : {}),
    ...(data.crossPersona !== undefined ? { crossPersona: data.crossPersona } : {}),
  })
  execution().wake()
  return result
}

function previewApprovalBlastRadius(
  { runs }: ActionContext,
  data: { runId: string; approvalId: string; crossPersona?: boolean },
) {
  return runs().previewApprovalBlastRadius(data.runId, data.approvalId, {
    crossPersona: data.crossPersona,
  })
}

function revokeApprovalLease({ runs, execution }: ActionContext, data: { requestId?: string; runId: string; leaseId: string }) {
  const result = runs().command({
    requestId: data.requestId ?? randomUUID(),
    runId: data.runId,
    action: 'revoke_approval_lease',
    leaseId: data.leaseId,
  })
  execution().wake()
  return result
}

interface RemoveApprovedPatternInput {
  requestId?: string
  runId: string
  origin: string
  method: string
  pathPattern: string
  scopeRevision?: number
}

function removeApprovedPattern({ runs, execution }: ActionContext, data: RemoveApprovedPatternInput) {
  const result = runs().command({
    requestId: data.requestId ?? randomUUID(),
    runId: data.runId,
    action: 'remove_approved_pattern',
    origin: data.origin,
    method: data.method,
    pathPattern: data.pathPattern,
    scopeRevision: data.scopeRevision,
  })
  execution().wake()
  return result
}

function renameRun({ runs }: ActionContext, data: { requestId?: string; runId: string; label: string | null }) {
  return runs().command({
    requestId: data.requestId ?? randomUUID(),
    runId: data.runId,
    action: 'rename_run',
    label: data.label,
  })
}

function listProjectRunLabels({ runs }: ActionContext, data: { projectId: string }) {
  return runs().listProjectRunLabels(data.projectId)
}

function getRunRerunPreset({ runs }: ActionContext, data: { runId: string }) {
  const run = runs().run(data.runId)
  return {
    projectId: run.projectId,
    goal: run.goal,
    sourceMode: (run.sourceMode === 'prepared' ? 'public' : run.sourceMode) as 'public',
    capabilityTier: run.capabilityTier,
    approvalPolicy: run.approvalPolicy,
    approvedPersonaIds: run.capabilityTier >= 2 ? run.approvedPersonaIds : [],
    budgetUsd: run.budgetUsd,
    budgetRequests: run.budgetRequests,
    maxRpsPerOrigin: run.maxRpsPerOrigin,
  }
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const runControlsRpc = Object.freeze({
  decideApproval,
  previewApprovalBlastRadius,
  revokeApprovalLease,
  removeApprovedPattern,
  renameRun,
  listProjectRunLabels,
  getRunRerunPreset,
})

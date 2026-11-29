/** RPC handlers for operator finding triage and patch proposal review (`src/actions-triage.ts`). */
import type { FindingsRepository } from '../../storage/repos/findings.ts'
import type { ActionContext } from '../action-context.ts'

type TriageUpdate = Parameters<FindingsRepository['triageFinding']>[1]
type PatchReviewUpdate = Parameters<FindingsRepository['updatePatchProposalReview']>[1]

function triageFinding(
  { findings }: ActionContext,
  data: {
    runId: string
    findingId: string
    status?: TriageUpdate['status']
    severityOverride?: TriageUpdate['severityOverride']
    notes?: string
  },
) {
  return findings().triageFinding(
    data.findingId,
    {
      ...(data.status !== undefined ? { status: data.status } : {}),
      ...(data.severityOverride !== undefined ? { severityOverride: data.severityOverride } : {}),
      ...(data.notes !== undefined ? { notes: data.notes } : {}),
    },
    { runId: data.runId },
  )
}

function reviewPatchProposal(
  { findings }: ActionContext,
  data: { runId: string; proposalId: string; status: PatchReviewUpdate['status']; reviewNotes?: string },
) {
  return findings().updatePatchProposalReview(
    data.proposalId,
    {
      status: data.status,
      ...(data.reviewNotes !== undefined ? { reviewNotes: data.reviewNotes } : {}),
    },
    { runId: data.runId },
  )
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const triageRpc = Object.freeze({
  triageFinding,
  reviewPatchProposal,
})

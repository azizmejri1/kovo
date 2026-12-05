import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { id } from './domain.ts'
import { actionContext } from './server/app/action-context.ts'
import { leadsRpc } from './server/app/rpc/leads.ts'
import { triageRpc } from './server/app/rpc/triage.ts'
import {
  operatorSeverityOverrides,
  operatorTriageStatuses,
  patchProposalReviewStatuses,
} from './server/app/rpc/triage-vocabulary.ts'

export type {
  OperatorSeverityOverride,
  OperatorTriage,
  OperatorTriageStatus,
  PatchProposalReviewStatus,
  TriagedFinding,
} from './server/app/rpc/triage-vocabulary.ts'

const findingOrProposalId = z.string().trim().min(1).max(200)

export const triageFindingAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    findingId: findingOrProposalId,
    status: z.enum(operatorTriageStatuses).optional(),
    severityOverride: z.enum(operatorSeverityOverrides).nullable().optional(),
    notes: z.string().max(4000).optional(),
  }))
  .handler(({ data }) => triageRpc.triageFinding(actionContext(), data))

export const reviewPatchProposalAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    proposalId: findingOrProposalId,
    status: z.enum(patchProposalReviewStatuses),
    reviewNotes: z.string().max(4000).optional(),
  }))
  .handler(({ data }) => triageRpc.reviewPatchProposal(actionContext(), data))

const leadText = z.string().trim().min(1).max(400)

/** Dismiss an unverified lead (operator false-positive triage; rejected for confirmed findings). */
export const dismissLeadAction = createServerFn({ method: 'POST' })
  .validator(z.object({ runId: id, findingId: findingOrProposalId, notes: z.string().max(4000).optional() }))
  .handler(({ data }) => leadsRpc.dismissLead(actionContext(), data))

/** Ask the coordinator to re-verify an unverified lead (host-composed `inject_hint`). */
export const reverifyLeadAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    title: leadText,
    origin: z.string().url().max(2000).optional(),
    targetAssetId: id.optional(),
    missingFact: leadText.optional(),
    rejectCode: leadText.optional(),
    note: z.string().max(1000).optional(),
  }))
  .handler(({ data }) => leadsRpc.reverifyLead(actionContext(), data))

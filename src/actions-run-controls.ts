import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import {
  approvalScopes,
  id,
  MAX_APPROVAL_LEASE_TTL_MS,
  MAX_APPROVAL_LEASE_USES,
  MIN_APPROVAL_LEASE_TTL_MS,
  runLabelText,
} from './domain.ts'
import { actionContext } from './server/app/action-context.ts'
import { runControlsRpc } from './server/app/rpc/run-controls.ts'

export const decideApprovalAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id.optional(),
    runId: id,
    approvalId: id,
    decision: z.enum(['approved', 'denied']),
    scope: z.enum(approvalScopes).optional(),
    expiresInMs: z.number().int().min(MIN_APPROVAL_LEASE_TTL_MS).max(MAX_APPROVAL_LEASE_TTL_MS).optional(),
    maxUses: z.number().int().min(1).max(MAX_APPROVAL_LEASE_USES).optional(),
    crossPersona: z.boolean().optional(),
  }))
  .handler(({ data }) => runControlsRpc.decideApproval(actionContext(), data))

export const previewApprovalBlastRadiusAction = createServerFn({ method: 'GET' })
  .validator(z.object({
    runId: id,
    approvalId: id,
    crossPersona: z.boolean().optional(),
  }))
  .handler(({ data }) => runControlsRpc.previewApprovalBlastRadius(actionContext(), data))

export const revokeApprovalLeaseAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id.optional(),
    runId: id,
    leaseId: id,
  }))
  .handler(({ data }) => runControlsRpc.revokeApprovalLease(actionContext(), data))

export const removeApprovedPatternAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id.optional(),
    runId: id,
    origin: z.string().trim().min(1).max(253),
    method: z.string().trim().min(1).max(16),
    pathPattern: z.string().trim().min(1).max(512),
    scopeRevision: z.number().int().nonnegative().optional(),
  }))
  .handler(({ data }) => runControlsRpc.removeApprovedPattern(actionContext(), data))

export const renameRunAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id.optional(),
    runId: id,
    label: runLabelText,
  }))
  .handler(({ data }) => runControlsRpc.renameRun(actionContext(), data))

export const listProjectRunLabelsAction = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id }))
  .handler(({ data }) => runControlsRpc.listProjectRunLabels(actionContext(), data))

export const getRunRerunPresetAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => runControlsRpc.getRunRerunPreset(actionContext(), data))

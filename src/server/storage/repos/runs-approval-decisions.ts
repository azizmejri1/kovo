/**
 * Operator and automatic Tier-3 approval decisions for the `RunsRepository` facade (`./runs.ts`):
 * the audited auto-decision row and `decideApproval` with its once / route / prefix /
 * host (non-destructive) / legacy scopes. Reaches the repository only through `RunsFacadeHost`.
 */
import { randomUUID } from 'node:crypto'
import { eq } from 'drizzle-orm'
import type { ApprovalScope } from '../../../domain.ts'
import {
  deriveOperatorPrefixPattern,
  evaluateLeaseEligibility,
  hasApprovalPathGlobMetacharacters,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
  isHighRiskOrExternalMutationPath,
  isNonDestructiveMutationMethod,
  isPrefixApprovalPattern,
  normalizeApprovalPathPattern,
} from '../../approval-pattern.ts'
import type {
  ApprovalDecidedBy,
  ApprovalDecisionKind,
  ApprovalFailSafeReason,
  ApprovalRiskLevel,
} from '../../core/ports/storage-upward.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import type { ApprovalRequest, Assignment, Run } from '../store-session.ts'
import type { RunsFacadeHost } from './runs-host.ts'
import type { ApprovalRequestWithAudit } from './runs.ts'

export type AutoApprovalDecisionInput = {
  origin: string
  method: string
  pathAndQuery: string
  personaHandle?: string | null
  rationale: string
  requestPreview: string
  decision: 'approved' | 'denied'
  decidedBy: Exclude<ApprovalDecidedBy, 'operator'>
  riskLevel: ApprovalRiskLevel
  policyNote: string
  originalJudgeDecision?: ApprovalDecisionKind | null
  originalRiskLevel?: ApprovalRiskLevel | null
  hostFloor?: ApprovalRiskLevel | null
  failSafeReason?: ApprovalFailSafeReason | null
  expiresInMs?: number
  secrets?: readonly NamedSecret[]
}

/**
 * Append an audit row for an automatic Tier-3 decision. These rows are deliberately NOT an
 * authorization source: the broker fast path only accepts an exact, single-use fingerprint from
 * the Execution ledger (see approval-judge.authorizeStateChange). `expiresAt` here only bounds
 * how long the audit row is considered recent for operator review; it never grants a later probe.
 */
export function recordAutoApprovalAudit(
  host: RunsFacadeHost,
  run: Run,
  assignment: Assignment,
  input: AutoApprovalDecisionInput,
): ApprovalRequestWithAudit {
  const secrets = input.secrets ?? []
  const now = Date.now()
  const row = host.session.db
    .insert(tables.approvalRequests)
    .values({
      id: randomUUID(),
      runId: run.id,
      assignmentId: assignment.id,
      scopeRevision: run.scopeRevision,
      origin: input.origin,
      method: input.method.toUpperCase(),
      pathAndQuery: redact(input.pathAndQuery, secrets),
      personaHandle: input.personaHandle ?? null,
      rationale: redact(input.rationale, secrets),
      requestPreview: redact(input.requestPreview, secrets),
      status: input.decision,
      decidedBy: input.decidedBy,
      decidedAt: now,
      policyNote: redact(input.policyNote, secrets),
      riskLevel: input.riskLevel,
      expiresAt: now + (input.expiresInMs ?? 15 * 60_000),
      createdAt: now,
    })
    .returning()
    .get()
  const audit = host.writeApprovalAuditColumns(row.id, {
    originalJudgeDecision: input.originalJudgeDecision ?? null,
    originalRiskLevel: input.originalRiskLevel ?? null,
    hostFloor: input.hostFloor ?? null,
    failSafeReason: input.failSafeReason ?? null,
  })
  const kind = input.decision === 'approved' ? 'approval.auto_approved' : 'approval.auto_denied'
  const verb = input.decision === 'approved' ? 'auto-approved' : 'auto-denied'
  host.session.event(
    run.id,
    kind,
    `Tier 3 probe ${verb} (${input.decidedBy}) for ${row.method} ${row.origin}${row.pathAndQuery.slice(0, 80)}.`,
    {
      approvalId: row.id,
      assignmentId: assignment.id,
      origin: row.origin,
      method: row.method,
      decidedBy: row.decidedBy,
      riskLevel: row.riskLevel,
      policyNote: row.policyNote,
      ...(audit.originalJudgeDecision !== null
        ? { originalJudgeDecision: audit.originalJudgeDecision }
        : {}),
      ...(audit.originalRiskLevel !== null ? { originalRiskLevel: audit.originalRiskLevel } : {}),
      ...(audit.hostFloor !== null ? { hostFloor: audit.hostFloor } : {}),
      ...(audit.failSafeReason !== null ? { failSafeReason: audit.failSafeReason } : {}),
    },
  )
  return { ...row, ...audit }
}

type ApprovalLeaseOptions = {
  expiresInMs?: number | undefined
  maxUses?: number | undefined
  crossPersona?: boolean | undefined
}

export function decideApprovalRequest(
  host: RunsFacadeHost,
  run: Run,
  approvalId: string,
  decision: 'approved' | 'denied',
  scope?: ApprovalScope,
  leaseOptions?: ApprovalLeaseOptions,
): ApprovalRequest {
  return host.session.transaction(
    () => {
      const currentRun = host.run(run.id)
      const existing = host.getApprovalRequest(currentRun.id, approvalId)
      if (existing.status !== 'pending')
        throw new Error(`Approval request is already ${existing.status}.`)
      const now = Date.now()
      if (existing.scopeRevision !== currentRun.scopeRevision) {
        host.session.db
          .update(tables.approvalRequests)
          .set({ status: 'canceled', decidedAt: now })
          .where(eq(tables.approvalRequests.id, approvalId))
          .run()
        throw new Error('Scope changed before this approval could be decided.')
      }

      if (decision === 'denied')
        return denyApproval(host, currentRun, existing, approvalId, now, scope)

      // Explicit `once` scope: approves ONLY this exact request via the 60s one-shot ledger — NO durable lease.
      if (scope === 'once') {
        const onceNote = 'Approved once by operator (single request only; no durable lease).'
        const updated = host.session.db
          .update(tables.approvalRequests)
          .set({
            status: 'approved',
            decidedBy: 'operator',
            decidedAt: now,
            policyNote: existing.policyNote ? `${existing.policyNote} ${onceNote}` : onceNote,
          })
          .where(eq(tables.approvalRequests.id, approvalId))
          .returning()
          .get()!
        host.session.event(
          currentRun.id,
          'approval.decided',
          `Tier 3 request approved once for ${updated.method} ${updated.origin}.`,
          {
            approvalId: updated.id,
            assignmentId: updated.assignmentId,
            decision: 'approved',
            decidedBy: 'operator',
            scope: 'once',
          },
        )
        host.session.message(
          currentRun.id,
          currentRun.coordinatorId,
          'kovo',
          `Tier 3 request approved once: ${updated.method} ${updated.origin}${updated.pathAndQuery}`,
        )
        return updated
      }

      // Explicit `route` scope: route lease + projected approved endpoint patterns + bulk resolve matching pending cards.
      if (scope === 'route') {
        const updated = host.applyRouteOrPrefixApproval(currentRun, existing, {
          mode: 'route',
          now,
          expiresInMs: leaseOptions?.expiresInMs,
          maxUses: leaseOptions?.maxUses,
          crossPersona: leaseOptions?.crossPersona,
        })
        host.session.event(
          currentRun.id,
          'approval.decided',
          `Tier 3 request approved (route) for ${updated.method} ${updated.origin}.`,
          {
            approvalId: updated.id,
            assignmentId: updated.assignmentId,
            decision: 'approved',
            decidedBy: 'operator',
            scope: 'route',
          },
        )
        return updated
      }

      // Explicit `prefix` scope: operator_explicit prefix pattern (>= 2 fixed segments) + lease + bulk resolve non-high pending cards.
      if (scope === 'prefix')
        return approvePrefixScope(host, currentRun, existing, now, leaseOptions)

      // Explicit `host_nondestructive` scope: origin-scoped POST/PUT/PATCH lease (NEVER DELETE or high-risk).
      if (scope === 'host_nondestructive') {
        return approveHostNondestructiveScope(
          host,
          currentRun,
          existing,
          approvalId,
          now,
          leaseOptions,
        )
      }

      // Legacy unscoped `decide_approval(..., 'approved')` — preserves exact backwards compatibility.
      const updated = host.session.db
        .update(tables.approvalRequests)
        .set({
          status: 'approved',
          decidedBy: 'operator',
          decidedAt: now,
        })
        .where(eq(tables.approvalRequests.id, approvalId))
        .returning()
        .get()!
      host.session.event(
        currentRun.id,
        'approval.decided',
        `Tier 3 request approved for ${updated.method} ${updated.origin}.`,
        {
          approvalId: updated.id,
          assignmentId: updated.assignmentId,
          decision: 'approved',
          decidedBy: 'operator',
        },
      )
      host.grantApprovalLease(currentRun, {
        origin: updated.origin,
        method: updated.method,
        pathAndQuery: updated.pathAndQuery,
        leaseScope: 'route',
        personaHandle: updated.personaHandle,
        crossPersona: Boolean(leaseOptions?.crossPersona),
        sourceApprovalId: updated.id,
        createdBy: 'operator',
        ...(leaseOptions?.expiresInMs !== undefined
          ? { expiresInMs: leaseOptions.expiresInMs }
          : {}),
        ...(leaseOptions?.maxUses !== undefined ? { maxUses: leaseOptions.maxUses } : {}),
      })
      host.session.message(
        currentRun.id,
        currentRun.coordinatorId,
        'kovo',
        `Tier 3 request approved: ${updated.method} ${updated.origin}${updated.pathAndQuery}`,
      )
      return updated
    },
    { behavior: 'immediate' },
  )
}

/** `decideApproval` deny branch; `route` scope also denies duplicate pending cards for the same route. */
function denyApproval(
  host: RunsFacadeHost,
  currentRun: Run,
  existing: ApprovalRequest,
  approvalId: string,
  now: number,
  scope?: ApprovalScope,
): ApprovalRequest {
  const updated = host.session.db
    .update(tables.approvalRequests)
    .set({
      status: 'denied',
      decidedBy: 'operator',
      decidedAt: now,
    })
    .where(eq(tables.approvalRequests.id, approvalId))
    .returning()
    .get()!
  let matchedPendingCount = 0
  if (scope === 'route') {
    const targetRoute = normalizeApprovalPathPattern(existing.pathAndQuery, { source: 'card_path' })
    const targetOrigin = normalizeScopeOrigin(existing.origin) ?? existing.origin.trim()
    const targetMethod = existing.method.toUpperCase()
    for (const req of host.listApprovalRequests(currentRun.id, 'pending')) {
      if (req.id === approvalId || req.scopeRevision !== currentRun.scopeRevision) continue
      if ((normalizeScopeOrigin(req.origin) ?? req.origin.trim()) !== targetOrigin) continue
      if (req.method.toUpperCase() !== targetMethod) continue
      if (normalizeApprovalPathPattern(req.pathAndQuery, { source: 'card_path' }) !== targetRoute)
        continue
      host.session.db
        .update(tables.approvalRequests)
        .set({
          status: 'denied',
          decidedBy: 'operator',
          decidedAt: now,
          policyNote: `Denied with duplicate pending route ${targetMethod} ${targetRoute}.`,
        })
        .where(eq(tables.approvalRequests.id, req.id))
        .run()
      matchedPendingCount += 1
    }
  }
  host.session.event(
    currentRun.id,
    'approval.decided',
    `Tier 3 request denied for ${updated.method} ${updated.origin}.`,
    {
      approvalId: updated.id,
      assignmentId: updated.assignmentId,
      decision: 'denied',
      decidedBy: 'operator',
      ...(scope ? { scope } : {}),
      ...(matchedPendingCount > 0 ? { matchedPendingCount } : {}),
    },
  )
  host.session.message(
    currentRun.id,
    currentRun.coordinatorId,
    'kovo',
    `Tier 3 request denied: ${updated.method} ${updated.origin}${updated.pathAndQuery}`,
  )
  return updated
}

/** `decideApproval` explicit `prefix` scope. */
function approvePrefixScope(
  host: RunsFacadeHost,
  currentRun: Run,
  existing: ApprovalRequest,
  now: number,
  leaseOptions?: ApprovalLeaseOptions,
): ApprovalRequest {
  if (
    existing.method.trim().toUpperCase() === 'DELETE' ||
    !isNonDestructiveMutationMethod(existing.method)
  ) {
    throw new Error(
      'Prefix approvals cannot be granted for DELETE requests; approve once or approve this exact route instead.',
    )
  }
  if (existing.riskLevel === 'high') {
    throw new Error(
      'Prefix approvals cannot be granted for high-risk requests; approve once or approve this exact route instead.',
    )
  }
  if (hasApprovalPathGlobMetacharacters(existing.pathAndQuery)) {
    throw new Error(
      'Prefix approvals cannot be derived from a path containing glob metacharacters (R3-H-9).',
    )
  }
  if (isHighRiskOrExternalMutationPath(existing.pathAndQuery)) {
    throw new Error('Prefix approvals cannot be granted for high-risk or external-mutation paths.')
  }
  const prefixPattern = deriveOperatorPrefixPattern(existing.pathAndQuery)
  if (!prefixPattern || !isPrefixApprovalPattern(prefixPattern)) {
    throw new Error(
      'Prefix approvals require at least two concrete fixed prefix segments (bare /** and single-segment /api/** are forbidden).',
    )
  }
  const prefixCheck = evaluateLeaseEligibility({
    scope: 'prefix',
    origin: existing.origin,
    method: existing.method,
    pathAndQuery: existing.pathAndQuery,
    routePattern: prefixPattern,
    riskLevel: existing.riskLevel,
    environmentMode: currentRun.environmentMode,
  })
  if (!prefixCheck.eligible) {
    throw new Error(prefixCheck.reason ?? 'Prefix approval is not eligible for this request.')
  }
  const updated = host.applyRouteOrPrefixApproval(currentRun, existing, {
    mode: 'prefix',
    prefixPattern,
    now,
    expiresInMs: leaseOptions?.expiresInMs,
    maxUses: leaseOptions?.maxUses,
    crossPersona: leaseOptions?.crossPersona,
  })
  host.session.event(
    currentRun.id,
    'approval.decided',
    `Tier 3 request approved (prefix ${prefixPattern}) for ${updated.method} ${updated.origin}.`,
    {
      approvalId: updated.id,
      assignmentId: updated.assignmentId,
      decision: 'approved',
      decidedBy: 'operator',
      scope: 'prefix',
      pathPattern: prefixPattern,
    },
  )
  return updated
}

/** `decideApproval` explicit `host_nondestructive` scope. */
function approveHostNondestructiveScope(
  host: RunsFacadeHost,
  currentRun: Run,
  existing: ApprovalRequest,
  approvalId: string,
  now: number,
  leaseOptions?: ApprovalLeaseOptions,
): ApprovalRequest {
  const hostCheck = evaluateLeaseEligibility({
    scope: 'host_nondestructive',
    origin: existing.origin,
    method: existing.method,
    pathAndQuery: existing.pathAndQuery,
    riskLevel: existing.riskLevel,
    environmentMode: currentRun.environmentMode,
  })
  if (!hostCheck.eligible) {
    throw new Error(
      hostCheck.reason ?? 'Host non-destructive approval is not eligible for this request.',
    )
  }
  const crossPersona = Boolean(leaseOptions?.crossPersona)
  const existingPersona = existing.personaHandle?.trim() || null
  const hostNote = `Approved by operator with host (non-destructive) lease on ${existing.origin}.`
  const updated = host.session.db
    .update(tables.approvalRequests)
    .set({
      status: 'approved',
      decidedBy: 'operator',
      decidedAt: now,
      policyNote: existing.policyNote ? `${existing.policyNote} ${hostNote}` : hostNote,
    })
    .where(eq(tables.approvalRequests.id, approvalId))
    .returning()
    .get()!

  const normalizedOrigin = normalizeScopeOrigin(existing.origin) ?? existing.origin.trim()
  let matchedPendingCount = 0
  for (const req of host.listApprovalRequests(currentRun.id, 'pending')) {
    if (req.id === approvalId || req.scopeRevision !== currentRun.scopeRevision) continue
    if ((normalizeScopeOrigin(req.origin) ?? req.origin.trim()) !== normalizedOrigin) continue
    if (!crossPersona && (req.personaHandle?.trim() || null) !== existingPersona) continue
    if (
      !evaluateLeaseEligibility({
        scope: 'host_nondestructive',
        origin: req.origin,
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        riskLevel: req.riskLevel,
        environmentMode: currentRun.environmentMode,
      }).eligible
    ) {
      continue
    }
    host.session.db
      .update(tables.approvalRequests)
      .set({
        status: 'approved',
        decidedBy: 'auto-review:rule',
        decidedAt: now,
        riskLevel: req.riskLevel ?? existing.riskLevel ?? 'medium',
        policyNote: `Auto-approved via operator host (non-destructive) lease on ${normalizedOrigin}.`,
      })
      .where(eq(tables.approvalRequests.id, req.id))
      .run()
    matchedPendingCount += 1
  }

  const lease = host.grantApprovalLease(currentRun, {
    origin: existing.origin,
    method: HOST_NONDESTRUCTIVE_LEASE_METHOD,
    pathAndQuery: HOST_NONDESTRUCTIVE_LEASE_PATTERN,
    leaseScope: 'host_nondestructive',
    personaHandle: existing.personaHandle ?? null,
    crossPersona,
    sourceApprovalId: existing.id,
    createdBy: 'operator',
    ...(leaseOptions?.expiresInMs !== undefined ? { expiresInMs: leaseOptions.expiresInMs } : {}),
    ...(leaseOptions?.maxUses !== undefined ? { maxUses: leaseOptions.maxUses } : {}),
  })
  host.session.event(
    currentRun.id,
    'approval.decided',
    `Tier 3 host (non-destructive) approval granted for ${normalizedOrigin}.`,
    {
      approvalId: updated.id,
      assignmentId: updated.assignmentId,
      decision: 'approved',
      decidedBy: 'operator',
      scope: 'host_nondestructive',
      leaseId: lease.id,
      crossPersona,
      matchedPendingCount,
    },
  )
  host.session.message(
    currentRun.id,
    currentRun.coordinatorId,
    'kovo',
    `Approved non-destructive writes (POST/PUT/PATCH) on ${normalizedOrigin}${matchedPendingCount > 0 ? ` (+${matchedPendingCount} pending)` : ''}.`,
  )
  return updated
}

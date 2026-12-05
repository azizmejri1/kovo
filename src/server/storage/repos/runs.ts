/**
 * Domain repository for runs, assignments/workers, chain steps, threat models, graph digests,
 * events, messages, swarm board members/messages, scope policy, Tier-3 approvals & leases,
 * crash recovery, lab containers, `runShellSummary`, `runDetail`, `writeReport`, `command`,
 * run tenant isolation + append-only `tenant_audit_log`, and cascade-aware `deleteRun` + cleanup.
 *
 * `RunsRepository` is the most-derived class of a single-inheritance chain split by aggregate:
 * `runs-lifecycle.ts` -> `runs-state.ts` -> `runs-events.ts` -> `runs-steps-audit.ts` -> `runs-exchanges.ts` ->
 * `runs-surface.ts` -> `runs-approval-policy.ts` -> `runs-artifacts.ts` -> `runs-scope.ts` -> this module. This module keeps the approval-lease projection
 * (`approvedEndpointPatterns` is derived only here), `runDetail`, `writeReport`, `decideApproval`,
 * `command`, and the `claimAssignment` seam over `runs-claim.ts`; it imports nothing above `storage`.
 *
 * Strictly acyclic: depends only on `store-session.ts` plus type-only collaborator references to
 * `ProjectsRepository` and `FindingsRepository` (never imports `store.ts`).
 */
import { randomUUID } from 'node:crypto'
import { and, asc, desc, eq, inArray, sql } from 'drizzle-orm'
import type { z } from 'zod'
import {
  defaultBudgetRequests, defaultBudgetUsd, defaultLabBudgetRequests, defaultMaxRpsPerOrigin,
  defaultPublicBudgetRequests, defaultWorkerConcurrency, defaultWorkerMaxTurns, normalizeBoardHandle,
  parseBoardMentions, workerHistory, type ApprovalPolicy, type ApprovalScope, type ApprovedEndpointPattern,
  type BoardAuthorRole, type BoardMessageKind, type CapabilityTier, type CheckCoverage, type Finding,
  type PatchProposalSummary, type ReportBody, type RunCommand, type newRun,
} from '../../../domain.ts'
import { canResumeRun, isTerminalRunStatus, summarizeReportChainSteps } from '../../run-status.ts'
import {
  buildProvenanceReport, collapseBaselineHeaderFindings, deduplicateChainFindings, isActiveFinding,
  type FindingProvenanceFields, type ReportProvenanceSurface,
} from '../../../report-summary.ts'
import {
  deriveOperatorPrefixPattern, evaluateLeaseEligibility, hasApprovalPathGlobMetacharacters,
  HOST_NONDESTRUCTIVE_LEASE_METHOD, HOST_NONDESTRUCTIVE_LEASE_PATTERN, inspectApprovalPathGlobs,
  isHighRiskOrExternalMutationPath, isNonDestructiveMutationMethod, isPrefixApprovalPattern,
  normalizeApprovalPathPattern,
} from '../../approval-pattern.ts'
import type {
  ApprovalDecidedBy, ApprovalDecisionKind, ApprovalFailSafeReason, ApprovalRiskLevel,
} from '../../core/ports/storage-upward.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import { restrictAccessVerification } from './runs-access-verification.ts'
import {
  claimAssignment as claimAssignmentHandle, type ClaimAssignmentInput, type ClaimHandle,
} from './runs-claim.ts'
import { isProvenanceOriginAllowed, normalizeScopeOrigin, provenanceOriginsFor } from '../../core/scope/policy.ts'
import {
  assessmentAssignments, evidenceTitle, inconclusiveReasons, normalizeTenantId, reportAccessOperation,
  resolvePageLimit, resolvePageOffset, untestedCoverage, untestedReason, type ApprovalRequest, type Assignment,
  type BoardMessageRow, type Evidence, type ExchangeSummary, type PaginationOptions, type Run,
  type RunDetailOptions, type RunShellIndexEntry, type RunShellSummary, type SerializableFact,
  type SerializableReplaySpecRow,
} from '../store-session.ts'
import {
  NON_TERMINAL_ASSIGNMENT_STATUSES, terminalAssignmentOutcome, deriveDefaultEnvironmentMode,
} from './runs-lifecycle.ts'
import { RunsScopeRepository } from './runs-scope.ts'

export interface ApprovalAuditFields {
  originalJudgeDecision: ApprovalDecisionKind | null
  originalRiskLevel: ApprovalRiskLevel | null
  hostFloor: ApprovalRiskLevel | null
  failSafeReason: ApprovalFailSafeReason | null
}

export type ApprovalRequestWithAudit = ApprovalRequest & ApprovalAuditFields

export class RunsRepository extends RunsScopeRepository {
  protected syncProjectedPatterns(runId: string, scopeRevision: number, now = Date.now()): ApprovedEndpointPattern[] {
    const liveLeases = this.session.db.select().from(tables.approvalLeases).where(and(
      eq(tables.approvalLeases.runId, runId),
      eq(tables.approvalLeases.status, 'active'),
      eq(tables.approvalLeases.scopeRevision, scopeRevision),
    )).all()
    const projected = this.projectApprovedPatternsFromLeases(liveLeases, scopeRevision, now)
    this.updateRun(runId, { approvedEndpointPatterns: projected })
    return projected
  }

  run(runId: string): Run & { label: string | null } {
    const row = this.session.requireRun(runId)
    const liveLeases = this.session.db.select().from(tables.approvalLeases).where(and(
      eq(tables.approvalLeases.runId, runId),
      eq(tables.approvalLeases.status, 'active'),
      eq(tables.approvalLeases.scopeRevision, row.scopeRevision),
    )).all()
    const approvedEndpointPatterns = this.projectApprovedPatternsFromLeases(liveLeases, row.scopeRevision)
    return { ...row, allowWebSearch: row.allowWebSearch ?? true, approvedEndpointPatterns, label: this.readRunLabel(runId) }
  }

  postBoardMessage(runOrId: Run | string, input: {
    authorHandle: string
    authorRole: BoardAuthorRole
    kind: BoardMessageKind
    body: string
    mentions?: readonly string[]
    refFactIds?: readonly string[]
    refExchangeIds?: readonly string[]
    refFindingIds?: readonly string[]
    refStepId?: string | null
    refApprovalId?: string | null
    replyToSeq?: number | null
    sourceOrigins?: readonly string[]
  }, secrets: readonly NamedSecret[] = []): BoardMessageRow {
    const run = typeof runOrId === 'string' ? this.run(runOrId) : runOrId
    const authorHandle = normalizeBoardHandle(input.authorHandle)
    if (!authorHandle) throw new Error('Invalid board author handle.')
    const roleHandles: Record<Exclude<BoardAuthorRole, 'specialist'>, readonly string[]> = {
      operator: ['operator'],
      coordinator: ['coordinator'],
      verifier: ['verifier'],
      system: ['broker', 'canary', 'system'],
    }
    if (input.authorRole === 'specialist') {
      if (['operator', 'coordinator', 'verifier', 'broker', 'canary', 'system', 'all'].includes(authorHandle)) {
        throw new Error('A specialist cannot post under a system actor handle.')
      }
    } else if (!roleHandles[input.authorRole].includes(authorHandle)) {
      throw new Error(`@${authorHandle} cannot post with the ${input.authorRole} author role.`)
    }
    const allowed = this.boardHandleAllowList(run.id)
    if (input.authorRole === 'specialist' && !allowed.has(authorHandle)) {
      throw new Error(`Specialist @${authorHandle} is not on the active board roster.`)
    }
    const mentions = [...new Set((input.mentions ?? parseBoardMentions(input.body))
      .map(mention => normalizeBoardHandle(mention))
      .filter((h): h is string => Boolean(h)))]
    for (const mention of mentions) {
      if (mention === 'all') {
        if (!['operator', 'coordinator', 'system'].includes(input.authorRole)) {
          throw new Error('Only the operator, coordinator, or system actors may use @all.')
        }
        continue
      }
      if (!allowed.has(mention)) throw new Error(`Cannot mention unknown or retired board handle @${mention}.`)
    }
    const scopePolicy = this.scopePolicy(run)
    const approvedOrigins = this.approvedOriginsFor(run)
    // A board post may cite a benign IdP/CDN hop without being out of scope.
    // Operator posts default empty/omitted sourceOrigins to the run's approved origins
    // so cold @specialist mentions can wake specialists against the active scope.
    const sourceOrigins = [...new Set(
      input.sourceOrigins !== undefined
        ? (input.authorRole === 'operator' && input.sourceOrigins.length === 0 ? approvedOrigins : input.sourceOrigins)
        : approvedOrigins,
    )]
    if (sourceOrigins.some(origin => !isProvenanceOriginAllowed(scopePolicy, origin))) {
      throw new Error('Board message references an origin outside approved scope.')
    }
    const body = this.cleanBoardBody(input.body, secrets)
    if (input.replyToSeq !== undefined && input.replyToSeq !== null) {
      const exists = this.session.db.select({ id: tables.boardMessages.id }).from(tables.boardMessages).where(and(
        eq(tables.boardMessages.runId, run.id), eq(tables.boardMessages.seq, input.replyToSeq),
      )).get()
      if (!exists) throw new Error('Cannot reply to a board sequence that does not exist.')
    }
    const message = this.session.transaction(() => {
      const now = Date.now()
      const maxSeq = this.session.db.select({ value: sql<number>`COALESCE(MAX(${tables.boardMessages.seq}), 0)` })
        .from(tables.boardMessages).where(eq(tables.boardMessages.runId, run.id)).get()
      const seq = Number(maxSeq?.value ?? 0) + 1
      const inserted = this.session.db.insert(tables.boardMessages).values({
        id: randomUUID(),
        runId: run.id,
        seq,
        authorHandle,
        authorRole: input.authorRole,
        kind: input.kind,
        mentions,
        body,
        refFactIds: [...new Set(input.refFactIds ?? [])].slice(0, 50),
        refExchangeIds: [...new Set(input.refExchangeIds ?? [])].slice(0, 50),
        refFindingIds: [...new Set(input.refFindingIds ?? [])].slice(0, 50),
        refStepId: input.refStepId ?? null,
        refApprovalId: input.refApprovalId ?? null,
        replyToSeq: input.replyToSeq ?? null,
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        sourceOrigins,
        tainted: false,
        createdAt: now,
      }).returning().get()
      this.session.db.update(tables.boardMembers).set({
        postsCount: sql`${tables.boardMembers.postsCount} + 1`,
        updatedAt: now,
      }).where(and(
        eq(tables.boardMembers.runId, run.id),
        eq(tables.boardMembers.handle, authorHandle),
      )).run()
      return inserted
    }, { behavior: 'immediate' })
    this.session.event(run.id, 'board.message', `@${authorHandle} posted a ${input.kind}.`, {
      boardMessageId: message.id, seq: message.seq, authorHandle, authorRole: input.authorRole,
      kind: input.kind, mentions, refApprovalId: message.refApprovalId, tainted: false,
    })
    return message
  }

  /** Run workspace shell summary: workspace run index (newest first) and exact totals for one run. */
  runShellSummary(runId: string, limit = 200): RunShellSummary {
    const run = this.run(runId)
    const safeLimit = resolvePageLimit(limit, 200)
    const runs = this.session.tenantId
      ? (this.session.client.prepare(`
          select r.id as id, r.goal as goal, r.status as status, r.phase as phase,
            r.created_at as createdAt, r.project_id as projectId, p.name as projectName,
            (select count(*) from findings f where f.run_id = r.id and f.superseded_by_finding_id is null) as findings
          from runs r
          join projects p on p.id = r.project_id
          where r.workspace_id = ?
            and COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
          order by r.created_at desc, r.rowid desc
          limit ?
        `).all(run.workspaceId, this.session.tenantId, safeLimit) as unknown as RunShellIndexEntry[])
      : (this.session.client.prepare(`
          select r.id as id, r.goal as goal, r.status as status, r.phase as phase,
            r.created_at as createdAt, r.project_id as projectId, p.name as projectName,
            (select count(*) from findings f where f.run_id = r.id and f.superseded_by_finding_id is null) as findings
          from runs r
          join projects p on p.id = r.project_id
          where r.workspace_id = ?
          order by r.created_at desc, r.rowid desc
          limit ?
        `).all(run.workspaceId, safeLimit) as unknown as RunShellIndexEntry[])
    const counts = this.session.client.prepare(`
      select
        (select count(*) from broker_exchanges where run_id = ?) as exchanges,
        (select count(*) from events where run_id = ?) as events
    `).get(run.id, run.id) as { exchanges: number; events: number }
    return {
      runs: runs.map(r => ({ ...r, createdAt: Number(r.createdAt), findings: Number(r.findings) })),
      counts: { exchanges: Number(counts.exchanges), events: Number(counts.events) },
    }
  }

  runDetail(runId: string, options?: RunDetailOptions) {
    // A caller that just recorded an exchange must see it in the detail view.
    this.session.flushNow()
    const run = this.run(runId)
    const pageFor = (s?: PaginationOptions): PaginationOptions => ({ limit: s?.limit ?? options?.limit, offset: s?.offset ?? options?.offset })
    const isPaged = (p: PaginationOptions) => p.limit !== undefined || p.offset !== undefined
    const [evidencePage, factsPage, exchangePage, endpointPage, messagePage, boardPage] = [
      pageFor(options?.evidence), pageFor(options?.facts), pageFor(options?.exchanges),
      pageFor(options?.endpoints), pageFor(options?.messages), pageFor(options?.boardMessages),
    ]

    const streamHead = this.session.db.select({ id: tables.events.id }).from(tables.events)
      .where(eq(tables.events.runId, run.id)).orderBy(desc(tables.events.id)).limit(1).get()

    const evidenceBase = this.session.db.select().from(tables.evidence).where(eq(tables.evidence.runId, runId))
      .orderBy(asc(tables.evidence.createdAt), asc(tables.evidence.id))
    const evidenceRows = isPaged(evidencePage)
      ? evidenceBase.limit(resolvePageLimit(evidencePage.limit, 1000)).offset(resolvePageOffset(evidencePage.offset)).all()
      : evidenceBase.all()

    const threatModel = this.latestThreatModel(runId, run.goalRevision)
    const chainSteps = this.listChainSteps(runId)

    const factsBase = this.session.db.select().from(tables.facts).where(eq(tables.facts.runId, runId))
      .orderBy(asc(tables.facts.createdAt), asc(tables.facts.id))
    const facts = isPaged(factsPage)
      ? factsBase.limit(resolvePageLimit(factsPage.limit, 100)).offset(resolvePageOffset(factsPage.offset)).all()
      : factsBase.all()

    const graphEdges = this.findings.listGraphEdges(runId)
    const digests = this.listDigests(runId, false)
    const runTerminal = isTerminalRunStatus(run.status) || run.phase === 'complete'
    const rawAssignments = this.workerList(runId)
    const assignments = runTerminal
      ? rawAssignments.map(a => (
          a.phase !== 'retest' && (NON_TERMINAL_ASSIGNMENT_STATUSES as readonly string[]).includes(a.status)
            ? {
                ...a,
                status: 'canceled' as const,
                lease: null,
                leaseExpiresAt: null,
                outcome: a.outcome || terminalAssignmentOutcome(run.status),
              }
            : a
        ))
      : rawAssignments
    const approvals = this.listApprovalRequests(runId)

    const exchangeColumns = {
      id: tables.brokerExchanges.id,
      assignmentId: tables.brokerExchanges.assignmentId,
      scopeRevision: tables.brokerExchanges.scopeRevision,
      origin: tables.brokerExchanges.origin,
      finalOrigin: tables.brokerExchanges.finalOrigin,
      redirectOrigins: tables.brokerExchanges.redirectOrigins,
      method: tables.brokerExchanges.method,
      pathAndQuery: tables.brokerExchanges.pathAndQuery,
      personaHandle: tables.brokerExchanges.personaHandle,
      status: tables.brokerExchanges.status,
      mediaType: tables.brokerExchanges.mediaType,
      bodyPreview: tables.brokerExchanges.bodyPreview,
      bodyArtifactId: tables.brokerExchanges.bodyArtifactId,
      bodySha256: tables.brokerExchanges.bodySha256,
      durationMs: tables.brokerExchanges.durationMs,
      createdAt: tables.brokerExchanges.createdAt,
    }
    const exchangeBase = this.session.db.select(exchangeColumns).from(tables.brokerExchanges)
      .where(eq(tables.brokerExchanges.runId, runId))
      .orderBy(desc(tables.brokerExchanges.createdAt), asc(tables.brokerExchanges.id))
    const exchangesSummary: ExchangeSummary[] = (isPaged(exchangePage)
      ? exchangeBase.limit(resolvePageLimit(exchangePage.limit, 500)).offset(resolvePageOffset(exchangePage.offset)).all()
      : exchangeBase.limit(500).all())
      .map(ex => ({ ...ex, bodyPreview: ex.bodyPreview.slice(0, 320) }))

    const coverageEntries = this.findings.listCoverageEntries(runId)
    const endpoints = this.findings.listEndpoints(runId, isPaged(endpointPage)
      ? { limit: resolvePageLimit(endpointPage.limit, 500), offset: resolvePageOffset(endpointPage.offset) }
      : undefined)
    const endpointParams = isPaged(endpointPage)
      ? (endpoints.length
          ? this.session.db.select().from(tables.endpointParams).where(and(
              eq(tables.endpointParams.runId, runId),
              inArray(tables.endpointParams.endpointId, endpoints.map(endpoint => endpoint.id)),
            )).orderBy(asc(tables.endpointParams.createdAt), asc(tables.endpointParams.id)).all()
          : [])
      : this.findings.listEndpointParams(runId)
    const apiDependencies = this.findings.listApiDependencies(runId)
    const labTelemetry = this.findings.listLabTelemetry(runId)
    const openProofGaps = this.findings.listOpenProofGaps(runId, run.goalRevision)
    const sastRuns = this.findings.listSastRuns(runId)
    const surfaceProbes = this.findings.listSurfaceProbes(runId)
    const patchProposals = this.findings.listPatchProposals(runId)
    const replaySpecs = this.findings.listReplaySpecs(runId)
    const retestRuns = this.session.db.select().from(tables.retestRuns).where(eq(tables.retestRuns.runId, runId))
      .orderBy(desc(tables.retestRuns.createdAt)).all()
    const findingsRows = this.session.db.select().from(tables.findings).where(eq(tables.findings.runId, runId)).all()
    const findings: Finding[] = findingsRows.map(row => ({
      ...row.finding,
      findingKind: row.findingKind,
      replaySpecId: row.replaySpecId ?? row.finding.replaySpecId,
      verificationTier: row.verificationTier ?? row.finding.verificationTier,
      fingerprintHash: row.fingerprintHash ?? row.finding.fingerprintHash,
      supersededByFindingId: row.supersededByFindingId ?? row.finding.supersededByFindingId,
      counterevidence: row.counterevidence ?? row.finding.counterevidence,
      confidenceRationale: row.confidenceRationale ?? row.finding.confidenceRationale,
      severityChangeConditions: row.severityChangeConditions ?? row.finding.severityChangeConditions,
      ...(row.codeLocations?.length ? { codeLocations: row.codeLocations } : row.finding.codeLocations?.length ? { codeLocations: row.finding.codeLocations } : {}),
      // The DB row is authoritative for the v6 provenance/verification contract.
      provenance: row.provenance,
      ...(row.parentFindingIds?.length ? { parentFindingIds: row.parentFindingIds } : {}),
      verificationStatus: row.verificationClass,
    } as Finding & FindingProvenanceFields))
    const provenanceCounts = buildProvenanceReport(findings as (Finding & FindingProvenanceFields)[]).provenanceCounts

    const messageBase = this.session.db.select().from(tables.messages).where(eq(tables.messages.runId, runId))
      .orderBy(asc(tables.messages.createdAt), sql`${tables.messages}.rowid`)
    const messages = isPaged(messagePage)
      ? messageBase.limit(resolvePageLimit(messagePage.limit, 1000)).offset(resolvePageOffset(messagePage.offset)).all()
      : messageBase.all()
    const boardMessages = isPaged(boardPage)
      ? this.session.db.select().from(tables.boardMessages).where(eq(tables.boardMessages.runId, runId))
          .orderBy(asc(tables.boardMessages.seq))
          .limit(resolvePageLimit(boardPage.limit, 500)).offset(resolvePageOffset(boardPage.offset)).all()
      : this.listBoardMessages(runId, { includeTainted: true, limit: 500 })

    const paging = options
      ? {
          ...(options.includeTotals === false ? {} : {
            totals: {
              evidence: this.session.countRunRows('evidence', runId),
              facts: this.session.countRunRows('facts', runId),
              exchanges: this.session.countRunRows('broker_exchanges', runId),
              endpoints: this.session.countRunRows('endpoints', runId),
              endpointParams: this.session.countRunRows('endpoint_params', runId),
              messages: this.session.countRunRows('messages', runId),
              boardMessages: this.session.countRunRows('board_messages', runId),
            },
          }),
          limit: options.limit,
          offset: resolvePageOffset(options.offset),
        }
      : undefined

    const now = Date.now()
    const approvalLeases = this.listApprovalLeases(runId, 'active').filter(
      lease =>
        lease.scopeRevision === run.scopeRevision &&
        lease.expiresAt !== null &&
        lease.expiresAt > now &&
        lease.maxUses !== null &&
        lease.maxUses > 0 &&
        lease.uses < lease.maxUses,
    )
    const approvedEndpointPatterns = this.projectApprovedPatternsFromLeases(
      approvalLeases,
      run.scopeRevision,
      now,
    )

    return {
      run,
      activity: this.runActivity(runId),
      project: this.projects.project(run.projectId),
      personas: this.session.listProjectPersonas(run.projectId),
      specs: this.projects.listProjectSpecs(run.projectId),
      threatModel,
      chainSteps,
      facts: facts as SerializableFact[],
      graphEdges,
      digests,
      assignments,
      approvals,
      approvalLeases,
      approvedEndpointPatterns,
      exchangesSummary,
      coverageEntries,
      endpoints,
      endpointParams,
      apiDependencies,
      labTelemetry,
      openProofGaps,
      sastRuns,
      surfaceProbes,
      patchProposals,
      replaySpecs: replaySpecs as unknown as SerializableReplaySpecRow[],
      retestRuns,
      findings,
      provenanceCounts,
      messages,
      boardMembers: this.listBoardMembers(runId),
      boardMessages,
      evidence: evidenceRows.map(item => ({ ...item, title: evidenceTitle(run, item.kind, item.title) })),
      reports: this.session.db.select().from(tables.reports).where(eq(tables.reports.runId, runId))
        .orderBy(desc(tables.reports.version)).all(),
      cursor: streamHead?.id ?? 0,
      ...(paging ? { paging } : {}),
    }
  }

  // --- Tier 3 Approval Requests & Durable Route Leases ---

  createApprovalRequest(run: Run, assignment: Assignment, input: {
    origin: string
    method: string
    pathAndQuery: string
    personaHandle?: string | null
    rationale: string
    requestPreview: string
    policyNote?: string | null
    riskLevel?: ApprovalRiskLevel | null
    originalJudgeDecision?: ApprovalDecisionKind | null
    originalRiskLevel?: ApprovalRiskLevel | null
    hostFloor?: ApprovalRiskLevel | null
    failSafeReason?: ApprovalFailSafeReason | null
    expiresInMs?: number
    secrets?: readonly NamedSecret[]
  }): ApprovalRequestWithAudit {
    const secrets = input.secrets ?? []
    return this.session.transaction(() => {
      const currentRun = this.run(run.id)
      const now = Date.now()
      const globInspection = inspectApprovalPathGlobs(input.pathAndQuery)
      const globWarning = globInspection.hasGlobMetacharacters
        ? 'Warning: worker-submitted path contains literal glob metacharacters (* / **); approval matches only this exact literal path, never a wildcard or prefix.'
        : null
      const basePolicyNote = input.policyNote ? redact(input.policyNote, secrets) : null
      const policyNote = globWarning
        ? (basePolicyNote ? `${basePolicyNote} ${globWarning}` : globWarning)
        : basePolicyNote
      const riskLevel = globInspection.hasGlobMetacharacters ? 'high' : (input.riskLevel ?? null)
      const row = this.session.db.insert(tables.approvalRequests).values({
        id: randomUUID(),
        runId: currentRun.id,
        assignmentId: assignment.id,
        scopeRevision: currentRun.scopeRevision,
        origin: input.origin,
        method: input.method.toUpperCase(),
        pathAndQuery: redact(input.pathAndQuery, secrets),
        personaHandle: input.personaHandle ?? null,
        rationale: redact(input.rationale, secrets),
        requestPreview: redact(input.requestPreview, secrets),
        status: 'pending',
        decidedBy: null,
        decidedAt: null,
        policyNote,
        riskLevel,
        expiresAt: now + (input.expiresInMs ?? 15 * 60_000),
        createdAt: now,
      }).returning().get()
      const audit = this.writeApprovalAuditColumns(row.id, {
        originalJudgeDecision: input.originalJudgeDecision ?? null,
        originalRiskLevel: input.originalRiskLevel ?? null,
        hostFloor: input.hostFloor ?? null,
        failSafeReason: input.failSafeReason ?? null,
      })
      this.updateWorker(assignment.id, { status: 'waiting_approval' })
      this.session.event(currentRun.id, 'approval.requested', `Tier 3 approval requested for ${row.method} ${row.origin}${row.pathAndQuery.slice(0, 80)}.`, {
        approvalId: row.id, assignmentId: assignment.id, origin: row.origin, method: row.method,
        riskLevel: row.riskLevel, policyNote: row.policyNote,
        ...(audit.originalJudgeDecision !== null ? { originalJudgeDecision: audit.originalJudgeDecision } : {}),
        ...(audit.originalRiskLevel !== null ? { originalRiskLevel: audit.originalRiskLevel } : {}),
        ...(audit.hostFloor !== null ? { hostFloor: audit.hostFloor } : {}),
        ...(audit.failSafeReason !== null ? { failSafeReason: audit.failSafeReason } : {}),
        ...(globInspection.hasGlobMetacharacters
          ? { containsGlobMetacharacters: true, globSegments: globInspection.globSegments }
          : {}),
      })
      this.session.message(currentRun.id, currentRun.coordinatorId, 'kovo',
        `Tier 3 approval required: ${row.method} ${row.origin}${row.pathAndQuery}${globWarning ? `\n${globWarning}` : ''}\nRationale: ${row.rationale}`)
      return { ...row, ...audit }
    }, { behavior: 'immediate' })
  }

  /**
   * Append an audit row for an automatic Tier-3 decision. These rows are deliberately NOT an
   * authorization source: the broker fast path only accepts an exact, single-use fingerprint from
   * the Execution ledger (see approval-judge.authorizeStateChange). `expiresAt` here only bounds
   * how long the audit row is considered recent for operator review; it never grants a later probe.
   */
  recordAutoApprovalDecision(run: Run, assignment: Assignment, input: {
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
  }): ApprovalRequestWithAudit {
    const secrets = input.secrets ?? []
    const now = Date.now()
    const row = this.session.db.insert(tables.approvalRequests).values({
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
    }).returning().get()
    const audit = this.writeApprovalAuditColumns(row.id, {
      originalJudgeDecision: input.originalJudgeDecision ?? null,
      originalRiskLevel: input.originalRiskLevel ?? null,
      hostFloor: input.hostFloor ?? null,
      failSafeReason: input.failSafeReason ?? null,
    })
    const kind = input.decision === 'approved' ? 'approval.auto_approved' : 'approval.auto_denied'
    const verb = input.decision === 'approved' ? 'auto-approved' : 'auto-denied'
    this.session.event(run.id, kind, `Tier 3 probe ${verb} (${input.decidedBy}) for ${row.method} ${row.origin}${row.pathAndQuery.slice(0, 80)}.`, {
      approvalId: row.id,
      assignmentId: assignment.id,
      origin: row.origin,
      method: row.method,
      decidedBy: row.decidedBy,
      riskLevel: row.riskLevel,
      policyNote: row.policyNote,
      ...(audit.originalJudgeDecision !== null ? { originalJudgeDecision: audit.originalJudgeDecision } : {}),
      ...(audit.originalRiskLevel !== null ? { originalRiskLevel: audit.originalRiskLevel } : {}),
      ...(audit.hostFloor !== null ? { hostFloor: audit.hostFloor } : {}),
      ...(audit.failSafeReason !== null ? { failSafeReason: audit.failSafeReason } : {}),
    })
    return { ...row, ...audit }
  }

  /** Resume a parked assignment with a fresh budgeted claim handle (`R3-07`). */
  resumeParkedWorker(run: Run, assignmentId: string): Assignment {
    const existing = this.worker(assignmentId)
    if (existing.runId !== run.id) throw new Error('Assignment does not belong to this run.')
    if (existing.status !== 'waiting_approval') throw new Error(`Assignment is not awaiting approval (state ${existing.status}).`)
    const claim = this.claimAssignment({
      runId: run.id, assignmentId, leaseKind: 'resume_parked', approvalParkedAt: null,
      afterClaimInTx: u => { this.session.event(run.id, 'approval.worker_resumed', 'Worker resumed with a fresh slot lease.', { assignmentId, leaseExpiresAt: u.leaseExpiresAt }) },
    })
    return claim!.assignment
  }

  decideApproval(
    run: Run,
    approvalId: string,
    decision: 'approved' | 'denied',
    scope?: ApprovalScope,
    leaseOptions?: { expiresInMs?: number; maxUses?: number; crossPersona?: boolean },
  ): ApprovalRequest {
    return this.session.transaction(() => {
      const currentRun = this.run(run.id)
      const existing = this.getApprovalRequest(currentRun.id, approvalId)
      if (existing.status !== 'pending') throw new Error(`Approval request is already ${existing.status}.`)
      const now = Date.now()
      if (existing.scopeRevision !== currentRun.scopeRevision) {
        this.session.db.update(tables.approvalRequests).set({ status: 'canceled', decidedAt: now })
          .where(eq(tables.approvalRequests.id, approvalId)).run()
        throw new Error('Scope changed before this approval could be decided.')
      }

      if (decision === 'denied') {
        const updated = this.session.db.update(tables.approvalRequests).set({
          status: 'denied',
          decidedBy: 'operator',
          decidedAt: now,
        }).where(eq(tables.approvalRequests.id, approvalId)).returning().get()!
        let matchedPendingCount = 0
        if (scope === 'route') {
          const targetRoute = normalizeApprovalPathPattern(existing.pathAndQuery, { source: 'card_path' })
          const targetOrigin = normalizeScopeOrigin(existing.origin) ?? existing.origin.trim()
          const targetMethod = existing.method.toUpperCase()
          for (const req of this.listApprovalRequests(currentRun.id, 'pending')) {
            if (req.id === approvalId || req.scopeRevision !== currentRun.scopeRevision) continue
            if ((normalizeScopeOrigin(req.origin) ?? req.origin.trim()) !== targetOrigin) continue
            if (req.method.toUpperCase() !== targetMethod) continue
            if (normalizeApprovalPathPattern(req.pathAndQuery, { source: 'card_path' }) !== targetRoute) continue
            this.session.db.update(tables.approvalRequests).set({
              status: 'denied',
              decidedBy: 'operator',
              decidedAt: now,
              policyNote: `Denied with duplicate pending route ${targetMethod} ${targetRoute}.`,
            }).where(eq(tables.approvalRequests.id, req.id)).run()
            matchedPendingCount += 1
          }
        }
        this.session.event(currentRun.id, 'approval.decided', `Tier 3 request denied for ${updated.method} ${updated.origin}.`, {
          approvalId: updated.id,
          assignmentId: updated.assignmentId,
          decision: 'denied',
          decidedBy: 'operator',
          ...(scope ? { scope } : {}),
          ...(matchedPendingCount > 0 ? { matchedPendingCount } : {}),
        })
        this.session.message(currentRun.id, currentRun.coordinatorId, 'kovo',
          `Tier 3 request denied: ${updated.method} ${updated.origin}${updated.pathAndQuery}`)
        return updated
      }

      // Explicit `once` scope: approves ONLY this exact request via the 60s one-shot ledger — NO durable lease.
      if (scope === 'once') {
        const onceNote = 'Approved once by operator (single request only; no durable lease).'
        const updated = this.session.db.update(tables.approvalRequests).set({
          status: 'approved',
          decidedBy: 'operator',
          decidedAt: now,
          policyNote: existing.policyNote ? `${existing.policyNote} ${onceNote}` : onceNote,
        }).where(eq(tables.approvalRequests.id, approvalId)).returning().get()!
        this.session.event(currentRun.id, 'approval.decided', `Tier 3 request approved once for ${updated.method} ${updated.origin}.`, {
          approvalId: updated.id, assignmentId: updated.assignmentId, decision: 'approved', decidedBy: 'operator', scope: 'once',
        })
        this.session.message(currentRun.id, currentRun.coordinatorId, 'kovo',
          `Tier 3 request approved once: ${updated.method} ${updated.origin}${updated.pathAndQuery}`)
        return updated
      }

      // Explicit `route` scope: route lease + approvedEndpointPatterns + bulk resolve matching pending cards.
      if (scope === 'route') {
        const updated = this.applyRouteOrPrefixApproval(currentRun, existing, {
          mode: 'route',
          now,
          expiresInMs: leaseOptions?.expiresInMs,
          maxUses: leaseOptions?.maxUses,
          crossPersona: leaseOptions?.crossPersona,
        })
        this.session.event(currentRun.id, 'approval.decided', `Tier 3 request approved (route) for ${updated.method} ${updated.origin}.`, {
          approvalId: updated.id, assignmentId: updated.assignmentId, decision: 'approved', decidedBy: 'operator', scope: 'route',
        })
        return updated
      }

      // Explicit `prefix` scope: operator_explicit prefix pattern (>= 2 fixed segments) + lease + bulk resolve non-high pending cards.
      if (scope === 'prefix') {
        if (existing.method.trim().toUpperCase() === 'DELETE' || !isNonDestructiveMutationMethod(existing.method)) {
          throw new Error('Prefix approvals cannot be granted for DELETE requests; approve once or approve this exact route instead.')
        }
        if (existing.riskLevel === 'high') {
          throw new Error('Prefix approvals cannot be granted for high-risk requests; approve once or approve this exact route instead.')
        }
        if (hasApprovalPathGlobMetacharacters(existing.pathAndQuery)) {
          throw new Error('Prefix approvals cannot be derived from a path containing glob metacharacters (R3-H-9).')
        }
        if (isHighRiskOrExternalMutationPath(existing.pathAndQuery)) {
          throw new Error('Prefix approvals cannot be granted for high-risk or external-mutation paths.')
        }
        const prefixPattern = deriveOperatorPrefixPattern(existing.pathAndQuery)
        if (!prefixPattern || !isPrefixApprovalPattern(prefixPattern)) {
          throw new Error('Prefix approvals require at least two concrete fixed prefix segments (bare /** and single-segment /api/** are forbidden).')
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
        const updated = this.applyRouteOrPrefixApproval(currentRun, existing, {
          mode: 'prefix',
          prefixPattern,
          now,
          expiresInMs: leaseOptions?.expiresInMs,
          maxUses: leaseOptions?.maxUses,
          crossPersona: leaseOptions?.crossPersona,
        })
        this.session.event(currentRun.id, 'approval.decided', `Tier 3 request approved (prefix ${prefixPattern}) for ${updated.method} ${updated.origin}.`, {
          approvalId: updated.id, assignmentId: updated.assignmentId, decision: 'approved', decidedBy: 'operator', scope: 'prefix', pathPattern: prefixPattern,
        })
        return updated
      }

      // Explicit `host_nondestructive` scope: origin-scoped POST/PUT/PATCH lease (NEVER DELETE or high-risk).
      if (scope === 'host_nondestructive') {
        const hostCheck = evaluateLeaseEligibility({
          scope: 'host_nondestructive',
          origin: existing.origin,
          method: existing.method,
          pathAndQuery: existing.pathAndQuery,
          riskLevel: existing.riskLevel,
          environmentMode: currentRun.environmentMode,
        })
        if (!hostCheck.eligible) {
          throw new Error(hostCheck.reason ?? 'Host non-destructive approval is not eligible for this request.')
        }
        const crossPersona = Boolean(leaseOptions?.crossPersona)
        const existingPersona = existing.personaHandle?.trim() || null
        const hostNote = `Approved by operator with host (non-destructive) lease on ${existing.origin}.`
        const updated = this.session.db.update(tables.approvalRequests).set({
          status: 'approved',
          decidedBy: 'operator',
          decidedAt: now,
          policyNote: existing.policyNote ? `${existing.policyNote} ${hostNote}` : hostNote,
        }).where(eq(tables.approvalRequests.id, approvalId)).returning().get()!

        const normalizedOrigin = normalizeScopeOrigin(existing.origin) ?? existing.origin.trim()
        let matchedPendingCount = 0
        for (const req of this.listApprovalRequests(currentRun.id, 'pending')) {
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
          this.session.db.update(tables.approvalRequests).set({
            status: 'approved',
            decidedBy: 'auto-review:rule',
            decidedAt: now,
            riskLevel: req.riskLevel ?? existing.riskLevel ?? 'medium',
            policyNote: `Auto-approved via operator host (non-destructive) lease on ${normalizedOrigin}.`,
          }).where(eq(tables.approvalRequests.id, req.id)).run()
          matchedPendingCount += 1
        }

        const lease = this.grantApprovalLease(currentRun, {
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
        this.session.event(currentRun.id, 'approval.decided', `Tier 3 host (non-destructive) approval granted for ${normalizedOrigin}.`, {
          approvalId: updated.id,
          assignmentId: updated.assignmentId,
          decision: 'approved',
          decidedBy: 'operator',
          scope: 'host_nondestructive',
          leaseId: lease.id,
          crossPersona,
          matchedPendingCount,
        })
        this.session.message(currentRun.id, currentRun.coordinatorId, 'kovo',
          `Approved non-destructive writes (POST/PUT/PATCH) on ${normalizedOrigin}${matchedPendingCount > 0 ? ` (+${matchedPendingCount} pending)` : ''}.`)
        return updated
      }

      // Legacy unscoped `decide_approval(..., 'approved')` — preserves exact backwards compatibility.
      const updated = this.session.db.update(tables.approvalRequests).set({
        status: 'approved',
        decidedBy: 'operator',
        decidedAt: now,
      }).where(eq(tables.approvalRequests.id, approvalId)).returning().get()!
      this.session.event(currentRun.id, 'approval.decided', `Tier 3 request approved for ${updated.method} ${updated.origin}.`, {
        approvalId: updated.id, assignmentId: updated.assignmentId, decision: 'approved', decidedBy: 'operator',
      })
      this.grantApprovalLease(currentRun, {
        origin: updated.origin,
        method: updated.method,
        pathAndQuery: updated.pathAndQuery,
        leaseScope: 'route',
        personaHandle: updated.personaHandle,
        crossPersona: Boolean(leaseOptions?.crossPersona),
        sourceApprovalId: updated.id,
        createdBy: 'operator',
        ...(leaseOptions?.expiresInMs !== undefined ? { expiresInMs: leaseOptions.expiresInMs } : {}),
        ...(leaseOptions?.maxUses !== undefined ? { maxUses: leaseOptions.maxUses } : {}),
      })
      this.session.message(currentRun.id, currentRun.coordinatorId, 'kovo',
        `Tier 3 request approved: ${updated.method} ${updated.origin}${updated.pathAndQuery}`)
      return updated
    }, { behavior: 'immediate' })
  }

  // --- Run Creation, Workers, Scope Revocation, Reports & Commands ---

  createRun(input: Omit<z.output<typeof newRun>, 'approvalPolicy' | 'multiTrialEnabled' | 'allowWebSearch'> & { approvalPolicy?: ApprovalPolicy; multiTrialEnabled?: boolean; allowWebSearch?: boolean }) {
    return this.session.operate(input, () => {
      const project = this.projects.project(input.projectId)
      const goal = redact(input.goal)
      const capabilityTier: CapabilityTier = input.sourceMode === 'prepared' ? 0 : (input.capabilityTier ?? 1)
      const validPersonaIds = new Set(this.session.listProjectPersonas(project.id).map(p => p.id))
      const approvedPersonaIds = capabilityTier >= 2
        ? [...new Set((input.approvedPersonaIds ?? []).filter(pid => validPersonaIds.has(pid)))]
        : []
      const approvalPolicy: ApprovalPolicy = input.approvalPolicy ?? 'auto_review'
      const defaultReqs = project.environment === 'local-lab' ? defaultLabBudgetRequests : defaultPublicBudgetRequests
      const run = this.session.db.insert(tables.runs).values({
        id: randomUUID(),
        projectId: project.id,
        workspaceId: this.session.workspace.id,
        tenantId: normalizeTenantId(project.tenantId || 'default'),
        coordinatorId: randomUUID(),
        originalGoal: goal,
        goal,
        goalRevision: 0,
        scopeRevision: 0,
        phase: 'consent',
        status: 'waiting',
        sourceMode: input.sourceMode,
        capabilityTier,
        approvalPolicy,
        approvedEndpointPatterns: [],
        approvedPersonaIds,
        roundNo: 0,
        budgetUsd: input.budgetUsd ?? defaultBudgetUsd,
        budgetRequests: input.budgetRequests ?? defaultReqs ?? defaultBudgetRequests,
        spentUsd: 0,
        spentTokens: 0,
        spentRequests: 0,
        turnsUsed: 0,
        maxRpsPerOrigin: input.maxRpsPerOrigin ?? defaultMaxRpsPerOrigin,
        workerConcurrency: input.workerConcurrency ?? defaultWorkerConcurrency,
        workerMaxTurns: input.workerMaxTurns ?? defaultWorkerMaxTurns,
        dynamicStepBudget: null,
        multiTrialEnabled: input.multiTrialEnabled ?? true,
        allowWebSearch: input.allowWebSearch ?? true,
        phase0CompletedAt: null,
        candidates: [],
        approved: [],
        authOrigins: [],
        assetOrigins: [],
        environmentMode: deriveDefaultEnvironmentMode(project.environment, capabilityTier, approvalPolicy),
        routeDenylist: [],
        createdAt: Date.now(),
      }).returning().get()
      for (const [handle, role] of [
        ['coordinator', 'coordinator'],
        ['verifier', 'verifier'],
        ['broker', 'system'],
        ['canary', 'system'],
      ] as const) {
        this.upsertBoardMember(run, {
          handle,
          role,
          sessionId: handle === 'coordinator' ? run.coordinatorId : `system:${handle}`,
          state: 'waiting',
          sourceOrigins: [],
        })
      }
      this.session.event(run.id, 'run.created', 'Run created.', {
        capabilityTier,
        approvalPolicy: run.approvalPolicy,
        sourceMode: input.sourceMode,
      })
      const goalMessageId = this.session.message(run.id, run.coordinatorId, 'operator', goal)
      this.updateRun(run.id, { reviewPlan: { status: 'pending', goalMessageId } })
      return { id: run.id }
    })
  }

  claimAssignment(input: ClaimAssignmentInput): ClaimHandle | null {
    return claimAssignmentHandle({
      worker: id => this.worker(id), workerList: r => this.workerList(r), updateWorker: (id, s) => this.updateWorker(id, s),
      event: (r, k, m, d) => this.session.event(r, k, m, d), transaction: (fn, o) => this.session.transaction(fn, o), run: id => this.run(id),
    }, input)
  }

  private retainAccessVerification(run: Run, origin: string, worker: Assignment, source: Evidence, receipt: Evidence) {
    if (source.goalRevision !== run.goalRevision || receipt.goalRevision !== run.goalRevision ||
      source.scopeRevision > receipt.scopeRevision || receipt.scopeRevision > run.scopeRevision ||
      source.createdAt > receipt.createdAt) return
    const restricted = (() => {
      try {
        return restrictAccessVerification(this.findings.artifact(run.id, receipt.id).content, this.findings.artifact(run.id, source.id), origin)
      } catch {
        return undefined
      }
    })()
    if (!restricted) return

    const operation = reportAccessOperation + run.scopeRevision
    const existing = this.findings.assignmentEvidence(worker.id, operation)
    const evidence = existing ?? this.findings.addArtifact(run, worker, 'verification', 'Access policy verification',
      JSON.stringify({ ...restricted.receipt, verifiedAt: new Date(receipt.createdAt).toISOString() }, null, 2), operation)
    if (!existing) this.session.event(run.id, 'evidence.restricted', 'Preserved the independent access verification for the current scope.', {
      assignmentId: worker.id, artifactId: evidence.id, sourceArtifactId: receipt.id, scopeRevision: run.scopeRevision,
    })
    return {
      sourceId: source.id, receiptId: receipt.id, evidenceId: evidence.id, origin,
      checks: restricted.receipt.checks, recordedAt: restricted.recordedAt,
    }
  }

  writeReport(run: Run, partial: boolean) {
    const snapshot = this.runDetail(run.id)
    const scope = run.candidates.filter(candidate => run.approved.includes(candidate.id))
    const approvedOrigins = new Set(scope.map(asset => asset.origin))
    // Provenance rule: IdP/auth and CDN/asset hops are benign infrastructure. They may appear in a
    // recorded redirect chain or source set without invalidating a valid targetOrigins finding.
    const provenancePolicy = this.scopePolicy(run)
    const provenanceOrigins = provenanceOriginsFor(provenancePolicy)
    const provenanceAllowed = (origin: string) =>
      approvedOrigins.has(origin) || provenanceOrigins.has(normalizeScopeOrigin(origin) ?? origin)
    const currentEvidence = new Set<string>()
    const retainedAccess = new Map<string, NonNullable<ReturnType<RunsRepository['retainAccessVerification']>>>()
    const gaps: string[] = []
    const plan = run.reviewPlan
    const selection = plan?.status === 'ready' ? { checks: plan.checks, source: plan.source } : plan?.previous
    if (plan?.status === 'pending' && plan.previous) gaps.push('A revised check plan was pending for this approval.')

    // Non-tainted facts set for transitive chain validation
    const taintedFactIds = new Set(snapshot.facts.filter(f => f.tainted).map(f => f.id))
    const validFactCount = snapshot.facts.filter(f => !f.tainted && approvedOrigins.has(f.origin)).length

    // Collect valid evidence from non-revoked assignments
    for (const item of snapshot.evidence) {
      if (item.goalRevision === run.goalRevision && item.scopeRevision <= run.scopeRevision) {
        currentEvidence.add(item.id)
      }
    }

    const coverage = scope.map(asset => {
      const { analysis, verification } = assessmentAssignments(snapshot.assignments, asset.id, run.goalRevision)
      const analyzed = analysis?.status === 'complete' ? analysis : undefined
      const verified = verification?.status === 'complete' ? verification : undefined
      const done = verified ?? analyzed
      const evList = snapshot.evidence.filter(item =>
        (item.assignmentId === analyzed?.id || item.assignmentId === verified?.id) &&
        !item.operationId?.startsWith(reportAccessOperation))
      const artifact = evList.findLast(item => item.assignmentId === done?.id &&
        (verified ? item.kind === 'verification' : ['observation', 'access-policy'].includes(item.kind)))
      const access = evList.findLast(item => item.assignmentId === analyzed?.id && item.kind === 'access-policy')

      if (analyzed && this.findings.brokerOrigins(analyzed).some(origin => !provenanceAllowed(origin))) {
        const reason = 'A source in the recorded redirect chain is no longer approved.'
        const retained = verified?.inputAssignmentId === analyzed.id && access && artifact
          ? this.retainAccessVerification(run, asset.origin, verified, access, artifact) : undefined
        if (retained) retainedAccess.set(asset.id, retained)
        const checks: CheckCoverage[] = (verified?.checks ?? []).filter(check => check.id !== 'access-policy' || !retained).map(check => ({
          ...check, observed: null,
          status: check.status === 'untested' ? 'untested' : 'inconclusive',
          reason: check.status === 'untested' ? untestedReason : check.id === 'access-policy'
            ? 'The saved verification does not support a separate access policy result.' : reason,
        }))
        if (retained) checks.push(...retained.checks)
        if (selection) {
          for (const check of untestedCoverage(asset, selection)) {
            if (!checks.some(saved => saved.id === check.id && saved.caseId === check.caseId)) checks.push(check)
          }
        }
        const status = 'Inconclusive. ' + reason
        gaps.push(asset.origin + ' · ' + status)
        for (const r of inconclusiveReasons(retained?.checks ?? [])) gaps.push(asset.origin + ' · ' + r)
        return {
          origin: asset.origin,
          status: retained?.checks.some(check => check.status === 'met' || check.status === 'gap')
            ? 'Access policy reviewed. Response checks inconclusive.' : status,
          evidenceId: retained?.evidenceId ?? null,
          ...(retained ? { accessEvidence: { id: retained.sourceId, recordedAt: retained.recordedAt } } : {}),
          ...(checks.length ? { checks } : {}),
        }
      }

      const derived = evList.findLast(item => item.assignmentId === analyzed?.id && item.kind === 'analysis')
      const status = verified?.outcome ?? (analyzed ? 'Analysis complete. Verification pending.' : 'Pending review')
      const checks = verified ? verified.checks : selection && untestedCoverage(asset, selection)
      if (!verified || !artifact) {
        gaps.push(asset.origin + ' · ' + status)
      } else if (verified.checks) {
        for (const r of inconclusiveReasons(verified.checks)) gaps.push(asset.origin + ' · ' + r)
      } else if (status.startsWith('Inconclusive')) {
        gaps.push(asset.origin + ' · ' + status)
      }
      return {
        origin: asset.origin,
        status,
        evidenceId: artifact?.id ?? null,
        analysisEvidenceId: derived?.id,
        ...(access ? { accessEvidence: { id: access.id, recordedAt: asset.accessPolicy?.recordedAt } } : {}),
        ...(checks ? { checks } : {}),
      }
    })

    // Filter findings strictly by current approved scope & non-tainted provenance
    const results = this.session.db.select().from(tables.findings).where(and(
      eq(tables.findings.runId, run.id), eq(tables.findings.goalRevision, run.goalRevision),
    )).all().flatMap(row => {
      const { assetId, checkId, caseId, findingKind, sourceOrigins, replaySpecId } = row
      const finding: Finding & FindingProvenanceFields = {
        ...row.finding,
        verificationTier: row.verificationTier ?? row.finding.verificationTier,
        fingerprintHash: row.fingerprintHash ?? row.finding.fingerprintHash,
        supersededByFindingId: row.supersededByFindingId ?? row.finding.supersededByFindingId,
        counterevidence: row.counterevidence ?? row.finding.counterevidence,
        confidenceRationale: row.confidenceRationale ?? row.finding.confidenceRationale,
        severityChangeConditions: row.severityChangeConditions ?? row.finding.severityChangeConditions,
        ...(row.codeLocations?.length ? { codeLocations: row.codeLocations } : row.finding.codeLocations?.length ? { codeLocations: row.finding.codeLocations } : {}),
        provenance: row.provenance,
        ...(row.parentFindingIds?.length ? { parentFindingIds: row.parentFindingIds } : {}),
        verificationStatus: row.verificationClass,
      }
      if (!isActiveFinding(finding)) return []
      const isStaticVerified = finding.status === 'static_verified' || finding.verificationTier === 'static_verified'
      if (!isStaticVerified) {
        if (!run.approved.includes(assetId) || !approvedOrigins.has(finding.origin)) return []
        if (sourceOrigins.some(o => !provenanceAllowed(o))) return []
      } else {
        // Static-verified findings may reference approved origins or synthetic 'https://static-analysis.invalid'
        const nonSynthetic = sourceOrigins.filter(o => o !== 'https://static-analysis.invalid')
        if (nonSynthetic.some(o => !provenanceAllowed(o))) return []
      }
      if (finding.chainFactIds?.some(fid => taintedFactIds.has(fid))) return []
      if (!finding.evidenceIds.length && !(finding.exchangeIds?.length)) return []
      if (findingKind === 'multi_step_chain') {
        return [{ ...finding, findingKind, replaySpecId: replaySpecId ?? finding.replaySpecId }]
      }
      if (finding.evidenceIds.every(eid => currentEvidence.has(eid))) return [finding]
      const retained = retainedAccess.get(assetId)
      const check = finding.check
      if (!retained || checkId !== 'access-policy' || finding.status !== 'confirmed' || finding.origin !== retained.origin ||
        check?.id !== 'access-policy' || check.caseId !== caseId || finding.evidenceIds.length !== 2 ||
        !finding.evidenceIds.includes(retained.sourceId) || !finding.evidenceIds.includes(retained.receiptId)) return []
      const verified = retained.checks.find(item => item.caseId === caseId && item.status === 'gap')
      if (!verified || verified.observed !== check.observed || verified.expected !== check.expected) return []
      return [{ ...finding, evidenceIds: [retained.sourceId, retained.evidenceId] }]
    })

    const deduplicated = deduplicateChainFindings(results)
    const { findings: finalFindings } = collapseBaselineHeaderFindings(deduplicated)
    // v6 report contract: only runtime-confirmed items count; static/open-proof-gap items are
    // surfaced separately as advisories and can never become recall/precision TPs.
    const reportProvenance = buildProvenanceReport(finalFindings as (Finding & FindingProvenanceFields)[])

    const currentSteps = snapshot.chainSteps.filter(s => s.goalRevision === run.goalRevision)
    const stepMetrics = summarizeReportChainSteps(currentSteps)
    const chainStepsCompleted = stepMetrics.completed
    const chainStepsUntested = stepMetrics.untested
    if (chainStepsUntested > 0) {
      gaps.push(`${chainStepsUntested} planned investigation ${chainStepsUntested === 1 ? 'step remained' : 'steps remained'} untested when this report was saved.`)
    }
    if (stepMetrics.tainted > 0) {
      gaps.push(`${stepMetrics.tainted} chain ${stepMetrics.tainted === 1 ? 'step was' : 'steps were'} omitted due to mid-run scope revocation.`)
    }
    if (!scope.length) gaps.push('No approved hosts in this report.')

    const threatModelEntries = snapshot.threatModel?.entries.filter(e => approvedOrigins.has(e.origin))
    const owaspCoverage = snapshot.coverageEntries
      .filter(c => c.goalRevision === run.goalRevision && approvedOrigins.has(c.origin))
      .map(c => ({
        origin: c.origin,
        category: c.category,
        status: c.status,
        summary: c.summary,
        ...(c.enforcingControl ? { enforcingControl: c.enforcingControl } : {}),
        ...(c.proofGapReason ? { proofGapReason: c.proofGapReason } : {}),
        ...(c.linkedFindingId ? { linkedFindingId: c.linkedFindingId } : {}),
      }))
    const openProofGaps = snapshot.openProofGaps
      .filter(c => approvedOrigins.has(c.origin))
      .map(c => ({
        origin: c.origin,
        category: c.category,
        summary: c.summary,
        proofGapReason: c.proofGapReason || c.summary,
      }))
    const includedFindingIds = new Set(finalFindings.map(f => f.id))
    const patchProposals: PatchProposalSummary[] = snapshot.patchProposals
      .filter(p => includedFindingIds.has(p.findingId))
      .map(p => ({
        id: p.id,
        findingId: p.findingId,
        repo: p.repo,
        status: p.status,
        callerCompatibility: p.callerCompatibility,
        diff: p.diff,
        codeLocations: p.codeLocations,
        reviewNotes: p.reviewNotes,
        dynamicRetestVerdict: p.dynamicRetestVerdict,
        createdAt: p.createdAt,
        updatedAt: p.updatedAt,
      }))

    const body: ReportBody & ReportProvenanceSurface = {
      goal: run.goal,
      capabilityTier: run.capabilityTier,
      scope: scope.map(({ accessPolicy: _ap, ...asset }) => asset),
      scopeRevision: run.scopeRevision,
      goalRevision: run.goalRevision,
      ...(selection ? { selectedChecks: selection } : {}),
      ...(threatModelEntries?.length ? { threatModel: threatModelEntries } : {}),
      ...(owaspCoverage.length ? { owaspCoverage } : {}),
      ...(openProofGaps.length ? { openProofGaps } : {}),
      ...(patchProposals.length ? { patchProposals } : {}),
      metrics: {
        turnsUsed: run.turnsUsed,
        requestsUsed: run.spentRequests,
        factsRecorded: validFactCount,
        chainStepsCompleted,
        chainStepsUntested,
        spentUsd: Number(run.spentUsd.toFixed(4)),
        spentTokens: run.spentTokens,
      },
      coverage,
      findings: finalFindings,
      provenanceCounts: reportProvenance.provenanceCounts,
      confirmedFindings: reportProvenance.confirmedFindings,
      advisories: reportProvenance.advisories,
      gaps,
    }

    return this.session.transaction(() => {
      const reportId = randomUUID()
      const maxVersion = this.session.db.select({ value: sql<number>`COALESCE(MAX(${tables.reports.version}), 0)` })
        .from(tables.reports).where(eq(tables.reports.runId, run.id)).get()
      const version = Number(maxVersion?.value ?? 0) + 1
      this.session.db.insert(tables.reports).values({ id: reportId, runId: run.id, partial, body, version, createdAt: Date.now() }).run()
      this.session.event(run.id, partial ? 'report.partial' : 'report.complete',
        partial ? 'Partial report created.' : 'Complete report created.',
        { reportId, version, phase: run.phase, status: run.status })
      return reportId
    }, { behavior: 'immediate' })
  }

  command(input: RunCommand, canUseModel = true) {
    return this.session.operate(input, () => {
      const run = this.run(input.runId)
      switch (input.action) {
        case 'discover':
          this.discover(run)
          break
        case 'scope':
          this.setScope(run, input)
          break
        case 'candidate': {
          if (run.phase === 'complete') throw new Error('Add the host to the project for the next run.')
          if (run.candidates.some(candidate => candidate.origin === input.candidate.origin)) {
            throw new Error('This host is already in the inventory.')
          }
          const asset = this.projects.saveCandidate(run.projectId, input.candidate, false)
          const discovery = this.workerList(run.id).find(worker => worker.phase === 'discovery' && worker.assetId === null)
          const source = discovery && this.recordInventory(run, discovery, 'Candidate source', [asset])
          const candidate = source ? { ...asset, sourceEvidenceId: source.id } : asset
          this.updateRun(run.id, { candidates: [...run.candidates, candidate] })
          this.session.event(run.id, 'asset.candidate', 'Added a candidate host awaiting scope review.', {
            id: asset.id, origin: asset.origin, actorId: this.session.workspace.actorId, sourceEvidenceId: source?.id,
          })
          break
        }
        case 'revise':
          this.revise(run, input.goal)
          break
        case 'message': {
          // Mirror operator text onto the board (defaulting plain text to @coordinator) while
          // keeping the legacy coordinator thread fully functional for v2–v4 compatibility.
          try {
            const allowed = this.boardHandleAllowList(run.id)
            const parsed = parseBoardMentions(input.message).filter(handle => allowed.has(handle) || handle === 'all')
            const targets = parsed.length ? parsed : ['coordinator']
            this.postBoardMessage(run, {
              authorHandle: 'operator',
              authorRole: 'operator',
              kind: targets.length === 1 && targets[0] === 'coordinator' ? 'note' : 'handoff',
              body: input.message,
              mentions: targets,
              sourceOrigins: [...this.approvedOriginsFor(run)],
            })
          } catch {
            // Board mirroring is advisory; legacy operator messaging must never regress.
          }
          const questionId = this.session.message(run.id, run.coordinatorId, 'operator', input.message)
          this.session.event(run.id, 'coordinator.message', 'Coordinator message received.')
          if (run.status !== 'running') {
            const workers = this.workerList(run.id)
            const history = workerHistory(run, workers)
            const count = workers.filter(worker => worker.status === 'complete' && !history.has(worker.id)).length
            const complete = count === 1 ? '1 assignment is complete.' : `${count} assignments are complete.`
            this.session.message(run.id, run.coordinatorId, 'kovo',
              `The run is ${run.status}. ${complete} See Workflow for the next available action.`, questionId)
          } else if (!canUseModel) {
            this.session.message(run.id, run.coordinatorId, 'kovo',
              'This run needs a configured model profile. Open Settings to add a model profile.', questionId)
          }
          break
        }
        case 'board_post': {
          const allowed = this.boardHandleAllowList(run.id)
          const parsed = [...new Set((input.mentions ?? parseBoardMentions(input.body))
            .map(handle => normalizeBoardHandle(handle))
            .filter((handle): handle is string => Boolean(handle)))]
          const mentions = parsed.filter(handle => allowed.has(handle) || handle === 'all')
          const rejected = parsed.filter(handle => !allowed.has(handle) && handle !== 'all')
          if (rejected.length) throw new Error(`Cannot mention unknown board handle @${rejected[0]}.`)
          this.postBoardMessage(run, {
            authorHandle: 'operator',
            authorRole: 'operator',
            kind: input.kind ?? (mentions.some(handle => handle !== 'coordinator') ? 'handoff' : 'note'),
            body: input.body,
            mentions,
            replyToSeq: input.replyToSeq ?? null,
            sourceOrigins: [...this.approvedOriginsFor(run)],
          })
          break
        }
        case 'retire_member': {
          const member = this.boardMember(run.id, input.handle)
          if (!member) throw new Error('Board member not found.')
          if (member.role === 'coordinator') throw new Error('The coordinator cannot be retired.')
          this.retireBoardMember(run, member.handle, 'Retired by operator.')
          break
        }
        case 'inject_hint': {
          if (run.phase === 'complete') throw new Error('Cannot inject a hint into a completed run.')
          const cleanHint = redact(input.hint)
          const targetAsset = input.targetAssetId
            ? run.candidates.find(c => c.id === input.targetAssetId && run.approved.includes(c.id))
            : run.candidates.find(c => run.approved.includes(c.id))
          this.session.message(run.id, run.coordinatorId, 'operator', `Steering hint: ${cleanHint}`)
          if (targetAsset) {
            this.addChainStep(run, {
              title: `Operator hint · ${new URL(targetAsset.origin).hostname}`,
              hypothesis: cleanHint,
              category: 'misconfig-exposure',
              priority: 95,
              targetAssetIds: [targetAsset.id],
              sourceOrigins: [targetAsset.origin],
            })
          }
          this.session.event(run.id, 'hint.injected', 'Operator steering hint queued for the planner.', {
            hint: cleanHint, targetAssetId: targetAsset?.id ?? null,
          })
          break
        }
        case 'decide_approval':
          this.decideApproval(run, input.approvalId, input.decision, input.scope, {
            expiresInMs: input.expiresInMs,
            maxUses: input.maxUses,
            crossPersona: input.crossPersona,
          })
          break
        case 'set_approval_policy':
          this.setApprovalPolicy(run, input.approvalPolicy)
          break
        case 'approve_similar_endpoint':
          this.approveSimilarEndpoint(run, input.approvalId)
          break
        case 'approve_all_pending':
          this.approveAllPending(run)
          break
        case 'revoke_approval_lease': {
          this.revokeApprovalLease(run, input.leaseId)
          break
        }
        case 'extend_approval_lease': {
          this.extendApprovalLease(run, input.leaseId, {
            ...(input.extendMs !== undefined ? { extendMs: input.extendMs } : {}),
            ...(input.addUses !== undefined ? { addUses: input.addUses } : {}),
          })
          break
        }
        case 'remove_approved_pattern':
          this.removeApprovedPattern(run, {
            origin: input.origin,
            method: input.method,
            pathPattern: input.pathPattern,
            scopeRevision: input.scopeRevision,
          })
          break
        case 'rename_run':
          this.renameRun(run, input.label)
          break
        case 'cancel_step': {
          const step = this.session.db.select().from(tables.chainSteps).where(and(
            eq(tables.chainSteps.runId, run.id), eq(tables.chainSteps.id, input.stepId),
          )).get()
          if (!step) throw new Error('Chain step not found.')
          this.updateChainStep(step.id, { status: 'canceled', assignedWorkerId: null })
          if (step.assignedWorkerId) {
            this.updateWorker(step.assignedWorkerId, { status: 'canceled', outcome: 'Canceled by operator.', lease: null, leaseExpiresAt: null })
          }
          this.session.event(run.id, 'chain_step.canceled', `Canceled step #${step.seq}: ${step.title}`, { stepId: step.id })
          break
        }
        case 'raise_budget': {
          if (['complete', 'stopped', 'failed'].includes(run.status)) {
            throw new Error('Cannot revise budget after a run has ended.')
          }
          const patch: Partial<Run> = {}
          if (input.budgetUsd !== undefined) {
            if (input.budgetUsd <= run.spentUsd) throw new Error('New USD budget must exceed current spend.')
            patch.budgetUsd = input.budgetUsd
          }
          if (input.budgetRequests !== undefined) {
            if (input.budgetRequests !== 0 && input.budgetRequests <= run.spentRequests) {
              throw new Error('New request cap must be 0 (unlimited) or exceed current requests used.')
            }
            patch.budgetRequests = input.budgetRequests
          }
          if (input.maxRpsPerOrigin !== undefined) {
            patch.maxRpsPerOrigin = input.maxRpsPerOrigin
          }
          if (Object.keys(patch).length > 0) {
            this.updateRun(run.id, patch)
          }
          const updated = this.run(run.id)
          const stillExceeded = updated.spentUsd >= updated.budgetUsd ||
            (updated.budgetRequests > 0 && updated.spentRequests >= updated.budgetRequests)
          const resumed = Boolean(
            input.resume &&
            !stillExceeded &&
            (run.status === 'budget_paused' || run.status === 'paused'),
          )
          if (resumed) {
            this.setStatus(updated, 'running')
          }
          this.session.event(run.id, 'budget.raised', 'Run budget updated.', { ...patch, resumed })
          break
        }
        case 'retest_finding': {
          const row = this.session.db.select().from(tables.findings).where(and(
            eq(tables.findings.runId, run.id), eq(tables.findings.id, input.findingId),
          )).get()
          if (!row) throw new Error('Finding not found.')
          if (!row.replaySpecId) throw new Error('Only findings with a Declarative Replay Spec support one-click Verify Fix retest.')
          const specRow = this.findings.getReplaySpec(run.id, row.replaySpecId)
          const approvedOrigins = new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin))
          const retestPolicy = this.scopePolicy(run)
          if (specRow.sourceOrigins.some(o =>
            !approvedOrigins.has(o) && !isProvenanceOriginAllowed(retestPolicy, o))) {
            throw new Error('Cannot retest because one or more origins in this replay spec are no longer in approved scope.')
          }
          const asset = run.candidates.find(c => c.id === row.assetId)
          // kovo-cap: render:worker title preview
          const worker = this.makeWorker(run, 'retest', asset, `Verify Fix · ${row.finding.title.slice(0, 80)}`,
            `Re-run declarative replay spec ${specRow.id} to verify whether "${row.finding.title}" is fixed.`, {
              stepId: row.id,
              sourceOrigins: specRow.sourceOrigins,
            })
          this.session.event(run.id, 'retest.queued', `Queued Verify Fix retest for "${row.finding.title}".`, {
            findingId: row.id, replaySpecId: specRow.id, assignmentId: worker.id,
          })
          break
        }
        case 'pause':
          if (run.status !== 'running') throw new Error('Only running work can be paused.')
          this.setStatus(run, 'paused')
          this.session.event(run.id, 'run.paused', 'Run paused.')
          break
        case 'stop':
          if (isTerminalRunStatus(run.status)) throw new Error('This run has already ended.')
          this.setStatus(run, 'stopped')
          this.writeReport(this.run(run.id), true)
          break
        case 'resume':
          if (run.phase === 'complete' || run.status === 'complete') {
            throw new Error('Completed runs cannot be resumed.')
          }
          if (!canResumeRun(run)) {
            throw new Error(isTerminalRunStatus(run.status) ? 'Stopped or failed runs are terminal and cannot be resumed.' : 'This run is not paused.')
          }
          if (run.status === 'budget_paused' && (run.spentUsd >= run.budgetUsd || (run.budgetRequests > 0 && run.spentRequests >= run.budgetRequests))) {
            throw new Error('Raise the run budget before resuming a budget-paused run.')
          }
          this.setStatus(run, ['consent', 'review'].includes(run.phase) ? 'waiting' : 'running')
          this.session.event(run.id, 'run.resumed', 'Run resumed.')
          break
      }
      return { id: run.id }
    })
  }
}

/** W2-D narrow runs port: run reads, run commands, approval blast-radius preview and run labels of one `RunsRepository`. */
export type RunsRepo = Pick<RunsRepository, 'run' | 'command' | 'previewApprovalBlastRadius' | 'listProjectRunLabels'>

export function runsRepo(owner: { readonly runsRepo: RunsRepository }): RunsRepo {
  const repo = owner.runsRepo
  return Object.freeze({
    run: repo.run.bind(repo), command: repo.command.bind(repo),
    previewApprovalBlastRadius: repo.previewApprovalBlastRadius.bind(repo), listProjectRunLabels: repo.listProjectRunLabels.bind(repo),
  })
}

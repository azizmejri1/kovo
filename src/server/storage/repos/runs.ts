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
 * Approval decisions, board-post admission, command handlers, and run-detail/report projections are
 * free functions (`runs-approval-decisions.ts`, `runs-board.ts`, `runs-commands.ts`, `runs-report.ts`)
 * reached through the `RunsFacadeHost` port (`runs-host.ts`) this class binds once.
 *
 * Strictly acyclic: depends only on `store-session.ts` plus type-only collaborator references to
 * `ProjectsRepository` and `FindingsRepository` (never imports `store.ts`).
 */
import { randomUUID } from 'node:crypto'
import { and, asc, desc, eq, inArray, sql } from 'drizzle-orm'
import type { z } from 'zod'
import {
  defaultBudgetRequests, defaultBudgetUsd, defaultLabBudgetRequests, defaultMaxRpsPerOrigin,
  defaultPublicBudgetRequests, defaultWorkerConcurrency, defaultWorkerMaxTurns,
  type ApprovalPolicy, type ApprovalScope, type ApprovedEndpointPattern,
  type CapabilityTier, type Finding, type ReportBody, type RunCommand, type newRun,
} from '../../../domain.ts'
import { canResumeRun, isTerminalRunStatus } from '../../run-status.ts'
import {
  buildProvenanceReport, collapseBaselineHeaderFindings, deduplicateChainFindings,
  type FindingProvenanceFields, type ReportProvenanceSurface,
} from '../../../report-summary.ts'
import { inspectApprovalPathGlobs } from '../../approval-pattern.ts'
import type { ApprovalDecisionKind, ApprovalFailSafeReason, ApprovalRiskLevel } from '../../core/ports/storage-upward.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import { claimAssignment as claimAssignmentHandle, type ClaimAssignmentInput, type ClaimHandle } from './runs-claim.ts'
import { normalizeScopeOrigin, provenanceOriginsFor } from '../../core/scope/policy.ts'
import {
  evidenceTitle, normalizeTenantId,
  resolvePageLimit, resolvePageOffset, type ApprovalRequest, type Assignment,
  type BoardMessageRow, type DbSession, type ExchangeSummary, type PaginationOptions, type Run,
  type RunDetailOptions, type RunShellIndexEntry, type RunShellSummary, type SerializableFact,
  type SerializableReplaySpecRow,
} from '../store-session.ts'
import { NON_TERMINAL_ASSIGNMENT_STATUSES, terminalAssignmentOutcome, deriveDefaultEnvironmentMode } from './runs-lifecycle.ts'
import { RunsScopeRepository } from './runs-scope.ts'
import { decideApprovalRequest, recordAutoApprovalAudit, type AutoApprovalDecisionInput } from './runs-approval-decisions.ts'
import { resolveBoardPost, seedRunBoardMembers, type BoardPostInput } from './runs-board.ts'
import {
  addCandidateCommand, boardPostCommand, cancelStepCommand, injectHintCommand, operatorMessageCommand,
  raiseBudgetCommand, retestFindingCommand,
} from './runs-commands.ts'
import type { RunsFacadeHost } from './runs-host.ts'
import { VerificationLeadsRepository } from './verification-leads.ts'
import {
  buildReportCoverage, reportChainStepMetrics, reportOwaspCoverage, reportPatchProposals, runDetailExchangeColumns, runDetailFindings,
  runDetailPaging, selectReportFindings, type RetainedAccessVerification,
} from './runs-report.ts'

export interface ApprovalAuditFields {
  originalJudgeDecision: ApprovalDecisionKind | null
  originalRiskLevel: ApprovalRiskLevel | null
  hostFloor: ApprovalRiskLevel | null
  failSafeReason: ApprovalFailSafeReason | null
}

export type ApprovalRequestWithAudit = ApprovalRequest & ApprovalAuditFields

/**
 * Live (non-superseded, non-dismissed) stored verification leads as run-detail `leads` rows, in the persisted-lead
 * shape `projectRunLeads` reads (secret-free: no severity, no bodies; exchange ids only). Ids match the Leads tab's
 * `lead:<leadId>` projection so a lead is one identity on every surface.
 */
function runDetailStoredLeads(session: DbSession, runId: string) {
  return new VerificationLeadsRepository(session).listVerificationLeadsForRun(runId)
    .filter(l => l.operatorDisposition !== 'dismissed')
    .map(l => ({
      id: `lead:${l.id}`, leadId: l.id, findingId: null, origin: l.origin,
      title: `Unverified ${l.vulnClass} lead on ${l.method} ${l.pathTemplate}`,
      rejectCode: l.rejectCode ?? l.admitClass, missingFact: l.missingFact, witnessKind: l.witnessKind,
      exchangeIds: [...l.exchangeIds], state: 'open' as const, createdAt: l.createdAt,
    }))
}

export class RunsRepository extends RunsScopeRepository {
  private facadeHost?: RunsFacadeHost

  /** `RunsFacadeHost` of late-bound arrows for the free-function sub-modules, built once per repository. */
  private get host(): RunsFacadeHost {
    return this.facadeHost ??= Object.freeze<RunsFacadeHost>({
      session: this.session, projects: this.projects, findings: this.findings,
      run: (...a) => this.run(...a), updateRun: (...a) => this.updateRun(...a), setStatus: (...a) => this.setStatus(...a),
      scopePolicy: (...a) => this.scopePolicy(...a), approvedOriginsFor: (...a) => this.approvedOriginsFor(...a),
      workerList: (...a) => this.workerList(...a), updateWorker: (...a) => this.updateWorker(...a),
      makeWorker: (...a) => this.makeWorker(...a), recordInventory: (...a) => this.recordInventory(...a),
      addChainStep: (...a) => this.addChainStep(...a), updateChainStep: (...a) => this.updateChainStep(...a),
      boardMember: (...a) => this.boardMember(...a), boardHandleAllowList: (...a) => this.boardHandleAllowList(...a),
      cleanBoardBody: (...a) => this.cleanBoardBody(...a),
      upsertBoardMember: (...a) => this.upsertBoardMember(...a), retireBoardMember: (...a) => this.retireBoardMember(...a),
      postBoardMessage: (...a) => this.postBoardMessage(...a),
      writeApprovalAuditColumns: (...a) => this.writeApprovalAuditColumns(...a),
      getApprovalRequest: (...a) => this.getApprovalRequest(...a), listApprovalRequests: (...a) => this.listApprovalRequests(...a),
      grantApprovalLease: (...a) => this.grantApprovalLease(...a),
      applyRouteOrPrefixApproval: (...a) => this.applyRouteOrPrefixApproval(...a),
    })
  }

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

  postBoardMessage(runOrId: Run | string, input: BoardPostInput, secrets: readonly NamedSecret[] = []): BoardMessageRow {
    const run = typeof runOrId === 'string' ? this.run(runOrId) : runOrId
    const { authorHandle, mentions, sourceOrigins, body } = resolveBoardPost(this.host, run, input, secrets)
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
    const pageFor = (s?: PaginationOptions): PaginationOptions => {
      const limit = s?.limit ?? options?.limit
      const offset = s?.offset ?? options?.offset
      return { ...(limit !== undefined ? { limit } : {}), ...(offset !== undefined ? { offset } : {}) }
    }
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
    // BH1-06: every tainted fact id, never sliced to the (possibly capped) `facts` page above.
    const taintedFactIds = this.session.db.select({ id: tables.facts.id }).from(tables.facts)
      .where(and(eq(tables.facts.runId, runId), eq(tables.facts.tainted, true))).all().map(f => f.id)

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

    const exchangeColumns = runDetailExchangeColumns()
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
    const findings = runDetailFindings(findingsRows)
    const provenanceCounts = buildProvenanceReport(findings as (Finding & FindingProvenanceFields)[]).provenanceCounts
    // The SAME live `verification_leads` rows the Leads tab lists, and the SAME rollup count every run summary shows.
    const leads = runDetailStoredLeads(this.session, runId)
    const leadsCount = this.findings.rollupFindingCountsByRunIds([runId]).get(runId)?.leadsCount ?? leads.length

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

    const paging = runDetailPaging(this.host, runId, options)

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
      taintedFactIds,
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
      leads,
      leadsCount,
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

  /** Append an audit-only (never an authorization source) row for an automatic Tier-3 decision. */
  recordAutoApprovalDecision(run: Run, assignment: Assignment, input: AutoApprovalDecisionInput): ApprovalRequestWithAudit {
    return recordAutoApprovalAudit(this.host, run, assignment, input)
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
    leaseOptions?: {
      expiresInMs?: number | undefined
      maxUses?: number | undefined
      crossPersona?: boolean | undefined
    },
  ): ApprovalRequest {
    return decideApprovalRequest(this.host, run, approvalId, decision, scope, leaseOptions)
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
      seedRunBoardMembers(this.host, run)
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
    const retainedAccess = new Map<string, RetainedAccessVerification>()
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

    const coverage = buildReportCoverage(this.host, run, snapshot, scope, selection, gaps, provenanceAllowed, retainedAccess)

    // Filter findings strictly by current approved scope & non-tainted provenance
    const results = selectReportFindings(
      this.host, run, approvedOrigins, provenanceAllowed, taintedFactIds, currentEvidence, retainedAccess)

    // BH1-04: persist the filtered rows UNMERGED. Chain dedup + header collapse happen at read time in
    // the triage-aware `projectRunFindings`, so one row's operator triage can never hide its whole group.
    // The merged view only feeds the save-time provenance tallies.
    const { findings: mergedFindings } = collapseBaselineHeaderFindings(deduplicateChainFindings(results))
    // v6 report contract: only runtime-confirmed items count; static/open-proof-gap items are
    // surfaced separately as advisories and can never become recall/precision TPs.
    const reportProvenance = buildProvenanceReport(mergedFindings as (Finding & FindingProvenanceFields)[])

    const { chainStepsCompleted, chainStepsUntested } = reportChainStepMetrics(snapshot, run, gaps)
    if (!scope.length) gaps.push('No approved hosts in this report.')

    const threatModelEntries = snapshot.threatModel?.entries.filter(e => approvedOrigins.has(e.origin))
    const owaspCoverage = reportOwaspCoverage(snapshot, run, approvedOrigins)
    const openProofGaps = snapshot.openProofGaps
      .filter(c => approvedOrigins.has(c.origin))
      .map(c => ({
        origin: c.origin,
        category: c.category,
        summary: c.summary,
        proofGapReason: c.proofGapReason || c.summary,
      }))
    const patchProposals = reportPatchProposals(snapshot, results)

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
      findings: results,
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
        case 'candidate':
          addCandidateCommand(this.host, run, input)
          break
        case 'revise':
          this.revise(run, input.goal)
          break
        case 'message':
          operatorMessageCommand(this.host, run, input, canUseModel)
          break
        case 'board_post':
          boardPostCommand(this.host, run, input)
          break
        case 'retire_member': {
          const member = this.boardMember(run.id, input.handle)
          if (!member) throw new Error('Board member not found.')
          if (member.role === 'coordinator') throw new Error('The coordinator cannot be retired.')
          this.retireBoardMember(run, member.handle, 'Retired by operator.')
          break
        }
        case 'inject_hint':
          injectHintCommand(this.host, run, input)
          break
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
        case 'cancel_step':
          cancelStepCommand(this.host, run, input)
          break
        case 'raise_budget':
          raiseBudgetCommand(this.host, run, input)
          break
        case 'retest_finding':
          retestFindingCommand(this.host, run, input)
          break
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

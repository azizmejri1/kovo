/**
 * Runs repository, layer 8 of the class chain behind `RunsRepository` (`./runs.ts`): run artifacts —
 * threat models and graph digests — plus the LLM budget gate, worker provisioning, and review-plan
 * commits.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq, inArray } from 'drizzle-orm'
import {
  assessmentCheckTitles,
  defaultWorkerMaxTurns,
  type Candidate,
  type SelectedChecks,
  type ThreatModelSummary,
  type WorkerPhase,
} from '../../../domain.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import {
  type Assignment,
  type GraphDigest,
  type Run,
  type SerializableFact,
  type ThreatModel,
} from '../store-session.ts'
import { RunsApprovalPolicyRepository } from './runs-approval-policy.ts'
import type { RunsRepository } from './runs.ts'

export abstract class RunsArtifactsRepository extends RunsApprovalPolicyRepository {
  abstract writeReport(run: Run, partial: boolean): ReturnType<RunsRepository['writeReport']>

  // --- Threat Models, Chain Steps, Digests ---

  saveThreatModel(run: Run, entries: ThreatModelSummary[], summary: string): ThreatModel {
    this.assertTenantRun(run.id)
    const row = this.session.db
      .insert(tables.threatModels)
      .values({
        id: randomUUID(),
        runId: run.id,
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        entries,
        summary: redact(summary),
        createdAt: Date.now(),
      })
      .returning()
      .get()
    this.session.event(
      run.id,
      'threat_model.saved',
      `Threat model ranked ${entries.length} approved hosts.`,
      {
        threatModelId: row.id,
        scopeRevision: run.scopeRevision,
        hosts: entries.length,
      },
    )
    return row
  }

  latestThreatModel(runId: string, goalRevision?: number): ThreatModel | null {
    this.assertTenantRun(runId)
    const where =
      goalRevision !== undefined
        ? and(
            eq(tables.threatModels.runId, runId),
            eq(tables.threatModels.goalRevision, goalRevision),
          )
        : eq(tables.threatModels.runId, runId)
    return (
      this.session.db
        .select()
        .from(tables.threatModels)
        .where(where)
        .orderBy(desc(tables.threatModels.createdAt))
        .limit(1)
        .get() ?? null
    )
  }

  listDigests(runId: string, activeOnly = true): GraphDigest[] {
    this.assertTenantRun(runId)
    const where = activeOnly
      ? and(eq(tables.graphDigests.runId, runId), eq(tables.graphDigests.active, true))
      : eq(tables.graphDigests.runId, runId)
    return this.session.db
      .select()
      .from(tables.graphDigests)
      .where(where)
      .orderBy(desc(tables.graphDigests.createdAt))
      .all()
  }

  getDigest(runId: string, digestId: string) {
    this.run(runId)
    const digest = this.session.db
      .select()
      .from(tables.graphDigests)
      .where(and(eq(tables.graphDigests.runId, runId), eq(tables.graphDigests.id, digestId)))
      .get()
    if (!digest) throw new Error('Graph digest not found.')
    const coveredFacts = digest.coveredFactIds.length
      ? this.session.db
          .select()
          .from(tables.facts)
          .where(
            and(
              eq(tables.facts.runId, runId),
              eq(tables.facts.tainted, false),
              inArray(tables.facts.id, digest.coveredFactIds),
            ),
          )
          .all()
      : []
    return { digest, facts: coveredFacts as SerializableFact[] }
  }

  saveDigest(
    runId: string,
    input: {
      roundNo: number
      level: 'minor' | 'major'
      signatureHash: string
      summary: string
      coveredFactIds: string[]
      coveredAssignmentIds: string[]
      supersedeDigestIds?: string[]
    },
  ): GraphDigest {
    const digest = this.session.transaction(
      () => {
        const created = this.session.db
          .insert(tables.graphDigests)
          .values({
            id: randomUUID(),
            runId,
            roundNo: input.roundNo,
            level: input.level,
            signatureHash: input.signatureHash,
            summary: redact(input.summary),
            coveredFactIds: [...new Set(input.coveredFactIds)],
            coveredAssignmentIds: [...new Set(input.coveredAssignmentIds)],
            active: true,
            createdAt: Date.now(),
          })
          .returning()
          .get()
        if (created.coveredFactIds.length) {
          this.session.db
            .update(tables.facts)
            .set({ digestId: created.id })
            .where(
              and(eq(tables.facts.runId, runId), inArray(tables.facts.id, created.coveredFactIds)),
            )
            .run()
          for (const fId of created.coveredFactIds) {
            this.findings.addGraphEdge(runId, {
              fromKind: 'digest',
              fromId: created.id,
              toKind: 'fact',
              toId: fId,
              edgeKind: 'covers',
            })
          }
        }
        if (input.supersedeDigestIds?.length) {
          this.session.db
            .update(tables.graphDigests)
            .set({ active: false })
            .where(
              and(
                eq(tables.graphDigests.runId, runId),
                inArray(tables.graphDigests.id, input.supersedeDigestIds),
              ),
            )
            .run()
        }
        return created
      },
      { behavior: 'immediate' },
    )
    this.session.event(
      runId,
      'graph.compacted',
      `Created ${digest.level} digest covering ${digest.coveredFactIds.length} facts.`,
      {
        digestId: digest.id,
        level: digest.level,
        roundNo: digest.roundNo,
      },
    )
    return digest
  }

  checkBudgetExceeded(runId: string): boolean {
    const run = this.run(runId)
    const usdExceeded = run.spentUsd >= run.budgetUsd
    const reqExceeded = run.budgetRequests > 0 && run.spentRequests >= run.budgetRequests
    if (!usdExceeded && !reqExceeded) return false
    if (run.status === 'running') {
      this.session.transaction(
        () => {
          const current = this.run(runId)
          if (current.status !== 'running') return
          this.setStatus(current, 'budget_paused')
          const reason = usdExceeded
            ? `USD spend budget reached ($${current.spentUsd.toFixed(2)} / $${current.budgetUsd.toFixed(2)}).`
            : `Broker request budget reached (${current.spentRequests} / ${current.budgetRequests}).`
          this.session.event(
            runId,
            'run.budget_paused',
            `${reason} Raise the budget and click Resume to continue.`,
            {
              spentUsd: current.spentUsd,
              budgetUsd: current.budgetUsd,
              spentRequests: current.spentRequests,
              budgetRequests: current.budgetRequests,
            },
          )
          this.session.message(
            runId,
            current.coordinatorId,
            'kovo',
            `Run paused: ${reason} A partial report has been saved. Raise the budget to resume.`,
          )
          this.writeReport(this.run(runId), true)
        },
        { behavior: 'immediate' },
      )
    }
    return true
  }

  makeWorker(
    run: Run,
    phase: WorkerPhase,
    candidate: Candidate | undefined,
    title: string,
    objective: string,
    opts: {
      input?: Assignment
      stepId?: string | null
      maxTurns?: number
      parentFactIds?: string[]
      sourceOrigins?: string[]
    } = {},
  ): Assignment {
    const sourceOrigins = [
      ...new Set([...(candidate ? [candidate.origin] : []), ...(opts.sourceOrigins ?? [])]),
    ]
    const assignment = this.session.db
      .insert(tables.assignments)
      .values({
        id: randomUUID(),
        runId: run.id,
        assetId: candidate?.id ?? null,
        stepId: opts.stepId ?? null,
        inputAssignmentId: opts.input?.id ?? null,
        phase,
        status: 'queued',
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        sessionId: randomUUID(),
        lease: null,
        leaseExpiresAt: null,
        attempt: 0,
        maxTurns: opts.maxTurns ?? run.workerMaxTurns ?? defaultWorkerMaxTurns,
        turnsUsed: 0,
        requestsUsed: 0,
        parentFactIds: [...new Set(opts.parentFactIds ?? [])],
        sourceOrigins,
        title: redact(title),
        objective: redact(objective),
        outcome: null,
        checks: null,
        createdAt: Date.now(),
      })
      .returning()
      .get()
    const target = candidate?.origin ?? (sourceOrigins.join(', ') || 'Supplied project records')
    this.findings.addArtifact(
      run,
      assignment,
      'handoff',
      'assignment.md',
      [
        '# Assignment',
        '',
        objective,
        '',
        'Phase: ' + phase,
        'Target: ' + target,
        ...(opts.stepId ? ['Chain step: ' + opts.stepId] : []),
        ...(opts.input ? ['Input assignment: ' + opts.input.id] : []),
        'Goal: ' + run.goal,
        'Goal revision: ' + run.goalRevision,
        'Scope revision: ' + run.scopeRevision,
      ].join('\n'),
      'assignment',
    )
    return assignment
  }

  commitReviewPlan(
    expected: Pick<Run, 'id' | 'goalRevision' | 'scopeRevision'>,
    selection: SelectedChecks,
  ) {
    this.session.transaction(
      () => {
        const run = this.run(expected.id)
        const plan = run.reviewPlan
        if (
          run.status !== 'running' ||
          plan?.status !== 'pending' ||
          run.goalRevision !== expected.goalRevision ||
          run.scopeRevision !== expected.scopeRevision
        )
          return
        this.updateRun(run.id, {
          reviewPlan: { status: 'ready', goalMessageId: plan.goalMessageId, ...selection },
        })
        const titles = selection.checks.map(id => assessmentCheckTitles[id]).join(', ')
        const planned = selection.source === 'coordinator'
        this.session.message(
          run.id,
          run.coordinatorId,
          planned ? 'coordinator' : 'kovo',
          (planned ? 'Baseline checks selected: ' : 'Standard baseline checks selected: ') +
            titles +
            '.',
          plan.goalMessageId,
        )
        this.session.event(run.id, 'review.planned', 'Baseline check plan saved.', {
          goalRevision: run.goalRevision,
          scopeRevision: run.scopeRevision,
          ...selection,
        })
      },
      { behavior: 'immediate' },
    )
  }
}

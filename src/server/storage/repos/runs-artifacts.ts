/**
 * Runs repository, layer 5 of the class chain behind `RunsRepository` (`./runs.ts`): run artifacts —
 * threat models and graph digests — plus scope revisions with transitive revocation of derived artifacts
 * (workers, digests, approvals, board messages), review-plan commits, worker provisioning/discovery,
 * goal revisions, and the LLM budget gate.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq, inArray, sql } from 'drizzle-orm'
import {
  assessmentCheckTitles, assetOriginForEnvironment, canReviewScope, defaultWorkerMaxTurns, type Candidate,
  type CapabilityTier, type RunCommand, type SelectedChecks, type ThreatModelSummary, type WorkerPhase,
} from '../../../domain.ts'
import { redact } from '../../redact.ts'
import { availableReviewChecks } from '../../review-plan.ts'
import * as tables from '../schema.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import {
  inventoryTitle, type Assignment, type GraphDigest, type Run, type SerializableFact, type ThreatModel,
} from '../store-session.ts'
import { deriveDefaultEnvironmentMode } from './runs-lifecycle.ts'
import { RunsSurfaceRepository } from './runs-surface.ts'
import type { RunsRepository } from './runs.ts'

export abstract class RunsArtifactsRepository extends RunsSurfaceRepository {
  abstract writeReport(run: Run, partial: boolean): ReturnType<RunsRepository['writeReport']>

  // --- Threat Models, Chain Steps, Digests ---

  saveThreatModel(run: Run, entries: ThreatModelSummary[], summary: string): ThreatModel {
    this.assertTenantRun(run.id)
    const row = this.session.db.insert(tables.threatModels).values({
      id: randomUUID(),
      runId: run.id,
      scopeRevision: run.scopeRevision,
      goalRevision: run.goalRevision,
      entries,
      summary: redact(summary),
      createdAt: Date.now(),
    }).returning().get()
    this.session.event(run.id, 'threat_model.saved', `Threat model ranked ${entries.length} approved hosts.`, {
      threatModelId: row.id, scopeRevision: run.scopeRevision, hosts: entries.length,
    })
    return row
  }

  latestThreatModel(runId: string, goalRevision?: number): ThreatModel | null {
    this.assertTenantRun(runId)
    const where = goalRevision !== undefined
      ? and(eq(tables.threatModels.runId, runId), eq(tables.threatModels.goalRevision, goalRevision))
      : eq(tables.threatModels.runId, runId)
    return this.session.db.select().from(tables.threatModels).where(where)
      .orderBy(desc(tables.threatModels.createdAt)).limit(1).get() ?? null
  }

  listDigests(runId: string, activeOnly = true): GraphDigest[] {
    this.assertTenantRun(runId)
    const where = activeOnly
      ? and(eq(tables.graphDigests.runId, runId), eq(tables.graphDigests.active, true))
      : eq(tables.graphDigests.runId, runId)
    return this.session.db.select().from(tables.graphDigests).where(where)
      .orderBy(desc(tables.graphDigests.createdAt)).all()
  }

  getDigest(runId: string, digestId: string) {
    this.run(runId)
    const digest = this.session.db.select().from(tables.graphDigests).where(and(
      eq(tables.graphDigests.runId, runId), eq(tables.graphDigests.id, digestId),
    )).get()
    if (!digest) throw new Error('Graph digest not found.')
    const coveredFacts = digest.coveredFactIds.length
      ? this.session.db.select().from(tables.facts).where(and(
          eq(tables.facts.runId, runId),
          eq(tables.facts.tainted, false),
          inArray(tables.facts.id, digest.coveredFactIds),
        )).all()
      : []
    return { digest, facts: coveredFacts as SerializableFact[] }
  }

  saveDigest(runId: string, input: {
    roundNo: number
    level: 'minor' | 'major'
    signatureHash: string
    summary: string
    coveredFactIds: string[]
    coveredAssignmentIds: string[]
    supersedeDigestIds?: string[]
  }): GraphDigest {
    const digest = this.session.transaction(() => {
      const created = this.session.db.insert(tables.graphDigests).values({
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
      }).returning().get()
      if (created.coveredFactIds.length) {
        this.session.db.update(tables.facts).set({ digestId: created.id }).where(and(
          eq(tables.facts.runId, runId), inArray(tables.facts.id, created.coveredFactIds),
        )).run()
        for (const fId of created.coveredFactIds) {
          this.findings.addGraphEdge(runId, { fromKind: 'digest', fromId: created.id, toKind: 'fact', toId: fId, edgeKind: 'covers' })
        }
      }
      if (input.supersedeDigestIds?.length) {
        this.session.db.update(tables.graphDigests).set({ active: false }).where(and(
          eq(tables.graphDigests.runId, runId), inArray(tables.graphDigests.id, input.supersedeDigestIds),
        )).run()
      }
      return created
    }, { behavior: 'immediate' })
    this.session.event(runId, 'graph.compacted', `Created ${digest.level} digest covering ${digest.coveredFactIds.length} facts.`, {
      digestId: digest.id, level: digest.level, roundNo: digest.roundNo,
    })
    return digest
  }

  checkBudgetExceeded(runId: string): boolean {
    const run = this.run(runId)
    const usdExceeded = run.spentUsd >= run.budgetUsd
    const reqExceeded = run.budgetRequests > 0 && run.spentRequests >= run.budgetRequests
    if (!usdExceeded && !reqExceeded) return false
    if (run.status === 'running') {
      this.session.transaction(() => {
        const current = this.run(runId)
        if (current.status !== 'running') return
        this.setStatus(current, 'budget_paused')
        const reason = usdExceeded
          ? `USD spend budget reached ($${current.spentUsd.toFixed(2)} / $${current.budgetUsd.toFixed(2)}).`
          : `Broker request budget reached (${current.spentRequests} / ${current.budgetRequests}).`
        this.session.event(runId, 'run.budget_paused', `${reason} Raise the budget and click Resume to continue.`, {
          spentUsd: current.spentUsd, budgetUsd: current.budgetUsd,
          spentRequests: current.spentRequests, budgetRequests: current.budgetRequests,
        })
        this.session.message(runId, current.coordinatorId, 'kovo',
          `Run paused: ${reason} A partial report has been saved. Raise the budget to resume.`)
        this.writeReport(this.run(runId), true)
      }, { behavior: 'immediate' })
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
    const sourceOrigins = [...new Set([
      ...(candidate ? [candidate.origin] : []),
      ...(opts.sourceOrigins ?? []),
    ])]
    const assignment = this.session.db.insert(tables.assignments).values({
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
    }).returning().get()
    const target = candidate?.origin ?? (sourceOrigins.join(', ') || 'Supplied project records')
    this.findings.addArtifact(run, assignment, 'handoff', 'assignment.md',
      [
        '# Assignment', '', objective, '',
        'Phase: ' + phase,
        'Target: ' + target,
        ...(opts.stepId ? ['Chain step: ' + opts.stepId] : []),
        ...(opts.input ? ['Input assignment: ' + opts.input.id] : []),
        'Goal: ' + run.goal,
        'Goal revision: ' + run.goalRevision,
        'Scope revision: ' + run.scopeRevision,
      ].join('\n'), 'assignment')
    return assignment
  }

  commitReviewPlan(expected: Pick<Run, 'id' | 'goalRevision' | 'scopeRevision'>, selection: SelectedChecks) {
    this.session.transaction(() => {
      const run = this.run(expected.id)
      const plan = run.reviewPlan
      if (run.status !== 'running' || plan?.status !== 'pending' ||
        run.goalRevision !== expected.goalRevision || run.scopeRevision !== expected.scopeRevision) return
      this.updateRun(run.id, { reviewPlan: { status: 'ready', goalMessageId: plan.goalMessageId, ...selection } })
      const titles = selection.checks.map(id => assessmentCheckTitles[id]).join(', ')
      const planned = selection.source === 'coordinator'
      this.session.message(run.id, run.coordinatorId, planned ? 'coordinator' : 'kovo',
        (planned ? 'Baseline checks selected: ' : 'Standard baseline checks selected: ') + titles + '.', plan.goalMessageId)
      this.session.event(run.id, 'review.planned', 'Baseline check plan saved.', {
        goalRevision: run.goalRevision, scopeRevision: run.scopeRevision, ...selection,
      })
    }, { behavior: 'immediate' })
  }

  protected discover(run: Run) {
    if (run.phase !== 'consent' || run.status !== 'waiting') throw new Error('Discovery has already started.')
    const project = this.projects.project(run.projectId)
    this.session.event(run.id, 'discovery.consented', 'Discovery consent recorded.', {
      actorId: this.session.workspace.actorId, seeds: project.seeds,
    })
    const inventory = this.session.db.select().from(tables.projectAssets).where(eq(tables.projectAssets.projectId, run.projectId)).all()
    this.updateRun(run.id, { phase: 'discovery', status: 'running' })
    const worker = this.makeWorker(run, 'discovery', undefined, 'Asset inventory', 'Review supplied project records and attribute the candidate origins.')
    const initial = this.recordInventory(run, worker, inventoryTitle, inventory)
    this.updateWorker(worker.id, { status: 'complete', outcome: 'Reviewed supplied project records.' })
    this.session.message(run.id, worker.id, 'worker', `Recorded ${inventory.length} candidates from supplied project records.`,
      undefined, [initial.id])
    this.updateRun(run.id, {
      phase: 'review', status: 'waiting',
      candidates: inventory.map(asset => ({ ...asset, sourceEvidenceId: initial.id })),
    })
    this.session.event(run.id, 'discovery.complete', 'Discovery complete. Review scope and capability tier to continue.')
    this.session.message(run.id, run.coordinatorId, 'kovo', 'Review the candidate hosts, capability tier, and personas before approving assessment.')
  }

  // --- Transitive Scope Revocation ---

  private applyTransitiveRevocation(run: Run, approvedIds: readonly string[], approvedOrigins: ReadonlySet<string>, scopeRevision: number) {
    const approvedIdSet = new Set(approvedIds)
    // Benign auth/asset hops remain valid provenance after a target origin is revoked.
    const provenanceOrigins = this.provenanceOriginsFor(run)
    const provenanceAllowed = (origin: string) =>
      approvedOrigins.has(origin) || provenanceOrigins.has(normalizeScopeOrigin(origin) ?? origin)
    const allFacts = this.session.db.select().from(tables.facts).where(eq(tables.facts.runId, run.id)).all()
    const allSteps = this.session.db.select().from(tables.chainSteps).where(eq(tables.chainSteps.runId, run.id)).all()
    const allAssignments = this.workerList(run.id)
    const allEdges = this.findings.listGraphEdges(run.id)

    // Build downstream propagation graph: upstream node key -> downstream node keys
    const downstream = new Map<string, Set<string>>()
    const addLink = (fromKey: string, toKey: string) => {
      let set = downstream.get(fromKey)
      if (!set) {
        set = new Set()
        downstream.set(fromKey, set)
      }
      set.add(toKey)
    }

    for (const edge of allEdges) {
      const fromKey = `${edge.fromKind}:${edge.fromId}`
      const toKey = `${edge.toKind}:${edge.toId}`
      if (edge.edgeKind === 'depends_on' || edge.edgeKind === 'derived_from') {
        // from depends on to -> taint flows from `to` to `from`
        addLink(toKey, fromKey)
      } else if (edge.edgeKind === 'yields' || edge.edgeKind === 'spawns' || edge.edgeKind === 'proves') {
        // from produces/spawns/proves to -> taint flows from `from` to `to`
        addLink(fromKey, toKey)
      }
    }

    // Also incorporate explicit foreign-key dependency links
    for (const step of allSteps) {
      const stepKey = `step:${step.id}`
      for (const fId of step.dependsOnFactIds) addLink(`fact:${fId}`, stepKey)
      for (const sId of step.dependsOnStepIds) addLink(`step:${sId}`, stepKey)
      if (step.assignedWorkerId) addLink(stepKey, `assignment:${step.assignedWorkerId}`)
    }
    for (const worker of allAssignments) {
      const wKey = `assignment:${worker.id}`
      for (const fId of worker.parentFactIds) addLink(`fact:${fId}`, wKey)
      if (worker.stepId) addLink(`step:${worker.stepId}`, wKey)
    }
    for (const fact of allFacts) {
      addLink(`assignment:${fact.assignmentId}`, `fact:${fact.id}`)
    }

    const taintedNodes = new Set<string>()
    const queue: string[] = []
    const enqueue = (key: string) => {
      if (taintedNodes.has(key)) return
      taintedNodes.add(key)
      queue.push(key)
    }

    // Seed with directly affected facts, steps, assignments
    for (const fact of allFacts) {
      if (!approvedOrigins.has(fact.origin) || fact.sourceOrigins.some(o => !provenanceAllowed(o))) {
        enqueue(`fact:${fact.id}`)
      }
    }
    for (const step of allSteps) {
      if (step.sourceOrigins.some(o => !provenanceAllowed(o)) ||
          step.targetAssetIds.some(aid => !approvedIdSet.has(aid))) {
        enqueue(`step:${step.id}`)
      }
    }
    for (const worker of allAssignments) {
      if (worker.phase === 'discovery') continue
      const touchesUnapproved =
        (worker.assetId !== null && !approvedIdSet.has(worker.assetId)) ||
        worker.sourceOrigins.some(o => !provenanceAllowed(o)) ||
        this.findings.brokerOrigins(worker).some(o => !provenanceAllowed(o))
      if (touchesUnapproved) enqueue(`assignment:${worker.id}`)
    }

    // BFS transitive propagation
    while (queue.length) {
      const current = queue.shift()!
      const neighbors = downstream.get(current)
      if (!neighbors) continue
      for (const next of neighbors) enqueue(next)
    }

    const taintedFactIds: string[] = []
    const taintedStepIds: string[] = []
    const canceledAssignmentIds: string[] = []

    for (const key of taintedNodes) {
      const [kind, itemId] = key.split(':')
      if (kind === 'fact') taintedFactIds.push(itemId)
      else if (kind === 'step') taintedStepIds.push(itemId)
      else if (kind === 'assignment') canceledAssignmentIds.push(itemId)
    }

    if (taintedFactIds.length) {
      this.session.db.update(tables.facts).set({ tainted: true }).where(and(
        eq(tables.facts.runId, run.id), inArray(tables.facts.id, taintedFactIds),
      )).run()
      // Deactivate any digest covering a tainted fact
      const taintedSet = new Set(taintedFactIds)
      for (const digest of this.listDigests(run.id, true)) {
        if (digest.coveredFactIds.some(fid => taintedSet.has(fid))) {
          this.session.db.update(tables.graphDigests).set({ active: false }).where(eq(tables.graphDigests.id, digest.id)).run()
        }
      }
    }

    if (taintedStepIds.length) {
      this.session.db.update(tables.chainSteps).set({ status: 'tainted', assignedWorkerId: null, updatedAt: Date.now() }).where(and(
        eq(tables.chainSteps.runId, run.id),
        inArray(tables.chainSteps.id, taintedStepIds),
        sql`${tables.chainSteps.status} != 'canceled'`,
      )).run()
    }

    if (canceledAssignmentIds.length) {
      for (const worker of allAssignments) {
        if (canceledAssignmentIds.includes(worker.id) && !['complete', 'canceled'].includes(worker.status)) {
          this.updateWorker(worker.id, { status: 'canceled', outcome: 'Scope revoked.', lease: null, leaseExpiresAt: null })
        }
      }
    }

    // Cancel pending approvals referencing unapproved origins or canceled assignments
    const pendingApprovals = this.listApprovalRequests(run.id, 'pending')
    for (const req of pendingApprovals) {
      if (!approvedOrigins.has(req.origin) || canceledAssignmentIds.includes(req.assignmentId)) {
        this.session.db.update(tables.approvalRequests).set({ status: 'canceled', decidedAt: Date.now() })
          .where(eq(tables.approvalRequests.id, req.id)).run()
      }
    }

    // Durable leases are scoped to the current scope revision; revoke any lease on a revoked origin.
    this.session.db.update(tables.approvalLeases).set({ status: 'revoked', updatedAt: Date.now() }).where(and(
      eq(tables.approvalLeases.runId, run.id),
      eq(tables.approvalLeases.status, 'active'),
      sql`${tables.approvalLeases.scopeRevision} != ${scopeRevision}`,
    )).run()
    for (const lease of this.listApprovalLeases(run.id, 'active')) {
      if (!approvedOrigins.has(lease.origin)) {
        this.session.db.update(tables.approvalLeases).set({ status: 'revoked', updatedAt: Date.now() })
          .where(eq(tables.approvalLeases.id, lease.id)).run()
      }
    }

    const boardTaint = this.taintBoardMessagesForRevokedOrigins(run.id, approvedOrigins)

    if (taintedFactIds.length || taintedStepIds.length || canceledAssignmentIds.length) {
      this.session.event(run.id, 'scope.revoked',
        `Scope revision ${scopeRevision} tainted ${taintedFactIds.length} facts, ${taintedStepIds.length} steps, ${boardTaint.taintedMessageIds.length} board posts, and canceled ${canceledAssignmentIds.length} assignments.`,
        { scopeRevision, taintedFactIds, taintedStepIds, canceledAssignmentIds, ...boardTaint })
    }
  }

  protected setScope(run: Run, cmd: Extract<RunCommand, { action: 'scope' }>) {
    const { assetIds, expectedScopeRevision, saveProject } = cmd
    if (run.scopeRevision !== expectedScopeRevision) {
      throw new Error('Scope changed since you opened this review.')
    }
    if (!canReviewScope(run.phase, run.status)) {
      throw new Error('Scope changes are unavailable in this phase.')
    }
    const approved = [...new Set(assetIds)]
    if (approved.some(id => !run.candidates.some(asset => asset.id === id))) {
      throw new Error('Select assets from this run’s inventory.')
    }
    const project = this.projects.project(run.projectId)
    const originValidator = assetOriginForEnvironment(project.environment)
    for (const id of approved) {
      const asset = run.candidates.find(c => c.id === id)
      if (asset) originValidator.parse(asset.origin)
    }
    if (run.phase === 'review' && approved.length === 0) {
      throw new Error('Approve at least one host to start assessment.')
    }

    const capabilityTier: CapabilityTier = cmd.capabilityTier ?? run.capabilityTier
    if (run.sourceMode === 'prepared' && capabilityTier > 0) {
      throw new Error('Prepared runs are restricted to Tier 0 (offline prepared).')
    }

    // Validate approved persona IDs belong to this project
    const approvedPersonaIds = cmd.approvedPersonaIds !== undefined
      ? [...new Set(cmd.approvedPersonaIds)]
      : run.approvedPersonaIds
    if (approvedPersonaIds.length) {
      if (capabilityTier < 2) {
        throw new Error('Persona credentials require Capability Tier 2 or Tier 3.')
      }
      const validIds = new Set(this.session.listProjectPersonas(run.projectId).map(p => p.id))
      if (approvedPersonaIds.some(pid => !validIds.has(pid))) {
        throw new Error('Select personas registered in this project.')
      }
    }

    const scopeRevision = run.scopeRevision + 1
    const removed = run.approved.filter(id => !approved.includes(id))
    const added = approved.filter(id => !run.approved.includes(id))
    const approvedOrigins = new Set(run.candidates.filter(a => approved.includes(a.id)).map(a => a.origin))
    const loweredTier = capabilityTier < run.capabilityTier

    const phase = run.phase === 'review'
      ? 'threat_model'
      : added.length && run.phase === 'verification'
        ? 'investigation'
        : run.phase
    const status = run.phase === 'review' ? 'running' : run.status

    const plan = run.reviewPlan
    let reviewPlan = plan
    if (plan?.status === 'ready' && added.length) {
      const priorAssets = run.candidates.filter(asset => run.approved.includes(asset.id))
      const priorChecks = priorAssets.length ? availableReviewChecks(priorAssets, run.sourceMode) : []
      const currentChecks = availableReviewChecks(run.candidates.filter(asset => approved.includes(asset.id)), run.sourceMode)
      if (currentChecks.some(check => !priorChecks.includes(check))) {
        reviewPlan = { status: 'pending', goalMessageId: plan.goalMessageId, previous: { checks: plan.checks, source: plan.source } }
      }
    }

    const nextApprovalPolicy = cmd.approvalPolicy ?? run.approvalPolicy ?? 'auto_review'
    const derivedEnvironmentMode = !this.hasExplicitEnvironmentMode(run.id) &&
      (cmd.capabilityTier !== undefined || cmd.approvalPolicy !== undefined)
      ? deriveDefaultEnvironmentMode(project.environment, capabilityTier, nextApprovalPolicy)
      : undefined

    const updated = this.updateRun(run.id, {
      approved,
      scopeRevision,
      phase,
      status,
      reviewPlan,
      capabilityTier,
      approvedPersonaIds,
      ...(cmd.approvalPolicy !== undefined ? { approvalPolicy: cmd.approvalPolicy } : {}),
      ...(derivedEnvironmentMode !== undefined ? { environmentMode: derivedEnvironmentMode } : {}),
      ...(cmd.budgetUsd !== undefined ? { budgetUsd: cmd.budgetUsd } : {}),
      ...(cmd.budgetRequests !== undefined ? { budgetRequests: cmd.budgetRequests } : {}),
      ...(cmd.maxRpsPerOrigin !== undefined ? { maxRpsPerOrigin: cmd.maxRpsPerOrigin } : {}),
    })

    // R2-H-5: Persist operator-declined/excluded origins so Phase-0 auto-admission can never
    // override scope-review deselection; an explicit re-approval in a later setScope clears it.
    const declinedSet = new Set(this.getDeclinedOrigins(run.id))
    const approvedSet = new Set(approved)
    for (const asset of updated.candidates) {
      const norm = this.normalizeDeclinedOrigin(asset.origin)
      if (!norm) continue
      if (approvedSet.has(asset.id)) {
        declinedSet.delete(norm)
      } else {
        declinedSet.add(norm)
      }
    }
    const declinedOrigins = this.writeDeclinedOrigins(run.id, declinedSet)

    if (saveProject) {
      this.session.db.update(tables.projects).set({
        defaultScope: run.candidates.filter(asset => approved.includes(asset.id)).map(asset => asset.origin),
      }).where(eq(tables.projects.id, run.projectId)).run()
    }

    if (removed.length) {
      this.applyTransitiveRevocation(updated, approved, approvedOrigins, scopeRevision)
    }

    if (loweredTier && capabilityTier < 3) {
      this.session.db.update(tables.approvalRequests).set({ status: 'canceled', decidedAt: Date.now() }).where(and(
        eq(tables.approvalRequests.runId, run.id), eq(tables.approvalRequests.status, 'pending'),
      )).run()
    }

    this.session.event(run.id, 'scope.approved', `Recorded scope revision ${scopeRevision} (Tier ${capabilityTier}).`, {
      actorId: this.session.workspace.actorId,
      scopeRevision,
      capabilityTier,
      approvedPersonaIds,
      approved: updated.candidates.filter(asset => approved.includes(asset.id)).map(asset => asset.origin),
      excluded: updated.candidates.filter(asset => !approved.includes(asset.id)).map(asset => asset.origin),
      declinedOrigins,
      removed,
      added,
    })
    this.session.message(run.id, run.coordinatorId, 'kovo',
      `Scope revision ${scopeRevision} approved for ${approved.length} ${approved.length === 1 ? 'host' : 'hosts'} at Tier ${capabilityTier}.`)
  }

  protected revise(run: Run, input: string) {
    if (run.phase === 'complete') throw new Error('Create a new run to change a completed goal.')
    const goal = redact(input)
    const revision = run.goalRevision + 1
    const phase = ['investigation', 'verification'].includes(run.phase) ? 'threat_model' : run.phase
    if (run.reviewPlan?.status === 'pending') {
      this.session.message(run.id, run.coordinatorId, 'kovo', 'This goal was superseded by a revision.', run.reviewPlan.goalMessageId)
    }
    const goalMessageId = this.session.message(run.id, run.coordinatorId, 'operator', `Revised goal: ${goal}`)
    this.updateRun(run.id, { goal, goalRevision: revision, phase, reviewPlan: { status: 'pending', goalMessageId } })
    for (const assignment of this.workerList(run.id)) {
      if (assignment.goalRevision === run.goalRevision && assignment.phase !== 'discovery' &&
          !['complete', 'canceled'].includes(assignment.status)) {
        this.updateWorker(assignment.id, { status: 'canceled', outcome: 'Superseded by a goal revision.', lease: null, leaseExpiresAt: null })
      }
    }
    this.session.db.update(tables.chainSteps).set({ status: 'canceled', assignedWorkerId: null, updatedAt: Date.now() }).where(and(
      eq(tables.chainSteps.runId, run.id), eq(tables.chainSteps.goalRevision, run.goalRevision),
      inArray(tables.chainSteps.status, ['pending', 'ready', 'running', 'blocked']),
    )).run()
    this.session.event(run.id, 'goal.revised', `Goal revision ${revision} recorded.`, { actorId: this.session.workspace.actorId, revision, goal })
  }
}

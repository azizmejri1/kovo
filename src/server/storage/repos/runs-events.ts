/**
 * Runs repository, layer 2 of the class chain behind `RunsRepository` (`./runs.ts`): swarm board
 * members/messages, chain steps + dependency readiness, run status transitions, and the append-only,
 * hash-chained `tenant_audit_log`.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, desc, eq, gt, inArray, sql } from 'drizzle-orm'
import {
  boardHandlePattern, boardSystemHandles, canonicalBoardHandles, maxBoardBodyLength, normalizeBoardHandle,
  specialistProfiles, type BoardMemberRole, type BoardMemberState, type BoardMessageKind, type OwaspCategory,
  type SpecialistProfile,
} from '../../../domain.ts'
import {
  isTerminalStepStatus, stepKillsDependents, stepSatisfiesDependency, type ChainStepStatus,
} from '../../../step-status.ts'
import { validateLifecycleTransition } from '../../core/ports/lifecycle.ts'
import { applyRunStatusCoTransitions } from './lifecycle-persistence.ts'
import { redact, redactZdrJsonValue, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import { isProvenanceOriginAllowed } from '../../core/scope/policy.ts'
import {
  TenantIsolationError, computeTenantAuditHash, normalizeTenantId, type AppendTenantAuditLogInput,
  type BoardMemberRow, type BoardMessageRow, type ChainStep, type RawTenantAuditRow, type Run,
  type TenantAuditLogEntry, type TenantAuditOutcome,
} from '../store-session.ts'
import { RunsLifecycleRepository } from './runs-lifecycle.ts'

type TerminalParentDisposition = 'satisfies' | 'kills' | 'blocks'

const ORIGIN_QUARANTINE_SKILL_PREFIX_STORE = 'kovo:origin_quarantined:'

const ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG = 'kovo:quarantine_dependent_tainted'

/** Derived directly from `STEP_STATUS` partitions so new terminal statuses never drift. */
function classifyParentStepStatus(status: ChainStepStatus | undefined): 'missing' | 'active' | TerminalParentDisposition {
  if (!status) return 'missing'
  if (!isTerminalStepStatus(status)) return 'active'
  if (stepSatisfiesDependency(status)) return 'satisfies'
  return stepKillsDependents(status) ? 'kills' : 'blocks'
}

function isOriginQuarantinedBlockedParent(parent: { status: ChainStepStatus; skills: readonly string[] } | undefined): boolean {
  return Boolean(
    parent
    && parent.status === 'blocked'
    && parent.skills.some(skill => skill.startsWith(ORIGIN_QUARANTINE_SKILL_PREFIX_STORE)),
  )
}

export abstract class RunsEventsRepository extends RunsLifecycleRepository {
  boardMember(runId: string, handle: string): BoardMemberRow | undefined {
    this.assertTenantRun(runId)
    const normalized = normalizeBoardHandle(handle)
    if (!normalized) return undefined
    return this.session.db.select().from(tables.boardMembers).where(and(
      eq(tables.boardMembers.runId, runId), eq(tables.boardMembers.handle, normalized),
    )).get()
  }

  listBoardMembers(runId: string): BoardMemberRow[] {
    this.assertTenantRun(runId)
    return this.session.db.select().from(tables.boardMembers).where(eq(tables.boardMembers.runId, runId))
      .orderBy(asc(tables.boardMembers.createdAt), asc(tables.boardMembers.handle)).all()
  }

  upsertBoardMember(runOrId: Run | string, input: {
    handle: string
    role: BoardMemberRole
    specialistProfile?: SpecialistProfile | null
    sessionId?: string
    activeAssignmentId?: string | null
    state?: BoardMemberState
    roleAffinity?: BoardMemberRow['roleAffinity']
    lastReadSeq?: number
    turnsUsed?: number
    postsCount?: number
    peerHopsUsed?: number
    scopeRevision?: number
    goalRevision?: number
    sourceOrigins?: readonly string[]
  }): BoardMemberRow {
    const handle = normalizeBoardHandle(input.handle)
    if (!handle || !boardHandlePattern.test(handle)) {
      throw new Error('Board handle must match ^[a-z][a-z0-9_-]{1,23}$.')
    }
    if (input.specialistProfile && !specialistProfiles.includes(input.specialistProfile)) {
      throw new Error('Unknown specialist profile.')
    }
    const runId = typeof runOrId === 'string' ? runOrId : runOrId.id
    return this.session.transaction(() => {
      const run = typeof runOrId === 'string' ? this.run(runId) : (this.assertTenantRun(runId), runOrId)
      const now = Date.now()
      const existing = this.boardMember(run.id, handle)
      const values = {
        handle,
        role: input.role,
        specialistProfile: input.specialistProfile ?? existing?.specialistProfile ?? null,
        sessionId: input.sessionId ?? existing?.sessionId ?? randomUUID(),
        activeAssignmentId: input.activeAssignmentId !== undefined ? input.activeAssignmentId : existing?.activeAssignmentId ?? null,
        state: input.state ?? existing?.state ?? 'waiting',
        roleAffinity: input.roleAffinity !== undefined ? input.roleAffinity : existing?.roleAffinity ?? null,
        lastReadSeq: Math.max(0, Math.round(input.lastReadSeq ?? existing?.lastReadSeq ?? 0)),
        turnsUsed: Math.max(0, Math.round(input.turnsUsed ?? existing?.turnsUsed ?? 0)),
        postsCount: Math.max(0, Math.round(input.postsCount ?? existing?.postsCount ?? 0)),
        peerHopsUsed: Math.max(0, Math.round(input.peerHopsUsed ?? existing?.peerHopsUsed ?? 0)),
        scopeRevision: Math.max(0, Math.round(input.scopeRevision ?? existing?.scopeRevision ?? run.scopeRevision)),
        goalRevision: Math.max(0, Math.round(input.goalRevision ?? existing?.goalRevision ?? run.goalRevision)),
        sourceOrigins: [...new Set(input.sourceOrigins ?? existing?.sourceOrigins ?? [])],
      }
      if (existing) {
        return this.session.db.update(tables.boardMembers).set({ ...values, updatedAt: now })
          .where(eq(tables.boardMembers.id, existing.id)).returning().get()!
      }
      return this.session.db.insert(tables.boardMembers).values({
        id: randomUUID(), runId: run.id, ...values, createdAt: now, updatedAt: now,
      }).returning().get()
    }, { behavior: 'immediate' })
  }

  updateBoardMemberState(runId: string, handle: string, patch: {
    state?: BoardMemberState
    activeAssignmentId?: string | null
    lastReadSeq?: number
    turnsUsed?: number
    postsCount?: number
    peerHopsUsed?: number
    scopeRevision?: number
    goalRevision?: number
    roleAffinity?: BoardMemberRow['roleAffinity']
    sourceOrigins?: readonly string[]
    sessionId?: string
  }): BoardMemberRow {
    return this.session.transaction(() => {
      const existing = this.boardMember(runId, handle)
      if (!existing) throw new Error('Board member not found.')
      if (patch.state && patch.state !== existing.state) {
        validateLifecycleTransition('boardMember', existing.state, patch.state, {
          context: 'updateBoardMemberState', runId, entityId: existing.id,
          onWarning: w => this.session.event(runId, 'lifecycle.transition_warning', `Illegal boardMember transition ${w.from} -> ${w.to}.`, { entity: w.entity, from: w.from, to: w.to, entityId: existing.id }),
        })
      }
      return this.upsertBoardMember(runId, {
        handle: existing.handle,
        role: existing.role,
        specialistProfile: existing.specialistProfile,
        sessionId: patch.sessionId ?? existing.sessionId,
        activeAssignmentId: patch.activeAssignmentId !== undefined ? patch.activeAssignmentId : existing.activeAssignmentId,
        state: patch.state ?? existing.state,
        roleAffinity: patch.roleAffinity !== undefined ? patch.roleAffinity : existing.roleAffinity,
        lastReadSeq: patch.lastReadSeq ?? existing.lastReadSeq,
        turnsUsed: patch.turnsUsed ?? existing.turnsUsed,
        postsCount: patch.postsCount ?? existing.postsCount,
        peerHopsUsed: patch.peerHopsUsed ?? existing.peerHopsUsed,
        scopeRevision: patch.scopeRevision ?? existing.scopeRevision,
        goalRevision: patch.goalRevision ?? existing.goalRevision,
        sourceOrigins: patch.sourceOrigins ?? existing.sourceOrigins,
      })
    }, { behavior: 'immediate' })
  }

  retireBoardMember(run: Run | string, handle: string, reason: string): BoardMemberRow {
    const resolved = typeof run === 'string' ? this.run(run) : run
    const member = this.updateBoardMemberState(resolved.id, handle, { state: 'retired' })
    this.session.event(resolved.id, 'board.member.retired', `@${member.handle} retired.`, {
      handle: member.handle, reason, assignmentId: member.activeAssignmentId, scopeRevision: resolved.scopeRevision,
    })
    return member
  }

  protected boardHandleAllowList(runId: string): Set<string> {
    const handles = new Set<string>([...canonicalBoardHandles, ...boardSystemHandles])
    for (const member of this.listBoardMembers(runId)) {
      if (member.state === 'retired') handles.delete(member.handle)
      else handles.add(member.handle)
    }
    return handles
  }

  /** Redact + cap + reject prompt-injection carriers before a board body reaches SQLite or SSE. */
  protected cleanBoardBody(body: string, secrets: readonly NamedSecret[]): string {
    const trimmed = body.trim()
    if (!trimmed) throw new Error('Board message body is required.')
    if (/<\s*\/?\s*(?:script|iframe|object|embed|style|img|svg|a|div|span|table|form|input|link|meta|html|body|br|p|h[1-6])\b[^>]*>/i.test(trimmed)) {
      throw new Error('Board messages cannot contain raw HTML or markup.')
    }
    const headerLines = trimmed.split('\n').filter(line =>
      /^(?:host|user-agent|authorization|cookie|set-cookie|content-type|content-length|accept|referer|origin|x-[a-z0-9-]+):\s*\S/i.test(line.trim()))
    if (headerLines.length >= 2) {
      throw new Error('Board messages cannot contain multi-line HTTP header dumps. Reference an exchange instead.')
    }
    const cleaned = redact(trimmed, secrets).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '')
    if (cleaned.length <= maxBoardBodyLength) return cleaned
    return cleaned.slice(0, maxBoardBodyLength - 1) + '…'
  }

  listBoardMessages(runId: string, opts: {
    sinceSeq?: number
    limit?: number
    includeTainted?: boolean
    authorHandle?: string
    kind?: BoardMessageKind
    mentionHandle?: string
    approvalId?: string
  } = {}): BoardMessageRow[] {
    this.assertTenantRun(runId)
    const sinceSeq = Math.max(0, Math.round(opts.sinceSeq ?? 0))
    const limit = Math.min(Math.max(1, opts.limit ?? 200), 500)
    const authorHandle = opts.authorHandle ? normalizeBoardHandle(opts.authorHandle) : null
    const mentionHandle = opts.mentionHandle ? normalizeBoardHandle(opts.mentionHandle) : null
    return this.session.db.select().from(tables.boardMessages).where(and(
      eq(tables.boardMessages.runId, runId),
      gt(tables.boardMessages.seq, sinceSeq),
      ...(opts.includeTainted ? [] : [eq(tables.boardMessages.tainted, false)]),
      ...(opts.kind ? [eq(tables.boardMessages.kind, opts.kind)] : []),
      ...(authorHandle ? [eq(tables.boardMessages.authorHandle, authorHandle)] : []),
      ...(opts.approvalId ? [eq(tables.boardMessages.refApprovalId, opts.approvalId)] : []),
    )).orderBy(asc(tables.boardMessages.seq)).all()
      .filter(message => !mentionHandle || message.mentions.includes(mentionHandle))
      .slice(0, limit)
  }

  /**
   * Scope revocation: immediately taint board posts touching unapproved origins and retire the
   * affected roster members so revoked-origin text can never reach a later specialist wake.
   */
  taintBoardMessagesForRevokedOrigins(runId: string, approvedOrigins: ReadonlySet<string>): {
    taintedMessageIds: string[]
    retiredHandles: string[]
  } {
    return this.session.transaction(() => {
      // IdP/CDN hops are benign infrastructure: they must never taint a valid target finding.
      const policy = this.scopePolicy(runId)
      const allowed = (origin: string) =>
        approvedOrigins.has(origin) || isProvenanceOriginAllowed(policy, origin)
      const taintedMessageIds: string[] = []
      for (const message of this.session.db.select().from(tables.boardMessages).where(and(
        eq(tables.boardMessages.runId, runId), eq(tables.boardMessages.tainted, false),
      )).all()) {
        if (message.sourceOrigins.some(origin => !allowed(origin))) {
          taintedMessageIds.push(message.id)
        }
      }
      if (taintedMessageIds.length) {
        this.session.db.update(tables.boardMessages).set({ tainted: true }).where(and(
          eq(tables.boardMessages.runId, runId), inArray(tables.boardMessages.id, taintedMessageIds),
        )).run()
      }
      const retiredHandles: string[] = []
      for (const member of this.listBoardMembers(runId)) {
        if (member.state === 'retired') continue
        if (member.sourceOrigins.some(origin => !allowed(origin))) {
          this.updateBoardMemberState(runId, member.handle, { state: 'retired', activeAssignmentId: null })
          retiredHandles.push(member.handle)
        }
      }
      if (taintedMessageIds.length || retiredHandles.length) {
        this.session.event(runId, 'board.tainted', 'Scope revocation tainted board messages and retired affected members.', {
          taintedMessageIds, retiredHandles,
        })
      }
      return { taintedMessageIds, retiredHandles }
    }, { behavior: 'immediate' })
  }

  listChainSteps(runId: string, goalRevision?: number): ChainStep[] {
    this.assertTenantRun(runId)
    const where = goalRevision !== undefined
      ? and(eq(tables.chainSteps.runId, runId), eq(tables.chainSteps.goalRevision, goalRevision))
      : eq(tables.chainSteps.runId, runId)
    return this.session.db.select().from(tables.chainSteps).where(where)
      .orderBy(asc(tables.chainSteps.seq), desc(tables.chainSteps.priority)).all()
  }

  addChainStep(run: Run, input: {
    title: string
    hypothesis: string
    category?: OwaspCategory | string
    priority?: number
    targetAssetIds: string[]
    skills?: string[]
    dependsOnFactIds?: string[]
    dependsOnStepIds?: string[]
    sourceOrigins?: string[]
    specialistProfile?: SpecialistProfile | null
    trialGroupId?: string | null
    trialIndex?: number
  }): ChainStep {
    if (
      input.specialistProfile !== undefined &&
      input.specialistProfile !== null &&
      !(specialistProfiles as readonly string[]).includes(input.specialistProfile)
    ) {
      throw new Error(`Invalid specialistProfile "${String(input.specialistProfile)}": expected one of ${specialistProfiles.join(', ')}.`)
    }
    const depFactIds = [...new Set(input.dependsOnFactIds ?? [])]
    const depStepIds = [...new Set(input.dependsOnStepIds ?? [])]
    const step = this.session.transaction(() => {
      const currentRun = this.run(run.id)
      const maxSeqRow = this.session.db.select({ value: sql<number>`COALESCE(MAX(${tables.chainSteps.seq}), 0)` })
        .from(tables.chainSteps).where(eq(tables.chainSteps.runId, currentRun.id)).get()
      const nextSeq = Number(maxSeqRow?.value ?? 0) + 1
      const existingSteps = depStepIds.length ? this.listChainSteps(currentRun.id) : []
      const origins = new Set<string>(input.sourceOrigins ?? [])
      for (const assetId of input.targetAssetIds) {
        const asset = currentRun.candidates.find(c => c.id === assetId)
        if (asset) origins.add(asset.origin)
      }
      const depFacts = depFactIds.length
        ? this.session.db.select().from(tables.facts).where(and(
            eq(tables.facts.runId, currentRun.id), inArray(tables.facts.id, depFactIds),
          )).all()
        : []
      for (const f of depFacts) {
        origins.add(f.origin)
        for (const o of f.sourceOrigins) origins.add(o)
      }
      const existingById = new Map(existingSteps.map(s => [s.id, s]))
      const hasTaintedFact = depFacts.some(f => f.tainted)
      const depParentDispositions = depStepIds.map(sid => {
        const parent = existingById.get(sid)
        return {
          parent,
          disposition: classifyParentStepStatus(parent?.status),
        }
      })
      const killedByParent = depParentDispositions.some(d => d.disposition === 'kills')
      const blockedByParent = depParentDispositions.some(d => d.disposition === 'missing' || d.disposition === 'blocks')
      const allDepStepsSatisfied = depParentDispositions.every(d => d.disposition === 'satisfies')
      let initialStatus: ChainStepStatus
      if (killedByParent || hasTaintedFact) {
        initialStatus = 'tainted'
      } else if (blockedByParent) {
        initialStatus = 'blocked'
      } else if (allDepStepsSatisfied) {
        initialStatus = 'ready'
      } else {
        initialStatus = 'pending'
      }
      const skills = [...new Set(input.skills ?? [])]
      if (
        initialStatus === 'tainted'
        && !hasTaintedFact
        && killedByParent
        && depParentDispositions
          .filter(d => d.disposition === 'kills')
          .every(d => isOriginQuarantinedBlockedParent(d.parent))
      ) {
        if (!skills.includes(ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)) {
          skills.push(ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)
        }
      }
      const now = Date.now()
      const created = this.session.db.insert(tables.chainSteps).values({
        id: randomUUID(),
        runId: currentRun.id,
        goalRevision: currentRun.goalRevision,
        scopeRevision: currentRun.scopeRevision,
        seq: nextSeq,
        title: redact(input.title.slice(0, 200)),
        hypothesis: redact(input.hypothesis.slice(0, 1200)),
        category: input.category ?? 'misconfig-exposure',
        priority: Math.max(0, Math.min(100, Math.round(input.priority ?? 50))),
        targetAssetIds: [...new Set(input.targetAssetIds)],
        skills,
        dependsOnFactIds: depFactIds,
        dependsOnStepIds: depStepIds,
        status: initialStatus,
        assignedWorkerId: null,
        specialistProfile: input.specialistProfile ?? null,
        trialGroupId: input.trialGroupId ?? null,
        trialIndex: Math.max(0, Math.round(input.trialIndex ?? 0)),
        sourceOrigins: [...origins],
        createdAt: now,
        updatedAt: now,
      }).returning().get()
      for (const fId of depFactIds) {
        this.findings.addGraphEdge(currentRun.id, { fromKind: 'step', fromId: created.id, toKind: 'fact', toId: fId, edgeKind: 'depends_on' })
      }
      for (const sId of depStepIds) {
        this.findings.addGraphEdge(currentRun.id, { fromKind: 'step', fromId: created.id, toKind: 'step', toId: sId, edgeKind: 'depends_on' })
      }
      this.session.event(currentRun.id, 'chain_step.created', `Planned step #${created.seq}: ${created.title}`, {
        stepId: created.id, seq: created.seq, priority: created.priority, category: created.category,
      })
      return created
    }, { behavior: 'immediate' })
    return step
  }

  updateChainStep(stepId: string, patch: Partial<ChainStep>): ChainStep {
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.chainSteps).where(eq(tables.chainSteps.id, stepId)).get()
      if (!existing) throw new Error('Chain step not found.')
      this.session.requireRun(existing.runId)
      // `canceled` is terminal: a sibling trial's worker can finish after early-stop and must not
      // resurrect its step as complete/running.
      if (existing.status === 'canceled' && patch.status && patch.status !== 'canceled') {
        return existing as unknown as ChainStep
      }
      if (patch.status && patch.status !== existing.status) {
        validateLifecycleTransition('chainStep', existing.status, patch.status, {
          context: 'updateChainStep', runId: existing.runId, entityId: stepId,
          onWarning: w => this.session.event(existing.runId, 'lifecycle.transition_warning', `Illegal chainStep transition ${w.from} -> ${w.to}.`, { entity: w.entity, from: w.from, to: w.to, entityId: stepId }),
        })
      }
      const updated = this.session.db.update(tables.chainSteps).set({ ...patch, updatedAt: Date.now() })
        .where(eq(tables.chainSteps.id, stepId)).returning().get()
      if (!updated) throw new Error('Chain step not found.')
      return updated
    }, { behavior: 'immediate' })
  }

  refreshReadyChainSteps(runId: string, goalRevision: number) {
    this.session.transaction(() => {
      this.assertTenantRun(runId)
      const steps = this.listChainSteps(runId, goalRevision)
      const stepById = new Map(steps.map(s => [s.id, { ...s }]))
      const runFacts = new Map(
        this.session.db.select({ id: tables.facts.id, tainted: tables.facts.tainted }).from(tables.facts)
          .where(eq(tables.facts.runId, runId)).all().map(f => [f.id, f]),
      )
      // Fixed-point propagation derived from STEP_STATUS (compile-time exhaustive over
      // ChainStepTerminalStatus) so transitive chains resolve in one pass and zero pending steps
      // stay stranded on terminal non-satisfying or missing dependencies.
      let changed = true
      while (changed) {
        changed = false
        for (const step of stepById.values()) {
          if (step.status !== 'pending') continue
          const parentDispositions = step.dependsOnStepIds.map(sid => {
            const parent = stepById.get(sid)
            return { parent, disposition: classifyParentStepStatus(parent?.status) }
          })
          const killingParents = parentDispositions.filter(d => d.disposition === 'kills')
          const killedByStep = killingParents.length > 0
          const taintedFact = step.dependsOnFactIds.some(fid => runFacts.get(fid)?.tainted)
          if (killedByStep || taintedFact) {
            const solelyOriginQuarantined =
              !taintedFact
              && killedByStep
              && killingParents.every(d => isOriginQuarantinedBlockedParent(d.parent))
            const nextSkills = solelyOriginQuarantined && !step.skills.includes(ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG)
              ? [...step.skills, ORIGIN_QUARANTINE_DEPENDENT_SKILL_TAG]
              : step.skills
            this.updateChainStep(step.id, {
              status: 'tainted',
              ...(nextSkills !== step.skills ? { skills: nextSkills } : {}),
            })
            step.status = 'tainted'
            step.skills = nextSkills
            changed = true
            continue
          }
          const blockedByStep = parentDispositions.some(d => d.disposition === 'missing' || d.disposition === 'blocks')
          if (blockedByStep) {
            this.updateChainStep(step.id, { status: 'blocked' })
            step.status = 'blocked'
            changed = true
            continue
          }
          const ready = parentDispositions.every(d => d.disposition === 'satisfies') &&
            step.dependsOnFactIds.every(fid => {
              const f = runFacts.get(fid)
              return f && !f.tainted
            })
          if (ready) {
            this.updateChainStep(step.id, { status: 'ready' })
            step.status = 'ready'
            changed = true
          }
        }
      }
    }, { behavior: 'immediate' })
  }

  setStatus(run: Run, status: Run['status']) {
    this.updateRun(run.id, { status })
    applyRunStatusCoTransitions({
      client: this.session.client,
      event: (runId, kind, message, detail) => this.session.event(runId, kind, message, detail),
      refreshReadyChainSteps: (runId, goalRevision) => this.refreshReadyChainSteps(runId, goalRevision),
    }, run, status)
  }

  /** Fail closed if `tenantId` does not own `runId`, recording a denied audit entry. */
  assertRunTenantAccess(runId: string, tenantId: string, actor = 'operator'): void {
    const requested = normalizeTenantId(tenantId)
    if (this.session.tenantId && requested !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, requested, runId)
    }
    const owner = this.session.effectiveRunTenant(runId)
    if (owner === null) throw new Error(`Unknown run ${runId}`)
    if (owner !== requested) {
      this.appendTenantAuditLog({
        tenantId: requested,
        runId,
        actor,
        action: 'tenant.access_denied',
        resourceKind: 'run',
        resourceId: runId,
        outcome: 'denied',
        detail: { reason: 'Cross-tenant run access rejected.' },
      })
      throw new TenantIsolationError(requested, owner, runId)
    }
  }

  /** Append a hash-chained, PII/secret-scrubbed entry to the immutable `tenant_audit_log`. */
  appendTenantAuditLog(input: AppendTenantAuditLogInput): TenantAuditLogEntry {
    const tenantId = normalizeTenantId(input.tenantId)
    if (this.session.tenantId && tenantId !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, tenantId, 'tenant_audit_log')
    }
    const now = input.now ?? Date.now()
    const id = randomUUID()
    const actor = (input.actor || 'system').trim().slice(0, 128)
    const action = (input.action || 'unknown').trim().slice(0, 128)
    const resourceKind = (input.resourceKind || 'system').trim().slice(0, 64)
    const resourceId = input.resourceId ?? null
    const runId = input.runId ?? null
    const scrubbedDetail = redactZdrJsonValue(input.detail ?? {}) as Record<string, unknown>
    const detailJson = JSON.stringify(scrubbedDetail)

    const maxAttempts = 6
    for (let attempt = 1; ; attempt += 1) {
      try {
        return this.session.transaction(() => {
          const prevRow = this.session.client.prepare(
            'SELECT entry_hash FROM tenant_audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1',
          ).get(tenantId) as { entry_hash: string } | undefined
          const prevHash = prevRow?.entry_hash ?? 'GENESIS'
          const entryHash = computeTenantAuditHash({
            id,
            tenantId,
            runId,
            actor,
            action,
            resourceKind,
            resourceId,
            outcome: input.outcome,
            detailJson,
            prevHash,
            createdAt: now,
          })

          const inserted = this.session.client.prepare(
            `INSERT INTO tenant_audit_log
             (id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          ).run(id, tenantId, runId, actor, action, resourceKind, resourceId, input.outcome, detailJson, prevHash, entryHash, now)

          return {
            seq: Number(inserted.lastInsertRowid),
            id,
            tenantId,
            runId,
            actor,
            action,
            resourceKind,
            resourceId,
            outcome: input.outcome,
            detail: scrubbedDetail,
            prevHash,
            entryHash,
            createdAt: now,
          }
        }, { behavior: 'immediate' })
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error)
        const isChainRace = /UNIQUE constraint failed: tenant_audit_log\.tenant_id, tenant_audit_log\.prev_hash/i.test(msg)
        if (!isChainRace || attempt >= maxAttempts) throw error
      }
    }
  }

  /** Query append-only audit log entries strictly scoped to `tenantId`. */
  listTenantAuditLog(
    tenantId: string,
    options: { runId?: string; limit?: number } = {},
  ): TenantAuditLogEntry[] {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, 'tenant_audit_log')
    }
    const limit = Math.max(1, Math.min(1000, Math.trunc(options.limit ?? 200)))
    const rows = options.runId
      ? (this.session.client.prepare(
          'SELECT seq, id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at FROM tenant_audit_log WHERE tenant_id = ? AND run_id = ? ORDER BY seq ASC LIMIT ?',
        ).all(normalized, options.runId, limit) as unknown as RawTenantAuditRow[])
      : (this.session.client.prepare(
          'SELECT seq, id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at FROM tenant_audit_log WHERE tenant_id = ? ORDER BY seq ASC LIMIT ?',
        ).all(normalized, limit) as unknown as RawTenantAuditRow[])
    return rows.map(row => ({
      seq: row.seq,
      id: row.id,
      tenantId: row.tenant_id,
      runId: row.run_id,
      actor: row.actor,
      action: row.action,
      resourceKind: row.resource_kind,
      resourceId: row.resource_id,
      outcome: row.outcome as TenantAuditOutcome,
      detail: JSON.parse(row.detail) as Record<string, unknown>,
      prevHash: row.prev_hash,
      entryHash: row.entry_hash,
      createdAt: row.created_at,
    }))
  }

  /** Verify the cryptographic hash chain of all audit log entries for `tenantId`. */
  verifyTenantAuditLogChain(tenantId: string): { valid: boolean; count: number; brokenAtSeq?: number } {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, 'tenant_audit_log')
    }
    const rows = this.session.client.prepare(
      'SELECT seq, id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at FROM tenant_audit_log WHERE tenant_id = ? ORDER BY seq ASC',
    ).all(normalized) as unknown as RawTenantAuditRow[]
    let expectedPrev = 'GENESIS'
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return { valid: false, count: rows.length, brokenAtSeq: row.seq }
      }
      const recomputed = computeTenantAuditHash({
        id: row.id,
        tenantId: row.tenant_id,
        runId: row.run_id,
        actor: row.actor,
        action: row.action,
        resourceKind: row.resource_kind,
        resourceId: row.resource_id,
        outcome: row.outcome,
        detailJson: row.detail,
        prevHash: row.prev_hash,
        createdAt: row.created_at,
      })
      if (recomputed !== row.entry_hash) {
        return { valid: false, count: rows.length, brokenAtSeq: row.seq }
      }
      expectedPrev = row.entry_hash
    }
    return { valid: true, count: rows.length }
  }
}

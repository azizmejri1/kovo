/**
 * Runs repository, layer 2 of the class chain behind `RunsRepository` (`./runs.ts`): scope-policy
 * derivation, events, run activity, cascade-aware `deleteRun`, assignment/worker state, LLM spend,
 * inventory recording, and run tenant binding.
 */
import { and, asc, eq, gt, inArray, sql } from 'drizzle-orm'
import type { Candidate } from '../../../domain.ts'
import { deriveRunActivity, type RunActivity } from '../../run-status.ts'
import { validateLifecycleTransition } from '../../core/ports/lifecycle.ts'
import * as tables from '../schema.ts'
import { provenanceOriginsFor, tenantTagForRun, type ScopePolicy } from '../../core/scope/policy.ts'
import {
  TenantIsolationError,
  normalizeTenantId,
  type Assignment,
  type Run,
} from '../store-session.ts'
import {
  NON_TERMINAL_ASSIGNMENT_STATUSES,
  RunsLifecycleRepository,
  deriveDefaultEnvironmentMode,
  terminalAssignmentOutcome,
} from './runs-lifecycle.ts'

export abstract class RunsStateRepository extends RunsLifecycleRepository {
  protected approvedOriginsFor(run: Run): Set<string> {
    const approved = new Set(run.approved)
    return new Set(
      run.candidates
        .filter(candidate => approved.has(candidate.id))
        .map(candidate => candidate.origin),
    )
  }

  /** True when the operator explicitly locked `environmentMode` via `setEnvironmentMode()`. */
  hasExplicitEnvironmentMode(runId: string): boolean {
    const row = this.session.db
      .select({ id: tables.events.id })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.workspaceId, this.session.workspace.id),
          eq(tables.events.runId, runId),
          eq(tables.events.kind, 'scope.environment_mode'),
        ),
      )
      .limit(1)
      .get()
    return Boolean(row)
  }

  /**
   * v6 three-tier scope for a run. `targetOrigins` remains the legacy approved-candidate allowlist
   * (so every pre-v6 database upgrades without data loss); `authOrigins`/`assetOrigins` are
   * additive benign-infrastructure tiers.
   */
  scopePolicy(runOrId: Run | string): ScopePolicy {
    const run = typeof runOrId === 'string' ? this.run(runOrId) : runOrId
    return {
      mode:
        run.environmentMode ??
        deriveDefaultEnvironmentMode(
          this.projects.project(run.projectId).environment,
          run.capabilityTier,
          run.approvalPolicy,
        ),
      targetOrigins: [...this.approvedOriginsFor(run)],
      authOrigins: [...(run.authOrigins ?? [])],
      assetOrigins: [...(run.assetOrigins ?? [])],
      routeDenylist: [...(run.routeDenylist ?? [])],
      tenantTag: tenantTagForRun(run.id),
      runId: run.id,
    }
  }

  /** Target + benign auth/asset origins, used for provenance and revocation decisions. */
  protected provenanceOriginsFor(run: Run): Set<string> {
    return provenanceOriginsFor(this.scopePolicy(run))
  }

  eventsAfter(runId: string, after: number, limit = 1000) {
    this.assertTenantRun(runId)
    return this.session.db
      .select({
        id: tables.events.id,
        kind: tables.events.kind,
        message: tables.events.message,
        detail: tables.events.detail,
        createdAt: tables.events.createdAt,
      })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.workspaceId, this.session.workspace.id),
          eq(tables.events.runId, runId),
          gt(tables.events.id, after),
        ),
      )
      .orderBy(asc(tables.events.id))
      .limit(limit)
      .all()
  }

  /** Canonical derived RunActivity for a run (separates live work from parked approvals). */
  runActivity(runId: string): RunActivity {
    const run = this.session.db
      .select({ id: tables.runs.id, status: tables.runs.status })
      .from(tables.runs)
      .where(and(eq(tables.runs.id, runId), eq(tables.runs.workspaceId, this.session.workspace.id)))
      .get()
    if (!run) return deriveRunActivity({ status: 'stopped' })
    if (this.session.tenantId) {
      const owner = this.session.effectiveRunTenant(runId) ?? 'default'
      if (owner !== this.session.tenantId)
        throw new TenantIsolationError(this.session.tenantId, owner, runId)
    }
    const row = this.session.client
      .prepare(`
      SELECT
        (SELECT count(*) FROM assignments WHERE run_id = ? AND status = 'running') AS runningAssignments,
        (SELECT count(*) FROM assignments WHERE run_id = ? AND status = 'waiting_approval') AS parkedApprovals,
        (SELECT count(*) FROM approval_requests WHERE run_id = ? AND status = 'pending') AS pendingApprovals,
        (SELECT count(*) FROM lab_containers WHERE run_id = ? AND status = 'running') AS runningLabContainers
    `)
      .get(runId, runId, runId, runId) as
      | {
          runningAssignments?: number
          parkedApprovals?: number
          pendingApprovals?: number
          runningLabContainers?: number
        }
      | undefined
    return deriveRunActivity({
      status: run.status,
      runningAssignments: Number(row?.runningAssignments ?? 0),
      parkedApprovalAssignments: Number(row?.parkedApprovals ?? 0),
      pendingApprovals: Number(row?.pendingApprovals ?? 0),
      runningLabContainers: Number(row?.runningLabContainers ?? 0),
    })
  }

  /** True when the run has actively executing work (excludes parked approvals on paused runs). */
  isRunActive(runId: string): boolean {
    return this.runActivity(runId).hasLiveWork
  }

  /** Return all run IDs belonging to a project that are currently active. */
  listActiveRunIdsForProject(projectId: string): string[] {
    if (this.session.tenantId) this.projects.project(projectId)
    const rows = this.session.db
      .select({ id: tables.runs.id })
      .from(tables.runs)
      .where(
        and(
          eq(tables.runs.projectId, projectId),
          eq(tables.runs.workspaceId, this.session.workspace.id),
        ),
      )
      .all()
    return rows.map(r => r.id).filter(runId => this.isRunActive(runId))
  }

  /**
   * Delete a single run and all of its child rows atomically in one SQLite transaction,
   * then remove on-disk run artifacts and worker session files.
   */
  deleteRun(runId: string): { deleted: boolean; projectId: string; runId: string } {
    this.session.flushNow()
    const committed = this.session.transaction(
      () => {
        const existing = this.session.db
          .select({ id: tables.runs.id, projectId: tables.runs.projectId })
          .from(tables.runs)
          .where(
            and(eq(tables.runs.id, runId), eq(tables.runs.workspaceId, this.session.workspace.id)),
          )
          .get()
        if (!existing) return null
        if (this.session.tenantId) {
          const owner = this.session.effectiveRunTenant(runId) ?? 'default'
          if (owner !== this.session.tenantId) {
            throw new TenantIsolationError(this.session.tenantId, owner, runId)
          }
        }
        const files = this.session.deleteRunRowsInTx(runId)
        this.session.event(null, 'run.deleted', `Deleted run ${runId}.`, {
          projectId: existing.projectId,
          runId,
        })
        return { projectId: existing.projectId, ...files }
      },
      { behavior: 'immediate' },
    )
    if (!committed) return { deleted: false, projectId: '', runId }
    this.session.cleanupRunFilesOnDisk(
      runId,
      committed.sessionIds,
      committed.flatArtifactIds,
      committed.tenantBlobFiles,
    )
    return { deleted: true, projectId: committed.projectId, runId }
  }

  workerList(runId: string) {
    this.assertTenantRun(runId)
    return this.session.db
      .select()
      .from(tables.assignments)
      .where(eq(tables.assignments.runId, runId))
      .orderBy(asc(tables.assignments.createdAt), asc(tables.assignments.title))
      .all()
  }

  runnable() {
    const rows = this.session.db
      .select()
      .from(tables.runs)
      .where(
        and(
          eq(tables.runs.workspaceId, this.session.workspace.id),
          eq(tables.runs.status, 'running'),
        ),
      )
      .orderBy(asc(tables.runs.createdAt))
      .all()
      .map(row => ({ ...row, allowWebSearch: row.allowWebSearch ?? true }))
    if (!this.session.tenantId) return rows
    return rows.filter(
      row => (this.session.effectiveRunTenant(row.id) ?? 'default') === this.session.tenantId,
    )
  }

  runsWithPendingRetests() {
    const queuedRetests = this.session.db
      .select({ runId: tables.assignments.runId })
      .from(tables.assignments)
      .where(and(eq(tables.assignments.phase, 'retest'), eq(tables.assignments.status, 'queued')))
      .all()
    const ids = [...new Set(queuedRetests.map(r => r.runId))]
    if (!ids.length) return []
    const rows = this.session.db
      .select()
      .from(tables.runs)
      .where(
        and(eq(tables.runs.workspaceId, this.session.workspace.id), inArray(tables.runs.id, ids)),
      )
      .all()
      .map(row => ({ ...row, allowWebSearch: row.allowWebSearch ?? true }))
    if (!this.session.tenantId) return rows
    return rows.filter(
      row => (this.session.effectiveRunTenant(row.id) ?? 'default') === this.session.tenantId,
    )
  }

  worker(workerId: string) {
    const assignment = this.session.db
      .select()
      .from(tables.assignments)
      .where(eq(tables.assignments.id, workerId))
      .get()
    if (!assignment) throw new Error('Assignment not found.')
    this.run(assignment.runId)
    return assignment
  }

  // --- Budget & Spend Tracking ---

  recordLlmSpend(runId: string, delta: { usd?: number; tokens?: number; turns?: number }) {
    const usd = Math.max(0, delta.usd ?? 0)
    const tokens = Math.max(0, Math.round(delta.tokens ?? 0))
    const turns = Math.max(0, Math.round(delta.turns ?? 0))
    return this.session.db
      .update(tables.runs)
      .set({
        spentUsd: sql`${tables.runs.spentUsd} + ${usd}`,
        spentTokens: sql`${tables.runs.spentTokens} + ${tokens}`,
        turnsUsed: sql`${tables.runs.turnsUsed} + ${turns}`,
      })
      .where(eq(tables.runs.id, runId))
      .returning()
      .get()
  }

  private settleTerminalAssignments(
    runId: string,
    terminalStatus: 'complete' | 'stopped' | 'failed',
  ): void {
    const fallbackOutcome = terminalAssignmentOutcome(terminalStatus)
    const whereClause =
      terminalStatus === 'complete'
        ? and(
            eq(tables.assignments.runId, runId),
            inArray(tables.assignments.status, [...NON_TERMINAL_ASSIGNMENT_STATUSES]),
            sql`${tables.assignments.phase} != 'retest'`,
          )
        : and(
            eq(tables.assignments.runId, runId),
            inArray(tables.assignments.status, [...NON_TERMINAL_ASSIGNMENT_STATUSES]),
          )
    this.session.db
      .update(tables.assignments)
      .set({
        status: 'canceled',
        lease: null,
        leaseExpiresAt: null,
        outcome: sql`COALESCE(NULLIF(${tables.assignments.outcome}, ''), ${fallbackOutcome})`,
      })
      .where(whereClause)
      .run()
  }

  updateRun(runId: string, state: Partial<Run>) {
    this.assertTenantRun(runId)
    const terminalStatus: 'complete' | 'stopped' | 'failed' | null =
      state.status === 'complete' || state.status === 'stopped' || state.status === 'failed'
        ? state.status
        : state.phase === 'complete'
          ? 'complete'
          : null
    const apply = () => {
      const updated = this.session.db
        .update(tables.runs)
        .set(state)
        .where(
          and(eq(tables.runs.id, runId), eq(tables.runs.workspaceId, this.session.workspace.id)),
        )
        .returning()
        .get()
      if (!updated) throw new Error('Run not found.')
      if (terminalStatus) {
        this.settleTerminalAssignments(runId, terminalStatus)
      }
      return updated
    }
    return terminalStatus ? this.session.transaction(apply, { behavior: 'immediate' }) : apply()
  }

  updateWorker(assignmentId: string, state: Partial<Assignment>) {
    const existing = this.session.db
      .select({
        id: tables.assignments.id,
        runId: tables.assignments.runId,
        status: tables.assignments.status,
      })
      .from(tables.assignments)
      .where(eq(tables.assignments.id, assignmentId))
      .get()
    if (!existing) return undefined
    this.session.requireRun(existing.runId)
    if (state.status && state.status !== existing.status) {
      validateLifecycleTransition('worker', existing.status, state.status, {
        context: 'updateWorker',
        runId: existing.runId,
        entityId: assignmentId,
        onWarning: w =>
          this.session.event(
            existing.runId,
            'lifecycle.transition_warning',
            `Illegal worker transition ${w.from} -> ${w.to}.`,
            { entity: w.entity, from: w.from, to: w.to, entityId: assignmentId },
          ),
      })
    }
    return this.session.db
      .update(tables.assignments)
      .set(state)
      .where(eq(tables.assignments.id, assignmentId))
      .returning()
      .get()
  }

  protected recordInventory(
    run: Run,
    worker: Assignment,
    title: string,
    assets: readonly Candidate[],
  ) {
    const records = assets.map(({ origin, thirdParty, source, dnsSource }) => ({
      origin,
      thirdParty,
      source,
      ...(dnsSource ? { dnsSource } : {}),
    }))
    return this.findings.addArtifact(
      run,
      worker,
      'inventory',
      title,
      JSON.stringify(records, null, 2),
    )
  }

  updateRunPhase0Completed(runId: string, ts = Date.now()): Run {
    const updated = this.updateRun(runId, { phase0CompletedAt: ts })
    this.session.event(
      runId,
      'phase0.completed',
      'Phase-0 deterministic surface mapping completed.',
      {
        phase0CompletedAt: ts,
      },
    )
    return updated
  }

  updateRunDynamicStepBudget(runId: string, budget: number | null): Run {
    if (budget === null) return this.updateRun(runId, { dynamicStepBudget: null })
    if (!Number.isFinite(budget)) {
      if (budget === Infinity) return this.updateRun(runId, { dynamicStepBudget: 300 })
      if (budget === -Infinity) return this.updateRun(runId, { dynamicStepBudget: 1 })
      return this.run(runId)
    }
    const clamped = Math.max(1, Math.min(300, Math.round(budget)))
    return this.updateRun(runId, { dynamicStepBudget: clamped })
  }

  // --- v7 M4: Per-tenant isolation and append-only audit log ---

  /** Assign a specific run to a tenant namespace atomically. */
  setRunTenant(runId: string, tenantId: string): void {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, runId)
    }
    this.session.transaction(
      () => {
        this.run(runId)
        this.session.client
          .prepare('UPDATE runs SET tenant_id = ? WHERE id = ? AND workspace_id = ?')
          .run(normalized, runId, this.session.workspace.id)
      },
      { behavior: 'immediate' },
    )
  }

  /** Resolve a run's effective tenant (inheriting its parent project tenant if unset). */
  getRunTenant(runId: string): string {
    const row = this.session.client
      .prepare(
        `SELECT r.tenant_id AS run_tenant, p.tenant_id AS project_tenant
       FROM runs r
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE r.id = ? AND r.workspace_id = ?`,
      )
      .get(runId, this.session.workspace.id) as
      | { run_tenant: string | null; project_tenant: string | null }
      | undefined
    if (!row) throw new Error(`Unknown run ${runId}`)
    const owner =
      row.run_tenant && row.run_tenant !== 'default'
        ? row.run_tenant
        : row.project_tenant && row.project_tenant !== 'default'
          ? row.project_tenant
          : row.run_tenant || 'default'
    if (this.session.tenantId && owner !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, owner, runId)
    }
    return owner
  }

  /** List runs strictly belonging to `tenantId` (zero cross-tenant visibility). */
  listRunsForTenant(tenantId: string): Run[] {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, 'runs')
    }
    const rows = this.session.client
      .prepare(
        `SELECT r.id FROM runs r
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE r.workspace_id = ?
         AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
       ORDER BY r.created_at DESC`,
      )
      .all(this.session.workspace.id, normalized) as Array<{ id: string }>
    return rows.map(r => this.run(r.id))
  }
}

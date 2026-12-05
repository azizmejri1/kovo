/**
 * Runs repository, layer 1 of the class chain behind `RunsRepository` (`./runs.ts`): collaborator
 * fields, schema-tolerant optional columns (run labels, declined origins, approval audit), labels,
 * crash recovery, and lab containers.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, eq } from 'drizzle-orm'
import type { ApprovalPolicy, ApprovedEndpointPattern, CapabilityTier } from '../../../domain.ts'
import { reconcilePersistedCrashRecovery } from './lifecycle-persistence.ts'
import {
  isHostNonDestructiveLease,
  type ApprovalPathPatternSource,
} from '../../approval-pattern.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import {
  defaultEnvironmentMode,
  normalizeScopeOrigin,
  type EnvironmentMode,
} from '../../core/scope/policy.ts'
import type { FindingsRepository } from './findings.ts'
import type { ProjectsRepository } from '../store-projects.ts'
import {
  type ApprovalLeaseRow,
  type DbSession,
  type LabContainerRow,
  type RecoveryReport,
  type Run,
} from '../store-session.ts'
import type { ApprovalAuditFields } from './runs.ts'

export function deriveDefaultEnvironmentMode(
  projectEnvironment: 'public' | 'local-lab' | string,
  capabilityTier: CapabilityTier,
  approvalPolicy?: ApprovalPolicy,
): EnvironmentMode {
  if (projectEnvironment === 'local-lab') return 'ephemeral_lab'
  if (capabilityTier >= 3 || approvalPolicy === 'yolo') return 'staging_isolated'
  return defaultEnvironmentMode(projectEnvironment)
}

export const NON_TERMINAL_ASSIGNMENT_STATUSES = [
  'running',
  'queued',
  'paused',
  'waiting_approval',
] as const

export function terminalAssignmentOutcome(status: Run['status']): string {
  if (status === 'complete') return 'Stopped when run completed.'
  if (status === 'stopped') return 'Stopped when run ended.'
  return 'Interrupted before run finished.'
}

export const EMPTY_APPROVAL_AUDIT: ApprovalAuditFields = {
  originalJudgeDecision: null,
  originalRiskLevel: null,
  hostFloor: null,
  failSafeReason: null,
}

export abstract class RunsLifecycleRepository {
  abstract run(runId: string): Run & { label: string | null }
  protected abstract syncProjectedPatterns(
    runId: string,
    scopeRevision: number,
    now?: number,
  ): ApprovedEndpointPattern[]

  protected readonly session: DbSession

  protected readonly projects: ProjectsRepository

  protected readonly findings: FindingsRepository

  private runLabelColumnKnown = false

  private runDeclinedOriginsColumnKnown = false

  private approvalAuditColumnsKnown = false

  constructor(session: DbSession, projects: ProjectsRepository, findings: FindingsRepository) {
    this.session = session
    this.projects = projects
    this.findings = findings
  }

  protected assertTenantRun(runId: string): void {
    if (this.session.tenantId) {
      this.session.requireRun(runId)
    }
  }

  private hasDeclinedOriginsColumn(): boolean {
    if (this.runDeclinedOriginsColumnKnown) return true
    const cols = this.session.client.prepare('PRAGMA table_info(runs)').all() as Array<{
      name: string
    }>
    const present = cols.some(c => c.name === 'declined_origins')
    if (present) this.runDeclinedOriginsColumnKnown = true
    return present
  }

  private ensureDeclinedOriginsColumn(): void {
    if (this.hasDeclinedOriginsColumn()) return
    this.session.client.exec(
      "ALTER TABLE runs ADD COLUMN declined_origins TEXT NOT NULL DEFAULT '[]';",
    )
    this.runDeclinedOriginsColumnKnown = true
  }

  protected normalizeDeclinedOrigin(origin: string): string | null {
    const normalized = normalizeScopeOrigin(origin)
    if (normalized) return normalized
    const trimmed = origin.trim().toLowerCase().replace(/\/+$/, '')
    return trimmed || null
  }

  /** Origins explicitly declined/excluded by the operator in scope review (`R2-H-5`). Fail-closed on corrupt state. */
  getDeclinedOrigins(runId: string): string[] {
    this.run(runId)
    if (!this.hasDeclinedOriginsColumn()) return []
    const row = this.session.client
      .prepare('SELECT declined_origins AS declinedOrigins FROM runs WHERE id = ?')
      .get(runId) as { declinedOrigins?: string | null } | undefined
    if (row?.declinedOrigins == null) {
      throw new Error(
        `Corrupt runs.declined_origins for run ${runId}: expected JSON array, got null/undefined.`,
      )
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(row.declinedOrigins) as unknown
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error)
      throw new Error(`Corrupt runs.declined_origins JSON for run ${runId}: ${detail}`)
    }
    if (!Array.isArray(parsed)) {
      throw new Error(`Corrupt runs.declined_origins for run ${runId}: expected JSON array.`)
    }
    const out = new Set<string>()
    for (const item of parsed) {
      if (typeof item !== 'string') {
        throw new Error(`Corrupt runs.declined_origins entry for run ${runId}: expected string.`)
      }
      const norm = this.normalizeDeclinedOrigin(item)
      if (norm) out.add(norm)
    }
    return [...out]
  }

  isOriginDeclined(runId: string, origin: string): boolean {
    const declined = this.getDeclinedOrigins(runId)
    const norm = this.normalizeDeclinedOrigin(origin)
    if (!norm) return false
    return declined.includes(norm)
  }

  protected writeDeclinedOrigins(runId: string, origins: Iterable<string>): string[] {
    this.ensureDeclinedOriginsColumn()
    const out = new Set<string>()
    for (const origin of origins) {
      const norm = this.normalizeDeclinedOrigin(origin)
      if (norm) out.add(norm)
    }
    const sorted = [...out].sort()
    this.session.client
      .prepare('UPDATE runs SET declined_origins = ? WHERE id = ? AND workspace_id = ?')
      .run(JSON.stringify(sorted), runId, this.session.workspace.id)
    return sorted
  }

  private hasRunLabelColumn(): boolean {
    if (this.runLabelColumnKnown) return true
    const cols = this.session.client.prepare('PRAGMA table_info(runs)').all() as Array<{
      name: string
    }>
    const present = cols.some(c => c.name === 'label')
    if (present) this.runLabelColumnKnown = true
    return present
  }

  private ensureRunLabelColumn(): void {
    if (this.hasRunLabelColumn()) return
    this.session.client.exec('ALTER TABLE runs ADD COLUMN label TEXT;')
    this.runLabelColumnKnown = true
  }

  protected readRunLabel(runId: string): string | null {
    if (!this.hasRunLabelColumn()) return null
    const row = this.session.client.prepare('SELECT label FROM runs WHERE id = ?').get(runId) as
      | { label?: string | null }
      | undefined
    return row?.label ?? null
  }

  private hasApprovalAuditColumns(): boolean {
    if (this.approvalAuditColumnsKnown) return true
    const cols = new Set(
      (
        this.session.client.prepare('PRAGMA table_info(approval_requests)').all() as Array<{
          name: string
        }>
      ).map(c => c.name),
    )
    const present =
      cols.has('original_judge_decision') &&
      cols.has('original_risk_level') &&
      cols.has('host_floor') &&
      cols.has('fail_safe_reason')
    if (present) this.approvalAuditColumnsKnown = true
    return present
  }

  private ensureApprovalAuditColumns(): void {
    if (this.hasApprovalAuditColumns()) return
    const cols = new Set(
      (
        this.session.client.prepare('PRAGMA table_info(approval_requests)').all() as Array<{
          name: string
        }>
      ).map(c => c.name),
    )
    if (!cols.has('original_judge_decision')) {
      this.session.client.exec(
        'ALTER TABLE approval_requests ADD COLUMN original_judge_decision TEXT;',
      )
    }
    if (!cols.has('original_risk_level')) {
      this.session.client.exec('ALTER TABLE approval_requests ADD COLUMN original_risk_level TEXT;')
    }
    if (!cols.has('host_floor')) {
      this.session.client.exec('ALTER TABLE approval_requests ADD COLUMN host_floor TEXT;')
    }
    if (!cols.has('fail_safe_reason')) {
      this.session.client.exec('ALTER TABLE approval_requests ADD COLUMN fail_safe_reason TEXT;')
    }
    this.approvalAuditColumnsKnown = true
  }

  protected writeApprovalAuditColumns(
    approvalId: string,
    audit: Partial<ApprovalAuditFields>,
  ): ApprovalAuditFields {
    const normalized: ApprovalAuditFields = {
      originalJudgeDecision: audit.originalJudgeDecision ?? null,
      originalRiskLevel: audit.originalRiskLevel ?? null,
      hostFloor: audit.hostFloor ?? null,
      failSafeReason: audit.failSafeReason ?? null,
    }
    if (
      normalized.originalJudgeDecision !== null ||
      normalized.originalRiskLevel !== null ||
      normalized.hostFloor !== null ||
      normalized.failSafeReason !== null
    ) {
      this.ensureApprovalAuditColumns()
      this.session.client
        .prepare(
          `UPDATE approval_requests
         SET original_judge_decision = ?, original_risk_level = ?, host_floor = ?, fail_safe_reason = ?
         WHERE id = ?`,
        )
        .run(
          normalized.originalJudgeDecision,
          normalized.originalRiskLevel,
          normalized.hostFloor,
          normalized.failSafeReason,
          approvalId,
        )
    }
    return normalized
  }

  protected readApprovalAuditById(approvalId: string): ApprovalAuditFields {
    if (!this.hasApprovalAuditColumns()) return { ...EMPTY_APPROVAL_AUDIT }
    const row = this.session.client
      .prepare(
        `SELECT original_judge_decision AS originalJudgeDecision,
              original_risk_level AS originalRiskLevel,
              host_floor AS hostFloor,
              fail_safe_reason AS failSafeReason
       FROM approval_requests WHERE id = ?`,
      )
      .get(approvalId) as Partial<ApprovalAuditFields> | undefined
    return {
      originalJudgeDecision: row?.originalJudgeDecision ?? null,
      originalRiskLevel: row?.originalRiskLevel ?? null,
      hostFloor: row?.hostFloor ?? null,
      failSafeReason: row?.failSafeReason ?? null,
    }
  }

  protected readApprovalAuditMap(runId: string): Map<string, ApprovalAuditFields> {
    const out = new Map<string, ApprovalAuditFields>()
    if (!this.hasApprovalAuditColumns()) return out
    const rows = this.session.client
      .prepare(
        `SELECT id,
              original_judge_decision AS originalJudgeDecision,
              original_risk_level AS originalRiskLevel,
              host_floor AS hostFloor,
              fail_safe_reason AS failSafeReason
       FROM approval_requests WHERE run_id = ?`,
      )
      .all(runId) as Array<{ id: string } & Partial<ApprovalAuditFields>>
    for (const row of rows) {
      out.set(row.id, {
        originalJudgeDecision: row.originalJudgeDecision ?? null,
        originalRiskLevel: row.originalRiskLevel ?? null,
        hostFloor: row.hostFloor ?? null,
        failSafeReason: row.failSafeReason ?? null,
      })
    }
    return out
  }

  /**
   * Derive the backwards-compatible `ApprovedEndpointPattern[]` projection strictly from live,
   * unexpired, non-exhausted route/prefix `approval_leases` in the current `scopeRevision` (`R3-03`).
   * `approval_leases` is the single authority; host non-destructive leases and standalone direct
   * leases without a source approval card never inject wildcard patterns here.
   */
  protected projectApprovedPatternsFromLeases(
    leases: readonly ApprovalLeaseRow[],
    scopeRevision: number,
    now = Date.now(),
  ): ApprovedEndpointPattern[] {
    const out: ApprovedEndpointPattern[] = []
    const seen = new Set<string>()
    for (const lease of leases) {
      if (lease.status !== 'active') continue
      if (lease.scopeRevision !== scopeRevision) continue
      if (lease.expiresAt === null || lease.expiresAt <= now) continue
      if (lease.maxUses === null || lease.maxUses <= 0 || lease.uses >= lease.maxUses) continue
      if (lease.leaseScope === 'host_nondestructive' || isHostNonDestructiveLease(lease)) continue
      if (!lease.sourceApprovalId) continue
      const source: ApprovalPathPatternSource =
        lease.leaseScope === 'prefix' ? 'operator_explicit' : 'card_path'
      const method = lease.method.trim().toUpperCase()
      const key = `${lease.origin}|${method}|${lease.routePattern}|${source}|${lease.scopeRevision}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push({
        origin: lease.origin,
        method,
        pathPattern: lease.routePattern,
        source,
        scopeRevision: lease.scopeRevision,
        createdAt: lease.createdAt,
      })
    }
    return out
  }

  /**
   * Non-destructive display rename: updates `runs.label` without mutating `goal`,
   * incrementing `goalRevision`, or canceling active workers.
   */
  renameRun(run: Run, label: string | null): Run & { label: string | null } {
    this.ensureRunLabelColumn()
    const trimmed = typeof label === 'string' ? label.trim() : ''
    const nextLabel = trimmed ? redact(trimmed).slice(0, 160) : null
    this.session.client
      .prepare('UPDATE runs SET label = ? WHERE id = ? AND workspace_id = ?')
      .run(nextLabel, run.id, this.session.workspace.id)
    this.session.event(
      run.id,
      'run.renamed',
      nextLabel ? `Run renamed to "${nextLabel}".` : 'Run label cleared.',
      { label: nextLabel },
    )
    return this.run(run.id)
  }

  listProjectRunLabels(projectId: string): Record<string, string | null> {
    this.projects.project(projectId)
    if (!this.hasRunLabelColumn()) return {}
    const rows = this.session.client
      .prepare(
        'SELECT id, label FROM runs WHERE project_id = ? AND workspace_id = ? AND label IS NOT NULL',
      )
      .all(projectId, this.session.workspace.id) as Array<{ id: string; label: string | null }>
    const out: Record<string, string | null> = {}
    for (const row of rows) {
      out[row.id] = row.label
    }
    return out
  }

  /**
   * Crash recovery (idempotent). Covers ALL 7 `RunStatus` values via `reconcilePersistedCrashRecovery`,
   * resets interrupted runs, stuck board members and stale assignments, closes stranded terminal rows,
   * expires pending approval requests/leases, and reclaims persisted LabRunner container rows.
   * Permanently `failed` assignments are never re-queued.
   */
  recover(now = Date.now()): RecoveryReport {
    if (this.session.txDepth > 0)
      throw new Error('recover() cannot run inside an open transaction.')
    this.session.flushNow()
    return this.session.transaction(
      () => {
        const full = reconcilePersistedCrashRecovery(
          {
            client: this.session.client,
            workspaceId: this.session.workspace.id,
            event: (runId, kind, message, detail) =>
              this.session.event(runId, kind, message, detail),
          },
          now,
        )
        return {
          pausedRuns: full.pausedRuns,
          requeuedAssignments: full.requeuedAssignments,
          resetBoardMembers: full.resetBoardMembers,
          expiredApprovals: full.expiredApprovals,
          reclaimedContainers: full.reclaimedContainers,
          changed: full.changed,
        }
      },
      { behavior: 'immediate' },
    )
  }

  // --- LabRunner container registry (v6 crash recovery) ---

  recordLabContainer(input: {
    runId: string
    assignmentId?: string | null
    containerName: string
    imageName?: string | null
    status?: LabContainerRow['status']
  }): LabContainerRow {
    this.assertTenantRun(input.runId)
    return this.session.transaction(
      () => {
        const now = Date.now()
        return this.session.db
          .insert(tables.labContainers)
          .values({
            id: randomUUID(),
            runId: input.runId,
            assignmentId: input.assignmentId ?? null,
            containerName: input.containerName,
            imageName: input.imageName ?? null,
            status: input.status ?? 'running',
            createdAt: now,
            updatedAt: now,
          })
          .onConflictDoUpdate({
            target: [tables.labContainers.runId, tables.labContainers.containerName],
            set: {
              ...(input.assignmentId !== undefined ? { assignmentId: input.assignmentId } : {}),
              ...(input.imageName !== undefined ? { imageName: input.imageName } : {}),
              ...(input.status !== undefined ? { status: input.status } : {}),
              updatedAt: now,
            },
          })
          .returning()
          .get()!
      },
      { behavior: 'immediate' },
    )
  }

  markLabContainerOrphaned(runId: string, containerName: string) {
    this.assertTenantRun(runId)
    this.session.db
      .update(tables.labContainers)
      .set({ status: 'orphaned', updatedAt: Date.now() })
      .where(
        and(
          eq(tables.labContainers.runId, runId),
          eq(tables.labContainers.containerName, containerName),
        ),
      )
      .run()
  }

  listLabContainers(runId: string): LabContainerRow[] {
    this.assertTenantRun(runId)
    return this.session.db
      .select()
      .from(tables.labContainers)
      .where(eq(tables.labContainers.runId, runId))
      .orderBy(asc(tables.labContainers.createdAt), asc(tables.labContainers.containerName))
      .all()
  }

  // --- Scope policy & v5 Swarm Message Board ---
}

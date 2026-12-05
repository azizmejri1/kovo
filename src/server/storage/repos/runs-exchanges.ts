/**
 * Runs repository, layer 5 of the class chain behind `RunsRepository` (`./runs.ts`): Tier-3
 * operator approval exchanges — approval requests (with judge audit columns), approval leases
 * (grant / revoke / extend / authorize), and parking workers while an approval is pending.
 */
import { randomUUID } from 'node:crypto'
import { and, desc, eq, sql } from 'drizzle-orm'
import {
  DEFAULT_APPROVAL_LEASE_TTL_MS,
  defaultMaxUsesForLeaseScope,
  MAX_APPROVAL_LEASE_TTL_MS,
  MAX_APPROVAL_LEASE_USES,
  MIN_APPROVAL_LEASE_TTL_MS,
  type ApprovalLeaseScope,
} from '../../../domain.ts'
import { isTerminalRunStatus } from '../../run-status.ts'
import {
  evaluateLeaseEligibility,
  hasApprovalPathGlobMetacharacters,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
  isHighRiskOrExternalMutationPath,
  isNonDestructiveMutationMethod,
  isPrefixApprovalPattern,
  matchesApprovedEndpointPattern,
  normalizeApprovalPathPattern,
  type ApprovalPathPatternSource,
  type LeaseMatchContext,
} from '../../approval-pattern.ts'
import * as tables from '../schema.ts'
import { normalizeScopeOrigin, routePatternForPath } from '../../core/scope/policy.ts'
import type { ApprovalLeaseRow, ApprovalRequest, Assignment, Run } from '../store-session.ts'
import { EMPTY_APPROVAL_AUDIT } from './runs-lifecycle.ts'
import type { ApprovalRequestWithAudit } from './runs.ts'
import { RunsStepsAuditRepository } from './runs-steps-audit.ts'

export abstract class RunsExchangesRepository extends RunsStepsAuditRepository {
  getApprovalRequest(runId: string, approvalId: string): ApprovalRequestWithAudit {
    this.assertTenantRun(runId)
    const row = this.session.db
      .select()
      .from(tables.approvalRequests)
      .where(
        and(eq(tables.approvalRequests.runId, runId), eq(tables.approvalRequests.id, approvalId)),
      )
      .get()
    if (!row) throw new Error('Approval request not found.')
    this.session.requireRun(row.runId)
    return { ...row, ...this.readApprovalAuditById(row.id) }
  }

  listApprovalRequests(
    runId: string,
    status?: ApprovalRequest['status'],
  ): ApprovalRequestWithAudit[] {
    this.assertTenantRun(runId)
    const where = status
      ? and(eq(tables.approvalRequests.runId, runId), eq(tables.approvalRequests.status, status))
      : eq(tables.approvalRequests.runId, runId)
    const rows = this.session.db
      .select()
      .from(tables.approvalRequests)
      .where(where)
      .orderBy(desc(tables.approvalRequests.createdAt))
      .all()
    const auditMap = this.readApprovalAuditMap(runId)
    return rows.map(row => ({ ...row, ...(auditMap.get(row.id) ?? EMPTY_APPROVAL_AUDIT) }))
  }

  /**
   * Grant (or refresh) a bounded durable approval lease (`route`, `prefix`, or `host_nondestructive`).
   * Unlike the single-use 60 s exact-fingerprint grant, a lease authorizes subsequent probe
   * iterations and replays until revoked, expired (finite TTL), exhausted (`maxUses`), or the run's
   * scope revision changes. Leases bind to `personaHandle` by default unless `crossPersona: true`.
   */
  grantApprovalLease(
    run: Run,
    input: {
      origin: string
      method: string
      pathAndQuery: string
      source?: ApprovalPathPatternSource
      leaseScope?: ApprovalLeaseScope
      personaHandle?: string | null
      crossPersona?: boolean
      sourceApprovalId?: string | null
      createdBy?: string
      expiresInMs?: number
      maxUses?: number
    },
  ): ApprovalLeaseRow {
    const origin = normalizeScopeOrigin(input.origin)
    if (!origin) throw new Error('Approval lease origin is malformed.')
    let method: string
    let routePattern: string
    let resolvedScope: ApprovalLeaseScope
    if (input.leaseScope === 'host_nondestructive') {
      method = HOST_NONDESTRUCTIVE_LEASE_METHOD
      routePattern = HOST_NONDESTRUCTIVE_LEASE_PATTERN
      resolvedScope = 'host_nondestructive'
    } else {
      method = input.method.trim().toUpperCase()
      if (!method) throw new Error('Approval lease method is required.')
      const source: ApprovalPathPatternSource = input.source ?? 'card_path'
      routePattern = normalizeApprovalPathPattern(input.pathAndQuery, { source })
      if (!routePattern) throw new Error('Approval lease path is malformed.')
      if (routePattern === '/**') {
        throw new Error('Bare /** wildcard approval leases are forbidden.')
      }
      if (input.leaseScope === 'prefix') {
        if (!isNonDestructiveMutationMethod(method)) {
          throw new Error(
            'Prefix approval leases only apply to POST, PUT, and PATCH requests (never DELETE).',
          )
        }
        if (
          !isPrefixApprovalPattern(routePattern) ||
          isHighRiskOrExternalMutationPath(routePattern.slice(0, -3))
        ) {
          throw new Error(
            'Prefix approval leases require at least two concrete non-high-risk prefix segments.',
          )
        }
        resolvedScope = 'prefix'
      } else {
        // Never infer 'prefix' from pattern shape (R2-09): callers must pass leaseScope='prefix'.
        resolvedScope = 'route'
      }
    }
    const rawTtl =
      input.expiresInMs === undefined ? DEFAULT_APPROVAL_LEASE_TTL_MS : input.expiresInMs
    if (typeof rawTtl !== 'number' || !Number.isFinite(rawTtl)) {
      throw new Error('Approval lease requires a finite expiresInMs TTL.')
    }
    if (rawTtl > MAX_APPROVAL_LEASE_TTL_MS) {
      throw new Error(
        `Approval lease TTL cannot exceed ${Math.round(MAX_APPROVAL_LEASE_TTL_MS / 60_000)} minutes.`,
      )
    }
    const rawMaxUses =
      input.maxUses === undefined ? defaultMaxUsesForLeaseScope(resolvedScope) : input.maxUses
    if (
      typeof rawMaxUses !== 'number' ||
      !Number.isInteger(rawMaxUses) ||
      rawMaxUses < 1 ||
      rawMaxUses > MAX_APPROVAL_LEASE_USES
    ) {
      throw new Error(
        `Approval lease maxUses must be an integer between 1 and ${MAX_APPROVAL_LEASE_USES}.`,
      )
    }
    const personaHandle = input.personaHandle?.trim() || null
    const crossPersona = Boolean(input.crossPersona)
    const now = Date.now()
    const expiresAt = now + Math.trunc(rawTtl)
    const row = this.session.db
      .insert(tables.approvalLeases)
      .values({
        id: randomUUID(),
        runId: run.id,
        scopeRevision: run.scopeRevision,
        origin,
        method,
        routePattern,
        leaseScope: resolvedScope,
        personaHandle,
        crossPersona,
        status: 'active',
        sourceApprovalId: input.sourceApprovalId ?? null,
        createdBy: input.createdBy ?? 'operator',
        createdAt: now,
        updatedAt: now,
        expiresAt,
        uses: 0,
        maxUses: rawMaxUses,
        lastUsedAt: null,
      })
      .onConflictDoUpdate({
        target: [
          tables.approvalLeases.runId,
          tables.approvalLeases.origin,
          tables.approvalLeases.method,
          tables.approvalLeases.routePattern,
          tables.approvalLeases.scopeRevision,
        ],
        set: {
          leaseScope: resolvedScope,
          status: 'active',
          updatedAt: now,
          personaHandle,
          crossPersona,
          sourceApprovalId: input.sourceApprovalId ?? null,
          expiresAt,
          maxUses: rawMaxUses,
          uses: 0,
        },
      })
      .returning()
      .get()
    const leaseLabel =
      resolvedScope === 'host_nondestructive'
        ? `Durable host (non-destructive) lease for ${origin}`
        : resolvedScope === 'prefix'
          ? `Durable prefix lease for ${method} ${origin}${routePattern}`
          : `Durable route lease for ${method} ${origin}${routePattern}`
    this.session.event(run.id, 'approval.lease_granted', `${leaseLabel}.`, {
      leaseId: row.id,
      origin,
      method,
      routePattern,
      leaseScope: resolvedScope,
      personaHandle,
      crossPersona,
      expiresAt,
      maxUses: rawMaxUses,
      sourceApprovalId: row.sourceApprovalId,
    })
    return row
  }

  listApprovalLeases(runId: string, status?: ApprovalLeaseRow['status']): ApprovalLeaseRow[] {
    this.assertTenantRun(runId)
    const where = status
      ? and(eq(tables.approvalLeases.runId, runId), eq(tables.approvalLeases.status, status))
      : eq(tables.approvalLeases.runId, runId)
    return this.session.db
      .select()
      .from(tables.approvalLeases)
      .where(where)
      .orderBy(desc(tables.approvalLeases.createdAt))
      .all()
  }

  revokeApprovalLease(
    run: Run,
    leaseId: string,
    reason = 'Revoked by operator.',
  ): ApprovalLeaseRow {
    const updated = this.session.db
      .update(tables.approvalLeases)
      .set({ status: 'revoked', updatedAt: Date.now() })
      .where(and(eq(tables.approvalLeases.runId, run.id), eq(tables.approvalLeases.id, leaseId)))
      .returning()
      .get()
    if (!updated) throw new Error('Approval lease not found.')
    this.syncProjectedPatterns(run.id, run.scopeRevision)
    this.session.event(
      run.id,
      'approval.lease_revoked',
      `Durable route lease revoked: ${updated.method} ${updated.origin}${updated.routePattern}.`,
      {
        leaseId: updated.id,
        origin: updated.origin,
        method: updated.method,
        reason,
      },
    )
    return updated
  }

  /**
   * Operator bounded lease extension (`R3-03`): extends TTL (default +30m, clamped to
   * `now + MAX_APPROVAL_LEASE_TTL_MS`) and adds bounded uses (default scope maxUses, clamped to
   * `MAX_APPROVAL_LEASE_USES`) on a non-revoked lease in the run's current `scopeRevision`.
   */
  extendApprovalLease(
    run: Run,
    leaseId: string,
    options: { extendMs?: number; addUses?: number } = {},
  ): ApprovalLeaseRow {
    return this.session.transaction(
      () => {
        const currentRun = this.run(run.id)
        if (isTerminalRunStatus(currentRun.status)) {
          throw new Error('Cannot extend an approval lease after a run has ended.')
        }
        const existing = this.session.db
          .select()
          .from(tables.approvalLeases)
          .where(
            and(
              eq(tables.approvalLeases.runId, currentRun.id),
              eq(tables.approvalLeases.id, leaseId),
            ),
          )
          .get()
        if (!existing) throw new Error('Approval lease not found.')
        if (existing.status === 'revoked') {
          throw new Error('Cannot extend a revoked approval lease.')
        }
        if (existing.scopeRevision !== currentRun.scopeRevision) {
          throw new Error('Cannot extend an approval lease from an older scope revision.')
        }
        const extendMs =
          options.extendMs === undefined ? DEFAULT_APPROVAL_LEASE_TTL_MS : options.extendMs
        if (
          typeof extendMs !== 'number' ||
          !Number.isFinite(extendMs) ||
          extendMs < MIN_APPROVAL_LEASE_TTL_MS ||
          extendMs > MAX_APPROVAL_LEASE_TTL_MS
        ) {
          throw new Error(
            `Approval lease extension TTL must be between ${Math.round(MIN_APPROVAL_LEASE_TTL_MS / 60_000)} and ${Math.round(MAX_APPROVAL_LEASE_TTL_MS / 60_000)} minutes.`,
          )
        }
        const addUses =
          options.addUses === undefined
            ? defaultMaxUsesForLeaseScope(existing.leaseScope)
            : options.addUses
        if (
          typeof addUses !== 'number' ||
          !Number.isInteger(addUses) ||
          addUses < 0 ||
          addUses > MAX_APPROVAL_LEASE_USES
        ) {
          throw new Error(
            `Approval lease addUses must be an integer between 0 and ${MAX_APPROVAL_LEASE_USES}.`,
          )
        }
        const now = Date.now()
        const baseExpiry = Math.max(now, existing.expiresAt ?? now)
        const nextExpiresAt = Math.min(
          now + MAX_APPROVAL_LEASE_TTL_MS,
          baseExpiry + Math.trunc(extendMs),
        )
        const baseMaxUses = existing.maxUses ?? existing.uses
        const nextMaxUses = Math.min(MAX_APPROVAL_LEASE_USES, baseMaxUses + addUses)
        if (nextMaxUses <= existing.uses) {
          throw new Error(
            `Approval lease has already reached the maximum cap of ${MAX_APPROVAL_LEASE_USES} uses.`,
          )
        }
        const updated = this.session.db
          .update(tables.approvalLeases)
          .set({
            status: 'active',
            expiresAt: nextExpiresAt,
            maxUses: nextMaxUses,
            updatedAt: now,
          })
          .where(
            and(
              eq(tables.approvalLeases.runId, currentRun.id),
              eq(tables.approvalLeases.id, existing.id),
            ),
          )
          .returning()
          .get()!
        this.syncProjectedPatterns(currentRun.id, currentRun.scopeRevision, now)
        const label =
          updated.leaseScope === 'host_nondestructive'
            ? `host (non-destructive) lease for ${updated.origin}`
            : `${updated.method} ${updated.origin}${updated.routePattern}`
        this.session.event(
          currentRun.id,
          'approval.lease_extended',
          `Extended durable approval lease: ${label}.`,
          {
            leaseId: updated.id,
            origin: updated.origin,
            method: updated.method,
            routePattern: updated.routePattern,
            leaseScope: updated.leaseScope,
            expiresAt: updated.expiresAt,
            uses: updated.uses,
            maxUses: updated.maxUses,
          },
        )
        return updated
      },
      { behavior: 'immediate' },
    )
  }

  revokeApprovalLeasesForOrigin(run: Run, origin: string): number {
    const normalized = normalizeScopeOrigin(origin)
    if (!normalized) return 0
    const revoked = this.session.db
      .update(tables.approvalLeases)
      .set({ status: 'revoked', updatedAt: Date.now() })
      .where(
        and(
          eq(tables.approvalLeases.runId, run.id),
          eq(tables.approvalLeases.status, 'active'),
          eq(tables.approvalLeases.origin, normalized),
        ),
      )
      .returning({ id: tables.approvalLeases.id })
      .all()
    if (revoked.length) {
      this.session.event(
        run.id,
        'approval.lease_revoked',
        `${revoked.length} durable lease(s) revoked for ${normalized}.`,
        {
          origin: normalized,
          leases: revoked.map(row => row.id),
        },
      )
    }
    return revoked.length
  }

  /**
   * Broker-side lease check. Evaluates active, unexpired, non-exhausted leases in the run's current
   * scope revision in strict specificity order using the typed `leaseScope` column (never inferring
   * prefix wildcards from `routePattern` shape):
   *   1. `leaseScope === 'route'`: exact / normalized route lease (R3-H-9 worker-glob isolation)
   *   2. `leaseScope === 'prefix'`: operator-explicit prefix lease (`/<prefix>/**`, never bare `/**`)
   *   3. `leaseScope === 'host_nondestructive'`: origin-scoped non-destructive host lease
   *      (`POST`/`PUT`/`PATCH` only — NEVER `DELETE`, NEVER worker-glob paths, NEVER high-risk paths)
   *
   * Leases bind to `personaHandle` by default unless the operator opted into `crossPersona: true`.
   */
  leaseAuthorizes(
    runId: string,
    origin: string,
    method: string,
    pathAndQuery: string,
    personaHandle?: string | null,
    context?: LeaseMatchContext,
  ): boolean {
    const normalized = normalizeScopeOrigin(origin)
    if (!normalized) return false
    const upperMethod = method.trim().toUpperCase()
    if (!upperMethod) return false
    const normalizedPattern = normalizeApprovalPathPattern(pathAndQuery, { source: 'card_path' })
    if (!normalizedPattern) return false
    const hasGlob = hasApprovalPathGlobMetacharacters(pathAndQuery)
    const legacyRoutePattern = hasGlob ? normalizedPattern : routePatternForPath(pathAndQuery)
    const routePatternSet = new Set(
      normalizedPattern === legacyRoutePattern
        ? [normalizedPattern]
        : [normalizedPattern, legacyRoutePattern],
    )
    const targetPersona = personaHandle?.trim() || null
    const matchesPersona = (row: ApprovalLeaseRow): boolean => {
      if (row.crossPersona) return true
      const leasePersona = row.personaHandle?.trim() || null
      return leasePersona === targetPersona
    }

    return this.session.transaction(
      () => {
        let run: Run
        try {
          run = this.run(runId)
        } catch {
          return false
        }
        const effectiveEnvMode = context?.environmentMode ?? run.environmentMode
        const rows = this.session.db
          .select()
          .from(tables.approvalLeases)
          .where(
            and(
              eq(tables.approvalLeases.runId, runId),
              eq(tables.approvalLeases.origin, normalized),
              eq(tables.approvalLeases.status, 'active'),
              eq(tables.approvalLeases.scopeRevision, run.scopeRevision),
            ),
          )
          .all()
        if (!rows.length) return false

        const now = Date.now()
        const activeRows: ApprovalLeaseRow[] = []
        for (const row of rows) {
          const expiredByTime = row.expiresAt === null || row.expiresAt <= now
          const exhaustedByUses =
            row.maxUses === null || row.maxUses <= 0 || row.uses >= row.maxUses
          if (expiredByTime || exhaustedByUses) {
            this.session.db
              .update(tables.approvalLeases)
              .set({ status: 'expired', updatedAt: now })
              .where(eq(tables.approvalLeases.id, row.id))
              .run()
            continue
          }
          activeRows.push(row)
        }
        if (!activeRows.length) return false

        const baseMatchContext: LeaseMatchContext = {
          ...context,
          origin: normalized,
          environmentMode: effectiveEnvMode,
        }

        // 1. Typed 'route' scope: exact / normalized route match gated by the single canonical
        //    `evaluateLeaseEligibility` predicate (never overrides `prod_readonly`, non-overridable
        //    structural risks; allows explicitly approved exact route DELETE/multipart while
        //    `RequestAdmissionEngine` still routes structural mutations to `isStateChangeApproved`).
        let matched: ApprovalLeaseRow | undefined
        if (
          evaluateLeaseEligibility({
            ...baseMatchContext,
            scope: 'route',
            method: upperMethod,
            pathAndQuery,
            allowExplicitRouteStructural: true,
          }).eligible
        ) {
          matched = activeRows.find(
            row =>
              row.leaseScope === 'route' &&
              row.method === upperMethod &&
              routePatternSet.has(row.routePattern) &&
              matchesPersona(row),
          )
        }

        // 2. Typed 'prefix' scope: explicit operator prefix match (`/<seg1>/<seg2>/**`, >= 2 fixed
        //    segments) gated at match time by `evaluateLeaseEligibility` (enforces high-risk path
        //    exclusion, DELETE/GraphQL/JSON-RPC/body-destructive refusal, and prod_readonly refusal).
        if (!matched && !hasGlob) {
          for (const row of activeRows) {
            if (row.leaseScope !== 'prefix') continue
            if (row.method !== upperMethod || !matchesPersona(row)) continue
            if (
              !evaluateLeaseEligibility({
                ...baseMatchContext,
                scope: 'prefix',
                method: upperMethod,
                pathAndQuery,
                routePattern: row.routePattern,
              }).eligible
            ) {
              continue
            }
            const hit = matchesApprovedEndpointPattern(
              { origin: normalized, method: upperMethod, pathAndQuery },
              [
                {
                  origin: row.origin,
                  method: row.method,
                  pathPattern: row.routePattern,
                  source: 'operator_explicit',
                },
              ],
              baseMatchContext,
            )
            if (hit) {
              matched = row
              break
            }
          }
        }

        // 3. Typed 'host_nondestructive' scope: POST/PUT/PATCH only; gated at match time by
        //    `evaluateLeaseEligibility` (refuses DELETE, high-risk paths, GraphQL/JSON-RPC, body-destructive, prod_readonly).
        if (
          !matched &&
          evaluateLeaseEligibility({
            ...baseMatchContext,
            scope: 'host_nondestructive',
            method: upperMethod,
            pathAndQuery,
          }).eligible
        ) {
          matched = activeRows.find(
            row => row.leaseScope === 'host_nondestructive' && matchesPersona(row),
          )
        }

        if (!matched) return false
        const exhaustedAfterUse = matched.maxUses !== null && matched.uses + 1 >= matched.maxUses
        const updated = this.session.db
          .update(tables.approvalLeases)
          .set({
            uses: sql`${tables.approvalLeases.uses} + 1`,
            lastUsedAt: now,
            updatedAt: now,
            ...(exhaustedAfterUse ? { status: 'expired' as const } : {}),
          })
          .where(
            and(
              eq(tables.approvalLeases.id, matched.id),
              eq(tables.approvalLeases.status, 'active'),
              sql`${tables.approvalLeases.expiresAt} IS NOT NULL AND ${tables.approvalLeases.expiresAt} > ${now}`,
              sql`${tables.approvalLeases.maxUses} IS NOT NULL AND ${tables.approvalLeases.uses} < ${tables.approvalLeases.maxUses}`,
            ),
          )
          .returning({ id: tables.approvalLeases.id })
          .get()
        return Boolean(updated)
      },
      { behavior: 'immediate' },
    )
  }

  /** Ready-to-wire broker grant hook: `approvalLeases: storage.approvalLeaseAuthorizer(runId)`. */
  approvalLeaseAuthorizer(
    runId: string,
  ): (
    origin: string,
    method: string,
    pathAndQuery: string,
    personaHandle?: string | null,
    context?: LeaseMatchContext,
  ) => boolean {
    return (origin, method, pathAndQuery, personaHandle, context) =>
      this.leaseAuthorizes(runId, origin, method, pathAndQuery, personaHandle, context)
  }

  /**
   * Park an assignment in `awaiting_approval` with its worker slot released. The caller persists
   * the approval request separately; this is the non-blocking half of the operator opt-in flow.
   */
  parkWorkerForApproval(run: Run, assignmentId: string): Assignment {
    const existing = this.worker(assignmentId)
    if (existing.runId !== run.id) throw new Error('Assignment does not belong to this run.')
    if (!['queued', 'running', 'waiting_approval'].includes(existing.status)) {
      throw new Error(`Cannot park an assignment in state ${existing.status}.`)
    }
    const updated = this.updateWorker(assignmentId, {
      status: 'waiting_approval',
      approvalParkedAt: Date.now(),
      lease: null,
      leaseExpiresAt: null,
    })!
    this.session.event(
      run.id,
      'approval.worker_parked',
      `Worker parked awaiting approval; slot released.`,
      {
        assignmentId,
      },
    )
    return updated
  }

  parkedWorkerCount(runId: string): number {
    const row = this.session.client
      .prepare(
        `SELECT count(*) AS c FROM assignments WHERE run_id = ? AND status = 'waiting_approval' AND approval_parked_at IS NOT NULL AND lease IS NULL`,
      )
      .get(runId) as { c?: number } | undefined
    return Number(row?.c ?? 0)
  }
}

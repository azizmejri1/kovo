/**
 * Runs repository, layer 4 of the class chain behind `RunsRepository` (`./runs.ts`): the approved
 * attack surface — approval blast-radius previews, route/prefix approval application, approval policy,
 * environment mode, route denylist, origin roles, and candidate-host / dynamic-origin admission.
 */
import { eq } from 'drizzle-orm'
import {
  assetOriginForEnvironment, DEFAULT_APPROVAL_LEASE_TTL_MS, defaultMaxUsesForLeaseScope,
  type ApprovalBlastRadiusPreview, type ApprovalPolicy, type ApprovalScope, type ApprovedEndpointPattern,
  type Candidate, type DnsSource,
} from '../../../domain.ts'
import {
  deriveOperatorPrefixPattern, evaluateLeaseEligibility, hasApprovalPathGlobMetacharacters,
  HOST_NONDESTRUCTIVE_LEASE_METHOD, HOST_NONDESTRUCTIVE_LEASE_PATTERN, inspectApprovalPathGlobs,
  isPrefixApprovalPattern, matchesApprovedEndpointPattern, normalizeApprovalPathPattern,
  type ApprovalPathPatternSource,
} from '../../approval-pattern.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import {
  environmentModes, normalizeScopeOrigin, originRoles, type EnvironmentMode, type OriginRole,
} from '../../core/scope/policy.ts'
import type { ApprovalRequest, Run } from '../store-session.ts'
import { deriveDefaultEnvironmentMode } from './runs-lifecycle.ts'
import { RunsExchangesRepository } from './runs-exchanges.ts'

export abstract class RunsSurfaceRepository extends RunsExchangesRepository {
  setEnvironmentMode(run: Run, mode: EnvironmentMode): Run {
    if (!environmentModes.includes(mode)) throw new Error('Unknown environment mode.')
    if (['complete', 'stopped', 'failed'].includes(run.status)) {
      throw new Error('Cannot change the environment mode after a run has ended.')
    }
    const updated = this.updateRun(run.id, { environmentMode: mode })
    this.session.event(run.id, 'scope.environment_mode', `Environment contract set to ${mode}.`, {
      environmentMode: mode,
    })
    return updated
  }

  setRouteDenylist(run: Run, routes: readonly string[]): Run {
    const normalized: string[] = []
    for (const entry of routes) {
      const path = (entry ?? '').trim()
      if (!path) continue
      if (!path.startsWith('/')) throw new Error('Route denylist entries must start with "/".')
      if (/[\r\n\0]/.test(path)) throw new Error('Invalid route denylist entry.')
      normalized.push(path)
    }
    const updated = this.updateRun(run.id, { routeDenylist: [...new Set(normalized)] })
    this.session.event(run.id, 'scope.route_denylist', `Staging route denylist updated (${normalized.length} entries).`, {
      routeDenylist: updated.routeDenylist,
    })
    return updated
  }

  /**
   * Assign an origin to one of the three tiers. The legacy approved-candidate allowlist is the
   * target tier, so promoting/demoting is expressed as an edit to `approved` plus the role lists.
   */
  setOriginRole(run: Run, origin: string, role: OriginRole): Run {
    if (!originRoles.includes(role)) throw new Error('Unknown origin role.')
    return this.session.transaction(() => {
      const currentRun = this.run(run.id)
      const project = this.projects.project(currentRun.projectId)
      const validated = assetOriginForEnvironment(project.environment).parse(origin)
      const normalized = normalizeScopeOrigin(validated) ?? validated
      const candidate = currentRun.candidates.find(item => normalizeScopeOrigin(item.origin) === normalized)
      const approved = new Set(currentRun.approved)
      if (role === 'target') {
        if (!candidate) {
          throw new Error('Add the host to the run inventory before approving it as a target origin.')
        }
        approved.add(candidate.id)
      } else if (candidate) {
        approved.delete(candidate.id)
      }
      const without = (list: readonly string[] | undefined) =>
        [...(list ?? [])].filter(item => normalizeScopeOrigin(item) !== normalized)
      const updated = this.updateRun(currentRun.id, {
        approved: [...approved],
        authOrigins: role === 'auth' ? [...new Set([...without(currentRun.authOrigins), normalized])] : without(currentRun.authOrigins),
        assetOrigins: role === 'asset' ? [...new Set([...without(currentRun.assetOrigins), normalized])] : without(currentRun.assetOrigins),
      })
      const declined = new Set(this.getDeclinedOrigins(currentRun.id))
      if (role === 'target') {
        declined.delete(normalized)
      } else {
        declined.add(normalized)
      }
      this.writeDeclinedOrigins(currentRun.id, declined)
      this.session.event(currentRun.id, 'scope.origin_role', `Origin ${normalized} assigned the ${role} role.`, {
        origin: normalized, role,
      })
      return updated
    }, { behavior: 'immediate' })
  }

  /**
   * Compute server-side blast-radius previews across all 4 approval scopes (`once`, `route`,
   * `prefix`, `host_nondestructive`) against the run's real discovered endpoint inventory and
   * active pending approval queue (R2-09).
   */
  previewApprovalBlastRadius(
    runId: string,
    approvalId: string,
    options: { crossPersona?: boolean } = {},
  ): Record<ApprovalScope, ApprovalBlastRadiusPreview> {
    const run = this.run(runId)
    const ap = this.getApprovalRequest(runId, approvalId)
    const now = Date.now()
    const normalizedOrigin = normalizeScopeOrigin(ap.origin) ?? ap.origin.trim()
    const upperMethod = ap.method.trim().toUpperCase()
    const routePattern = normalizeApprovalPathPattern(ap.pathAndQuery, { source: 'card_path' })
    const derivedPrefixPattern = deriveOperatorPrefixPattern(ap.pathAndQuery)
    const routeEligibility = evaluateLeaseEligibility({
      scope: 'route',
      origin: ap.origin,
      method: upperMethod,
      pathAndQuery: ap.pathAndQuery,
      riskLevel: ap.riskLevel,
      environmentMode: run.environmentMode,
    })
    const prefixEligibility = evaluateLeaseEligibility({
      scope: 'prefix',
      origin: ap.origin,
      method: upperMethod,
      pathAndQuery: ap.pathAndQuery,
      routePattern: derivedPrefixPattern,
      riskLevel: ap.riskLevel,
      environmentMode: run.environmentMode,
    })
    const prefixPattern = prefixEligibility.eligible ? derivedPrefixPattern : null
    const hostEligibility = evaluateLeaseEligibility({
      scope: 'host_nondestructive',
      origin: ap.origin,
      method: upperMethod,
      pathAndQuery: ap.pathAndQuery,
      riskLevel: ap.riskLevel,
      environmentMode: run.environmentMode,
    })
    const hostEligible = hostEligibility.eligible
    const cardPersona = ap.personaHandle?.trim() || null
    const crossPersona = Boolean(options.crossPersona)
    const pendingPersonaMatches = (other: ApprovalRequest): boolean =>
      crossPersona || (other.personaHandle?.trim() || null) === cardPersona

    const inventoryRows = this.session.db.select({
      origin: tables.endpoints.origin,
      method: tables.endpoints.method,
      pathTemplate: tables.endpoints.pathTemplate,
    }).from(tables.endpoints).where(eq(tables.endpoints.runId, runId)).all()
      .filter(ep => (normalizeScopeOrigin(ep.origin) ?? ep.origin.trim()) === normalizedOrigin)

    const otherPending = this.listApprovalRequests(runId, 'pending').filter(req =>
      req.id !== ap.id &&
      req.scopeRevision === run.scopeRevision &&
      req.expiresAt > now &&
      (normalizeScopeOrigin(req.origin) ?? req.origin.trim()) === normalizedOrigin &&
      pendingPersonaMatches(req),
    )

    const SAMPLE_LIMIT = 5
    const formatRoute = (m: string, p: string) => `${m.trim().toUpperCase()} ${p}`

    // Route scope matches
    const routeMatches: string[] = []
    const routeSeen = new Set<string>()
    for (const ep of inventoryRows) {
      const epMethod = ep.method.trim().toUpperCase()
      if (epMethod !== upperMethod) continue
      const epNorm = normalizeApprovalPathPattern(ep.pathTemplate, { source: 'operator_explicit' })
      const hit =
        (routePattern !== '' && epNorm === routePattern) ||
        Boolean(matchesApprovedEndpointPattern(
          { origin: ep.origin, method: epMethod, pathAndQuery: ep.pathTemplate },
          [{ origin: ap.origin, method: upperMethod, pathPattern: routePattern, source: 'card_path' }],
        ))
      if (!hit) continue
      const label = formatRoute(epMethod, ep.pathTemplate)
      if (!routeSeen.has(label)) {
        routeSeen.add(label)
        routeMatches.push(label)
      }
    }
    const routePendingExtra = otherPending.filter(req =>
      req.method.trim().toUpperCase() === upperMethod &&
      normalizeApprovalPathPattern(req.pathAndQuery, { source: 'card_path' }) === routePattern,
    ).length

    // Prefix scope matches
    const prefixMatches: string[] = []
    let prefixPendingExtra = 0
    if (prefixPattern && isPrefixApprovalPattern(prefixPattern)) {
      const prefixBase = prefixPattern.slice(0, -3)
      const prefixSeen = new Set<string>()
      for (const ep of inventoryRows) {
        const epMethod = ep.method.trim().toUpperCase()
        if (epMethod !== upperMethod) continue
        if (
          !evaluateLeaseEligibility({
            scope: 'prefix',
            origin: ep.origin,
            method: epMethod,
            pathAndQuery: ep.pathTemplate,
            routePattern: prefixPattern,
            environmentMode: run.environmentMode,
          }).eligible
        ) continue
        const epNorm = normalizeApprovalPathPattern(ep.pathTemplate, { source: 'operator_explicit' })
        const hit =
          (epNorm !== '' && (epNorm === prefixBase || epNorm.startsWith(`${prefixBase}/`))) ||
          Boolean(matchesApprovedEndpointPattern(
            { origin: ep.origin, method: epMethod, pathAndQuery: ep.pathTemplate },
            [{ origin: ap.origin, method: upperMethod, pathPattern: prefixPattern, source: 'operator_explicit' }],
            { environmentMode: run.environmentMode },
          ))
        if (!hit) continue
        const label = formatRoute(epMethod, ep.pathTemplate)
        if (!prefixSeen.has(label)) {
          prefixSeen.add(label)
          prefixMatches.push(label)
        }
      }
      prefixPendingExtra = otherPending.filter(req =>
        req.method.trim().toUpperCase() === upperMethod &&
        evaluateLeaseEligibility({
          scope: 'prefix',
          origin: req.origin,
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          routePattern: prefixPattern,
          riskLevel: req.riskLevel,
          environmentMode: run.environmentMode,
        }).eligible &&
        Boolean(matchesApprovedEndpointPattern(
          { origin: req.origin, method: req.method, pathAndQuery: req.pathAndQuery },
          [{ origin: ap.origin, method: upperMethod, pathPattern: prefixPattern, source: 'operator_explicit' }],
          { environmentMode: run.environmentMode },
        )),
      ).length
    }

    // Host non-destructive scope matches
    const hostMatches: string[] = []
    let hostPendingExtra = 0
    if (hostEligible) {
      const hostSeen = new Set<string>()
      for (const ep of inventoryRows) {
        const epMethod = ep.method.trim().toUpperCase()
        if (
          !evaluateLeaseEligibility({
            scope: 'host_nondestructive',
            origin: ep.origin,
            method: epMethod,
            pathAndQuery: ep.pathTemplate,
            environmentMode: run.environmentMode,
          }).eligible
        ) continue
        const label = formatRoute(epMethod, ep.pathTemplate)
        if (!hostSeen.has(label)) {
          hostSeen.add(label)
          hostMatches.push(label)
        }
      }
      hostPendingExtra = otherPending.filter(req =>
        evaluateLeaseEligibility({
          scope: 'host_nondestructive',
          origin: req.origin,
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          riskLevel: req.riskLevel,
          environmentMode: run.environmentMode,
        }).eligible,
      ).length
    }

    return {
      once: {
        scope: 'once',
        origin: normalizedOrigin,
        method: upperMethod,
        pattern: routePattern || ap.pathAndQuery,
        eligible: true,
        matchingRouteCount: 1,
        sampleRoutes: [formatRoute(upperMethod, routePattern || ap.pathAndQuery)],
        pendingApprovalCount: 1,
        defaultTtlMs: null,
        defaultMaxUses: null,
        personaHandle: cardPersona,
        personaBoundByDefault: cardPersona !== null,
      },
      route: {
        scope: 'route',
        origin: normalizedOrigin,
        method: upperMethod,
        pattern: routePattern || ap.pathAndQuery,
        eligible: Boolean(routePattern && routePattern !== '/**' && routeEligibility.eligible),
        ineligibleReason: routeEligibility.eligible ? null : (routeEligibility.reason ?? null),
        matchingRouteCount: routeMatches.length,
        sampleRoutes: routeMatches.slice(0, SAMPLE_LIMIT),
        pendingApprovalCount: 1 + routePendingExtra,
        defaultTtlMs: DEFAULT_APPROVAL_LEASE_TTL_MS,
        defaultMaxUses: defaultMaxUsesForLeaseScope('route'),
        personaHandle: cardPersona,
        personaBoundByDefault: cardPersona !== null,
      },
      prefix: {
        scope: 'prefix',
        origin: normalizedOrigin,
        method: upperMethod,
        pattern: prefixPattern ?? '',
        eligible: Boolean(prefixPattern),
        ineligibleReason: prefixPattern ? null : (prefixEligibility.reason ?? 'Prefix leases require at least two concrete non-high-risk prefix segments.'),
        matchingRouteCount: prefixMatches.length,
        sampleRoutes: prefixMatches.slice(0, SAMPLE_LIMIT),
        pendingApprovalCount: prefixPattern ? 1 + prefixPendingExtra : 0,
        defaultTtlMs: DEFAULT_APPROVAL_LEASE_TTL_MS,
        defaultMaxUses: defaultMaxUsesForLeaseScope('prefix'),
        personaHandle: cardPersona,
        personaBoundByDefault: cardPersona !== null,
      },
      host_nondestructive: {
        scope: 'host_nondestructive',
        origin: normalizedOrigin,
        method: HOST_NONDESTRUCTIVE_LEASE_METHOD,
        pattern: HOST_NONDESTRUCTIVE_LEASE_PATTERN,
        eligible: hostEligible,
        ineligibleReason: hostEligible ? null : (hostEligibility.reason ?? 'Host non-destructive leases exclude high-risk, external-mutation, and glob routes.'),
        matchingRouteCount: hostMatches.length,
        sampleRoutes: hostMatches.slice(0, SAMPLE_LIMIT),
        pendingApprovalCount: hostEligible ? 1 + hostPendingExtra : 0,
        defaultTtlMs: DEFAULT_APPROVAL_LEASE_TTL_MS,
        defaultMaxUses: defaultMaxUsesForLeaseScope('host_nondestructive'),
        personaHandle: cardPersona,
        personaBoundByDefault: cardPersona !== null,
      },
    }
  }

  /**
   * Shared authoritative path for `route` (`approve_similar_endpoint` & `decide_approval(scope='route')`)
   * and `prefix` (`decide_approval(scope='prefix')`) operator approvals.
   */
  protected applyRouteOrPrefixApproval(
    currentRun: Run,
    existing: ApprovalRequest,
    opts: {
      mode: 'route' | 'prefix'
      prefixPattern?: string
      allowAlreadyApproved?: boolean
      expiresInMs?: number
      maxUses?: number
      crossPersona?: boolean
      now: number
    },
  ): ApprovalRequest {
    const { mode, now } = opts
    const crossPersona = Boolean(opts.crossPersona)
    const existingPersona = existing.personaHandle?.trim() || null
    let updated = existing
    if (existing.status === 'pending') {
      if (existing.scopeRevision !== currentRun.scopeRevision) {
        this.session.db.update(tables.approvalRequests).set({ status: 'canceled', decidedAt: now })
          .where(eq(tables.approvalRequests.id, existing.id)).run()
        throw new Error('Scope changed before this approval could be decided.')
      }
      const scopeNote = mode === 'prefix'
        ? `Approved by operator with prefix pattern ${existing.method.toUpperCase()} ${opts.prefixPattern}.`
        : 'Approved by operator with similar endpoint pattern.'
      updated = this.session.db.update(tables.approvalRequests).set({
        status: 'approved',
        decidedBy: 'operator',
        decidedAt: now,
        policyNote: existing.policyNote ? `${existing.policyNote} ${scopeNote}` : scopeNote,
      }).where(eq(tables.approvalRequests.id, existing.id)).returning().get()!
    } else if (!(opts.allowAlreadyApproved && existing.status === 'approved')) {
      throw new Error(`Approval request is already ${existing.status}.`)
    }

    const globInspection = inspectApprovalPathGlobs(existing.pathAndQuery)
    const pathPattern = mode === 'prefix'
      ? opts.prefixPattern!
      : normalizeApprovalPathPattern(existing.pathAndQuery, { source: 'card_path' })
    if (!pathPattern || pathPattern === '/**') {
      throw new Error('Cannot create an approved endpoint pattern from a malformed or bare wildcard path.')
    }
    const patternSource: ApprovalPathPatternSource = mode === 'prefix' ? 'operator_explicit' : 'card_path'
    const lease = this.grantApprovalLease(currentRun, {
      origin: existing.origin,
      method: existing.method.toUpperCase(),
      pathAndQuery: mode === 'prefix' ? pathPattern : existing.pathAndQuery,
      source: patternSource,
      leaseScope: mode,
      personaHandle: existing.personaHandle,
      crossPersona,
      sourceApprovalId: existing.id,
      createdBy: 'operator',
      ...(opts.expiresInMs !== undefined ? { expiresInMs: opts.expiresInMs } : {}),
      ...(opts.maxUses !== undefined ? { maxUses: opts.maxUses } : {}),
    })
    const leaseOrigin = normalizeScopeOrigin(lease.origin) ?? lease.origin.trim()
    const leaseMethod = lease.method.trim().toUpperCase()
    const leasePersona = lease.personaHandle?.trim() || null

    // Bulk-approve currently pending cards matching this newly granted live lease (`R3-03`).
    // Matches strictly on the bounded lease (origin, method, scopeRevision, persona binding,
    // typed leaseScope + routePattern, and `evaluateLeaseEligibility`), never unbounded patterns.
    let matchedPendingCount = 0
    for (const req of this.listApprovalRequests(currentRun.id, 'pending')) {
      if (req.id === existing.id || req.scopeRevision !== lease.scopeRevision) continue
      if ((normalizeScopeOrigin(req.origin) ?? req.origin.trim()) !== leaseOrigin) continue
      if (req.method.trim().toUpperCase() !== leaseMethod) continue
      if (!lease.crossPersona && (req.personaHandle?.trim() || null) !== leasePersona) continue
      if (
        lease.leaseScope === 'prefix' &&
        !evaluateLeaseEligibility({
          scope: 'prefix',
          origin: req.origin,
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          routePattern: lease.routePattern,
          riskLevel: req.riskLevel,
          environmentMode: currentRun.environmentMode,
        }).eligible
      ) {
        continue
      }
      const matchesLease = lease.leaseScope === 'prefix'
        ? Boolean(
            !hasApprovalPathGlobMetacharacters(req.pathAndQuery) &&
            matchesApprovedEndpointPattern(
              { origin: leaseOrigin, method: leaseMethod, pathAndQuery: req.pathAndQuery },
              [{
                origin: lease.origin,
                method: leaseMethod,
                pathPattern: lease.routePattern,
                source: 'operator_explicit',
                scopeRevision: lease.scopeRevision,
              }],
              { environmentMode: currentRun.environmentMode },
            ),
          )
        : normalizeApprovalPathPattern(req.pathAndQuery, { source: 'card_path' }) === lease.routePattern
      if (matchesLease) {
        this.session.db.update(tables.approvalRequests).set({
          status: 'approved',
          decidedBy: 'auto-review:rule',
          decidedAt: now,
          riskLevel: req.riskLevel ?? existing.riskLevel ?? 'medium',
          policyNote: `Auto-approved via operator-approved ${mode} lease ${leaseMethod} ${lease.routePattern}.`,
        }).where(eq(tables.approvalRequests.id, req.id)).run()
        matchedPendingCount += 1
      }
    }

    this.syncProjectedPatterns(currentRun.id, currentRun.scopeRevision, now)

    this.session.event(currentRun.id, 'approval.pattern_approved', `Approved ${mode === 'prefix' ? 'prefix' : 'similar'} probes matching ${leaseMethod} ${lease.origin}${lease.routePattern}.`, {
      approvalId: existing.id,
      leaseId: lease.id,
      scope: mode,
      origin: lease.origin,
      method: leaseMethod,
      pathPattern: lease.routePattern,
      matchedPendingCount,
      crossPersona,
      ...(globInspection.hasGlobMetacharacters
        ? { containsGlobMetacharacters: true, globSegments: globInspection.globSegments }
        : {}),
    })
    this.session.message(currentRun.id, currentRun.coordinatorId, 'kovo',
      `Approved ${existing.method} ${existing.origin}${existing.pathAndQuery} and future probes matching ${leaseMethod} ${lease.routePattern}.`)
    return updated
  }

  setApprovalPolicy(run: Run, approvalPolicy: ApprovalPolicy) {
    this.session.transaction(() => {
      const currentRun = this.run(run.id)
      if (['complete', 'stopped', 'failed'].includes(currentRun.status)) {
        throw new Error('Cannot change approval policy after a run has ended.')
      }
      const previous = currentRun.approvalPolicy ?? 'auto_review'
      const project = this.projects.project(currentRun.projectId)
      const derivedEnvironmentMode = !this.hasExplicitEnvironmentMode(currentRun.id)
        ? deriveDefaultEnvironmentMode(project.environment, currentRun.capabilityTier, approvalPolicy)
        : undefined
      this.updateRun(currentRun.id, {
        approvalPolicy,
        ...(derivedEnvironmentMode !== undefined && derivedEnvironmentMode !== currentRun.environmentMode
          ? { environmentMode: derivedEnvironmentMode }
          : {}),
      })
      let autoApprovedCount = 0
      if (approvalPolicy === 'yolo') {
        const now = Date.now()
        const pending = this.listApprovalRequests(currentRun.id, 'pending')
        for (const req of pending) {
          if (req.scopeRevision !== currentRun.scopeRevision) {
            this.session.db.update(tables.approvalRequests).set({ status: 'canceled', decidedAt: now })
              .where(eq(tables.approvalRequests.id, req.id)).run()
            continue
          }
          this.session.db.update(tables.approvalRequests).set({
            status: 'approved',
            decidedBy: 'auto-yolo',
            decidedAt: now,
            riskLevel: 'low',
            policyNote: 'Auto-approved when operator switched Tier 3 policy to YOLO autonomous mode.',
          }).where(eq(tables.approvalRequests.id, req.id)).run()
          autoApprovedCount += 1
          // kovo-cap: render:event-message path preview
          this.session.event(currentRun.id, 'approval.auto_approved', `Auto-approved ${req.method} ${req.origin}${req.pathAndQuery.slice(0, 80)} via YOLO policy switch.`, {
            approvalId: req.id, assignmentId: req.assignmentId, decidedBy: 'auto-yolo',
          })
        }
      }
      this.session.event(currentRun.id, 'approval.policy_changed', `Tier 3 approval policy switched from ${previous} to ${approvalPolicy}.`, {
        previous, approvalPolicy, autoApprovedCount,
      })
      this.session.message(currentRun.id, currentRun.coordinatorId, 'kovo',
        `Tier 3 approval policy updated to ${approvalPolicy}${autoApprovedCount > 0 ? ` (${autoApprovedCount} pending ${autoApprovedCount === 1 ? 'request' : 'requests'} auto-approved)` : ''}.`)
    }, { behavior: 'immediate' })
  }

  approveSimilarEndpoint(run: Run, approvalId: string) {
    this.session.transaction(() => {
      const currentRun = this.run(run.id)
      const existing = this.getApprovalRequest(currentRun.id, approvalId)
      this.applyRouteOrPrefixApproval(currentRun, existing, {
        mode: 'route',
        allowAlreadyApproved: true,
        now: Date.now(),
      })
    }, { behavior: 'immediate' })
  }

  approveAllPending(run: Run): number {
    return this.session.transaction(() => {
      const currentRun = this.run(run.id)
      const now = Date.now()
      const pending = this.listApprovalRequests(currentRun.id, 'pending')
      let approvedCount = 0
      for (const req of pending) {
        if (req.scopeRevision !== currentRun.scopeRevision) {
          this.session.db.update(tables.approvalRequests).set({ status: 'canceled', decidedAt: now })
            .where(eq(tables.approvalRequests.id, req.id)).run()
          continue
        }
        this.session.db.update(tables.approvalRequests).set({
          status: 'approved',
          decidedBy: 'operator',
          decidedAt: now,
          policyNote: 'Batch-approved by operator (Approve all pending).',
        }).where(eq(tables.approvalRequests.id, req.id)).run()
        this.grantApprovalLease(currentRun, {
          origin: req.origin,
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          personaHandle: req.personaHandle,
          sourceApprovalId: req.id,
          createdBy: 'operator',
        })
        approvedCount += 1
      }
      this.session.event(currentRun.id, 'approval.batch_approved', `Operator batch-approved ${approvedCount} pending Tier 3 ${approvedCount === 1 ? 'request' : 'requests'}.`, {
        approvedCount,
      })
      if (approvedCount > 0) {
        this.session.message(currentRun.id, currentRun.coordinatorId, 'kovo',
          `Batch-approved ${approvedCount} pending Tier 3 ${approvedCount === 1 ? 'probe' : 'probes'}.`)
      }
      return approvedCount
    }, { behavior: 'immediate' })
  }

  removeApprovedPattern(
    run: Run,
    input: { origin: string; method: string; pathPattern: string; scopeRevision?: number },
  ): ApprovedEndpointPattern[] {
    return this.session.transaction(() => {
      const currentRun = this.run(run.id)
      const normalizedOrigin = normalizeScopeOrigin(input.origin) ?? input.origin.trim()
      const normalizedMethod = input.method.trim().toUpperCase()
      const normalizedPattern = input.pathPattern.trim()
      const targetScopeRevision = input.scopeRevision ?? currentRun.scopeRevision

      const matchingLeases = this.listApprovalLeases(currentRun.id, 'active').filter(lease =>
        (normalizeScopeOrigin(lease.origin) ?? lease.origin.trim()) === normalizedOrigin &&
        lease.method.trim().toUpperCase() === normalizedMethod &&
        lease.routePattern.trim() === normalizedPattern &&
        lease.scopeRevision === targetScopeRevision,
      )
      for (const lease of matchingLeases) {
        this.revokeApprovalLease(currentRun, lease.id, 'Approved endpoint pattern removed by operator.')
      }

      if (matchingLeases.length === 0) {
        throw new Error('Approved endpoint pattern not found.')
      }
      const remaining = this.syncProjectedPatterns(currentRun.id, currentRun.scopeRevision)
      this.session.event(
        currentRun.id,
        'approval.pattern_removed',
        `Removed approved endpoint pattern ${normalizedMethod} ${normalizedOrigin}${normalizedPattern}.`,
        {
          origin: normalizedOrigin,
          method: normalizedMethod,
          pathPattern: normalizedPattern,
          removedCount: matchingLeases.length,
        },
      )
      return remaining
    }, { behavior: 'immediate' })
  }

  suggestCandidateHost(run: Run, origin: string, source: string, thirdParty = false, dnsSource?: DnsSource | null) {
    return this.session.transaction(() => {
      // Only classifier-backed callers (DNS evidence) may refresh a stored classification; bare worker suggestions never do.
      const reclassified = dnsSource !== undefined && this.projects.reconcileRunCandidateClassification(run.id, origin, { thirdParty, dnsSource }).changed
      const currentRun = this.run(run.id)
      if (currentRun.candidates.some(candidate => candidate.origin === origin)) {
        return { added: false, origin, ...(reclassified ? { reclassified: true as const } : {}) }
      }
      const asset = this.projects.saveCandidate(
        currentRun.projectId, { origin, source: redact(source), thirdParty, ...(dnsSource !== undefined ? { dnsSource } : {}) }, false,
      )
      const discovery = this.workerList(currentRun.id).find(worker => worker.phase === 'discovery' && worker.assetId === null)
      const sourceEv = discovery && this.recordInventory(currentRun, discovery, 'Candidate source', [asset])
      const candidate = sourceEv ? { ...asset, sourceEvidenceId: sourceEv.id } : asset
      this.updateRun(currentRun.id, { candidates: [...currentRun.candidates, candidate] })
      this.session.event(currentRun.id, 'asset.candidate', `Worker suggested candidate host ${origin} (unapproved until scope approval).`, {
        id: asset.id, origin: asset.origin, source: redact(source), thirdParty, sourceEvidenceId: sourceEv?.id,
      })
      return { added: true, id: asset.id, origin: asset.origin, ...(reclassified ? { reclassified: true as const } : {}) }
    }, { behavior: 'immediate' })
  }

  /**
   * Canonical server-side gate for every dynamic/automatic scope admission (Phase-0 subdomain
   * auto-admit, local-lab runner boot, etc.). Enforces operator-declined persistence (`R2-H-5`),
   * refuses third-party origins, bumps `scopeRevision`, and emits `asset.auto_admitted`.
   */
  admitDynamicOrigin(input: {
    runId: string
    origin: string
    source: string
    thirdParty?: boolean
    dnsSource?: DnsSource | null
    anchor?: string | null
    reason?: string
  }): {
    admitted: boolean
    reason: 'admitted' | 'already_approved' | 'declined_by_operator' | 'third_party' | 'run_ended' | 'invalid_origin'
    candidate?: Candidate
    scopeRevision: number
  } {
    return this.session.transaction(() => {
      const run = this.run(input.runId)
      if (['complete', 'stopped', 'failed'].includes(run.status)) {
        return { admitted: false, reason: 'run_ended', scopeRevision: run.scopeRevision }
      }
      const normalizedOrigin = normalizeScopeOrigin(input.origin)
      if (!normalizedOrigin) {
        return { admitted: false, reason: 'invalid_origin', scopeRevision: run.scopeRevision }
      }
      const project = this.projects.project(run.projectId)
      try {
        assetOriginForEnvironment(project.environment).parse(normalizedOrigin)
      } catch {
        return { admitted: false, reason: 'invalid_origin', scopeRevision: run.scopeRevision }
      }

      this.suggestCandidateHost(run, normalizedOrigin, input.source, Boolean(input.thirdParty), input.dnsSource)
      const withCand = this.run(run.id)
      const cand = withCand.candidates.find(c => (normalizeScopeOrigin(c.origin) ?? c.origin) === normalizedOrigin)
      if (!cand) {
        return { admitted: false, reason: 'invalid_origin', scopeRevision: withCand.scopeRevision }
      }
      if (input.thirdParty || cand.thirdParty) {
        return { admitted: false, reason: 'third_party', candidate: cand, scopeRevision: withCand.scopeRevision }
      }
      if (this.isOriginDeclined(withCand.id, normalizedOrigin)) {
        return { admitted: false, reason: 'declined_by_operator', candidate: cand, scopeRevision: withCand.scopeRevision }
      }
      if (withCand.approved.includes(cand.id)) {
        return { admitted: false, reason: 'already_approved', candidate: cand, scopeRevision: withCand.scopeRevision }
      }

      const nextScopeRevision = withCand.scopeRevision + 1
      this.updateRun(withCand.id, {
        approved: [...withCand.approved, cand.id],
        scopeRevision: nextScopeRevision,
      })
      this.session.event(withCand.id, 'asset.auto_admitted', `Auto-admitted host ${cand.origin} at scope revision ${nextScopeRevision}.`, {
        id: cand.id,
        origin: cand.origin,
        source: redact(input.source),
        anchor: input.anchor ?? null,
        reason: input.reason ?? 'dynamic_scope_admission',
        scopeRevision: nextScopeRevision,
      })
      return {
        admitted: true,
        reason: 'admitted',
        candidate: cand,
        scopeRevision: nextScopeRevision,
      }
    }, { behavior: 'immediate' })
  }
}

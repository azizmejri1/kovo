/**
 * `Execution` grant layer: origin admission, canary listener/DNS configuration, per-worker broker
 * grants (persona session clones, tier-3 state-change approval, broker audit + circuit handling),
 * board delegation, capability vaults and endpoint/replay coverage marks.
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { ExecutionRunLifecycle } from './execution-run-lifecycle.ts'
import type { Assignment, BoardMessageRow, Run, Store } from '../store.ts'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import { BrokerDenied, type Grant } from '../boundary/transport/broker.ts'
import { redact, type NamedSecret } from '../redact.ts'
import {
  authorizeStateChange,
  isLocalLabAutoApprovalOrigin,
} from '../boundary/transport/approval-judge.ts'
import { consumeBurstInstance } from '../tier3-approval.ts'
import { circuitBreakAction, type FrontierWaveController } from './assignments/exec-dispatch.ts'
import { ExecBoardManager } from './frontier/exec-board.ts'
import { ExecVerifier } from '../verify/inline/exec-verify.ts'
import type { DerivedCapabilityVault } from '../boundary/custody/derived.ts'
import { getOrCreatePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { RunTier3ApprovalCoordinator } from '../run-actor.ts'
import type { ExecActiveJob, ExecCoordinatorTask } from './exec-exchange.ts'

type Active = ExecActiveJob
type CoordinatorTask = ExecCoordinatorTask

export abstract class ExecutionGrants extends ExecutionRunLifecycle {
  protected isCanaryDnsConfigured(): boolean {
    return Boolean(
      defaultRuntimeEnv().env.KOVO_CANARY_DNS_HOST ||
      defaultRuntimeEnv().env.KOVO_CANARY_DNS_PORT ||
      defaultRuntimeEnv().env.KOVO_CANARY_DNS_DOMAIN,
    )
  }

  protected isCanaryListenerConfigured(): boolean {
    return Boolean(
      defaultRuntimeEnv().env.KOVO_CANARY_PUBLIC_URL ||
      defaultRuntimeEnv().env.KOVO_CANARY_BASE_URL ||
      defaultRuntimeEnv().env.KOVO_CANARY_PORT ||
      defaultRuntimeEnv().env.KOVO_CANARY_ENABLE === '1' ||
      this.isCanaryDnsConfigured(),
    )
  }

  protected permitted(run: Run, origin: string) {
    return run.candidates.some(asset => asset.origin === origin && run.approved.includes(asset.id))
  }

  protected approvedOriginsSet(run: Run): Set<string> {
    return new Set(
      run.candidates.filter(asset => run.approved.includes(asset.id)).map(asset => asset.origin),
    )
  }

  protected projectReposMount(projectId: string): { reposDir?: string; mountedRepos: string[] } {
    try {
      const dir = projectReposDir(this.storage.directory, projectId)
      const mountedRepos = listMountedRepos(dir)
      return mountedRepos.length > 0 ? { reposDir: dir, mountedRepos } : { mountedRepos: [] }
    } catch {
      return { mountedRepos: [] }
    }
  }

  /** C2-B single authoritative per-run wall-clock reader (see `RunWallClockBudgets.resolve`). */
  protected runMaxDurationMs(run?: { id: string; maxDurationMs?: number } | null): number {
    return this.wallClock.resolve(run)
  }

  private isOverlappedFloorAssignment(runId: string, assignmentId: string): boolean {
    const lane = this.agenticLaneJobs.get(runId)
    return Boolean(lane?.allowThreatModelPhase && lane.assignmentId === assignmentId)
  }

  protected authorize(job: Active): boolean {
    let current: Assignment
    let run: Run
    try {
      current = this.storage.worker(job.assignment.id)
      run = this.storage.run(current.runId)
    } catch {
      return false
    }
    if (current.lease !== job.assignment.lease) return false
    if (!['running', 'waiting_approval'].includes(current.status)) return false
    if (current.phase === 'retest') {
      return [...job.origins].every(origin => this.permitted(run, origin))
    }
    const phaseAllowed =
      run.phase === current.phase ||
      (current.phase === 'investigation' &&
        run.phase === 'threat_model' &&
        this.isOverlappedFloorAssignment(run.id, current.id))
    return (
      run.status === 'running' &&
      phaseAllowed &&
      current.goalRevision === run.goalRevision &&
      [...job.origins].every(origin => this.permitted(run, origin))
    )
  }

  protected check(job: Active): Run {
    job.controller.signal.throwIfAborted()
    if (!this.authorize(job)) throw new BrokerDenied('The assignment is no longer authorized.')
    return this.storage.run(job.assignment.runId)
  }

  protected currentCoordinator(runId: string, task: CoordinatorTask): boolean {
    try {
      const run = this.storage.run(runId)
      return (
        run.status === 'running' &&
        run.goalRevision === task.goalRevision &&
        (task.scopeRevision === undefined || run.scopeRevision === task.scopeRevision) &&
        !task.controller.signal.aborted
      )
    } catch {
      return false
    }
  }

  /** Tier-3 state-change approver bound into a worker grant (`R3-03` lease / single-use fingerprint / local-lab). */
  protected grantStateChangeApprover(
    job: Active,
    run: Run,
    project: ReturnType<Store['project']>,
    allowLocalLab: boolean,
    currentSecrets: () => NamedSecret[],
  ): NonNullable<Grant['isStateChangeApproved']> {
    return (origin, method, pathAndQuery, context) => {
      const fresh = this.storage.run(run.id)
      const localLabAutoApproval =
        project.environment === 'local-lab' &&
        allowLocalLab &&
        defaultRuntimeEnv().env.KOVO_ALLOW_LOCAL_LAB === '1' &&
        fresh.capabilityTier >= 3 &&
        (fresh.approvalPolicy ?? 'auto_review') !== 'strict' &&
        isLocalLabAutoApprovalOrigin(origin)
      // Skip the safety judge only for an active bounded durable lease or an exact single-use
      // fingerprint (`R3-03`). Durable authorization is owned exclusively by `approval_leases`
      // (enforcing TTL, maxUses, persona binding, and strict scopeRevision equality — never
      // unbounded legacy run-level patterns or `scopeRevision === undefined`).
      const verdict = authorizeStateChange({
        runId: run.id,
        origin,
        method,
        pathAndQuery,
        scopeRevision: fresh.scopeRevision,
        context,
        leaseAuthorizes:
          project.environment === 'local-lab'
            ? undefined
            : this.storage.approvalLeaseAuthorizer(run.id),
        ledger: this.stateChangeApprovals,
        localLabAutoApproval,
      })
      if (verdict.via === 'local_lab') {
        // Persist the zero-trust audit trail BEFORE the state change leaves the broker:
        // origin-bound local-lab auto-approval is attributed distinctly from rule/judge/yolo.
        this.storage.recordAutoApprovalDecision(fresh, job.assignment, {
          origin,
          method,
          pathAndQuery,
          rationale: `Local-lab Tier-3 state change during step "${job.assignment.stepId ?? 'step'}"`,
          requestPreview: `${method.toUpperCase()} ${origin}${pathAndQuery}`,
          decision: 'approved',
          decidedBy: 'auto-review:local-lab',
          riskLevel: 'medium',
          policyNote:
            'Authorized local-lab loopback/lab-internal origin; broker destructive-payload, webshell, SSRF metadata and RPS invariants enforced.',
          secrets: currentSecrets(),
        })
      }
      if (verdict.approved) return true
      // A synchronized burst of identical requests registers one single-use instance per request
      // under the same exact fingerprint; each retry consumes exactly one, never more.
      if (
        context &&
        consumeBurstInstance(this.burstApprovalInstances, {
          runId: run.id,
          origin,
          method,
          pathAndQuery,
          scopeRevision: fresh.scopeRevision,
          personaHandle: context.personaHandle ?? null,
          bodyHash: context.bodyHash,
          body: context.body,
          hasMultipart: context.hasMultipart,
          isRaceBurst: context.isRaceBurst,
          isRceProof: context.isRceProof,
        })
      )
        return true
      return false
    }
  }

  /** Broker audit hook bound into a worker grant: scrubbed audit events plus origin/route circuit handling. */
  protected grantAuditHook(
    job: Active,
    run: Run,
    currentSecrets: () => NamedSecret[],
  ): Grant['audit'] {
    return (outcome, origin, status, meta) => {
      if (outcome === 'allowed') job.origins.add(origin)
      let host = origin
      try {
        host = new URL(origin).hostname
      } catch {
        /* keep raw origin */
      }
      const auditSecrets = currentSecrets()
      const scrubMeta = (value: string | undefined, maxLen: number): string | undefined => {
        if (typeof value !== 'string') return undefined
        const cleaned = redact(value, auditSecrets)
          .replace(/[\r\n\0]+/g, ' ')
          .trim()
        if (!cleaned) return undefined
        return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned
      }
      const reason = scrubMeta(meta?.reason, 512)
      const method = scrubMeta(meta?.method, 32)
      const path = scrubMeta(meta?.path, 512)
      const persona = scrubMeta(meta?.persona, 128)
      let message = `Broker ${outcome} for ${host}${status ? ` (${status})` : ''}.`
      if (outcome === 'denied' && (reason || method || path)) {
        const targetPart =
          method && path
            ? `${method} ${path} on ${host}`
            : method
              ? `${method} on ${host}`
              : path
                ? `${path} on ${host}`
                : `for ${host}`
        message = reason
          ? `Broker denied ${targetPart} (${reason})`
          : `Broker denied ${targetPart}.`
      }
      this.storage.event(run.id, 'broker.' + outcome, message, {
        assignmentId: job.assignment.id,
        origin,
        status,
        ...(reason !== undefined ? { reason } : {}),
        ...(method !== undefined ? { method } : {}),
        ...(path !== undefined ? { path } : {}),
        ...(persona !== undefined ? { persona } : {}),
      })
      if (outcome === 'circuit_open') {
        const fresh = this.storage.run(run.id)
        // A `circuit_open` audit also fires for *route-scoped* 5xx cooldowns (a single endpoint
        // returning 5xx, often the target's own response to an approved injection probe). Those
        // are evidence, not target unavailability: only an origin-wide trip may block traffic or
        // pause the run. Pausing on a route trip abandoned planned steps for the rest of the wall clock.
        const originWide = this.broker.isCircuitOpen(origin)
        const approvedOrigins = [...this.approvedOriginsSet(fresh)]
        const action = circuitBreakAction({
          originWide,
          approvedOrigins,
          trippedOrigin: origin,
          isOpen: candidate => this.broker.isCircuitOpen(candidate),
        })
        if (fresh.status === 'running' && action === 'continue') {
          this.storage.event(
            run.id,
            'broker.route_circuit',
            `Route-level 5xx cooldown on ${new URL(origin).hostname}${status ? ` (${status})` : ''}; dispatch continues.`,
            { assignmentId: job.assignment.id, origin, status },
          )
          return
        }
        if (fresh.status === 'running' && (action === 'pause_run' || action === 'block_origin')) {
          if (action === 'pause_run') {
            this.storage.setStatus(fresh, 'paused')
          } else {
            for (const st of this.storage.listChainSteps(run.id, fresh.goalRevision)) {
              if (
                (st.status === 'pending' || st.status === 'ready') &&
                st.sourceOrigins.length > 0 &&
                st.sourceOrigins.every(o => o === origin || this.broker.isCircuitOpen(o))
              ) {
                this.storage.updateChainStep(st.id, { status: 'blocked' })
              }
            }
          }
          const notifyKey = `${run.id}:${origin}`
          if (!this.circuitNotified.has(notifyKey)) {
            this.circuitNotified.add(notifyKey)
            this.storage.message(
              run.id,
              fresh.coordinatorId,
              'kovo',
              action === 'pause_run'
                ? `Defensive circuit breaker opened for ${origin} due to elevated 5xx/429 responses. Run paused to protect target availability.`
                : `Defensive circuit breaker opened for ${origin} due to elevated 5xx/429 responses. Further traffic to ${origin} is blocked while healthy hosts continue.`,
            )
            this.postBrokerBlocker(fresh, origin, status)
          }
        }
      }
    }
  }

  /** Log out one worker's clone without touching siblings (used by logout/rotation probes). */
  logoutWorkerSession(assignmentId: string, handle?: string): number {
    const tracked = this.workerSessionClones.get(assignmentId) ?? []
    let loggedOut = 0
    for (const entry of tracked) {
      if (handle && entry.handle !== handle) continue
      if (entry.clone.isLoggedOut()) continue
      entry.clone.logout()
      loggedOut += 1
    }
    return loggedOut
  }

  // --- Delegators preserved for tests & source-level wiring assertions ---------
  protected shouldCoordinatorAnswer(content: string): boolean {
    return this.board.shouldCoordinatorAnswer(content)
  }
  protected postVerificationVerdict(
    run: Run,
    opts: Parameters<ExecBoardManager['postVerificationVerdict']>[1],
  ): BoardMessageRow | null {
    this.shadowRuns.verdict(run.id, opts)
    return this.board.postVerificationVerdict(run, opts)
  }
  private postBrokerBlocker(run: Run, origin: string, status?: number): BoardMessageRow | null {
    return this.board.postBrokerBlocker(run, origin, status)
  }
  protected postApprovalCard(
    run: Run,
    assignmentId: string,
    input: Parameters<ExecBoardManager['postApprovalCard']>[2],
    secrets: readonly NamedSecret[] = [],
  ): BoardMessageRow | null {
    return this.board.postApprovalCard(run, assignmentId, input, secrets)
  }
  protected postApprovalResolution(
    run: Run,
    assignmentId: string,
    input: Parameters<ExecBoardManager['postApprovalResolution']>[2],
  ): void {
    this.board.postApprovalResolution(run, assignmentId, input)
  }
  private postCanaryLead(
    run: Run,
    input: Parameters<ExecBoardManager['postCanaryLead']>[1],
  ): BoardMessageRow | null {
    return this.board.postCanaryLead(run, input)
  }
  protected routeOperatorBoardMessages(run: Run): void {
    this.board.routeOperatorBoardMessages(run)
  }

  protected verifyReplaySpecJob(...a: Parameters<ExecVerifier['verifyReplaySpecJob']>) {
    return this.verifier.verifyReplaySpecJob(...a)
  }
  protected baselineFinding(...a: Parameters<ExecVerifier['baselineFinding']>) {
    return this.verifier.baselineFinding(...a)
  }

  /** Return (or lazily create) the single run-scoped Layer-1 DerivedCapabilityVault shared across all workers. */
  capabilityVaultFor(runId: string): DerivedCapabilityVault {
    const custody = getOrCreatePrincipalCustodyStore(runId, { persistDir: this.storage.directory })
    if (!this.capabilityVaults.has(runId)) this.capabilityVaults.set(runId, custody.vault)
    return custody.vault
  }

  /** Return the run-scoped v8 FrontierWaveController bound to Store's CapabilityLedger. */
  frontierControllerFor(runId: string): FrontierWaveController {
    return this.reconPlanner.frontierControllerFor(runId)
  }

  /** Persist real per-endpoint coverage for one exercised request. */
  protected markEndpointCoverage(
    run: Run,
    origin: string,
    method: string,
    pathAndQuery: string,
    testedClass: string,
  ): void {
    this.storage.noteEndpointProbe({
      runId: run.id,
      scopeRevision: run.scopeRevision,
      origin,
      method,
      pathAndQuery,
      testedClass,
      source: 'surface_probe',
    })
  }

  /** Mark every concrete request embedded in a declarative replay spec as tested. */
  protected markReplaySpecCoverage(run: Run, spec: unknown, testedClass: string): void {
    const visited = new Set<unknown>()
    const walk = (node: unknown, depth: number) => {
      if (depth > 8 || !node || typeof node !== 'object') return
      if (visited.has(node)) return
      visited.add(node)
      const record = node as Record<string, unknown>
      if (
        typeof record.origin === 'string' &&
        typeof record.pathAndQuery === 'string' &&
        typeof record.method === 'string'
      ) {
        this.markEndpointCoverage(
          run,
          record.origin,
          record.method,
          record.pathAndQuery,
          testedClass,
        )
      }
      for (const value of Object.values(record)) walk(value, depth + 1)
    }
    walk(spec, 0)
  }

  protected waitForTier3Approval(
    ...a: Parameters<RunTier3ApprovalCoordinator['waitForTier3Approval']>
  ) {
    return this.tier3Approvals.waitForTier3Approval(...a)
  }

  protected reconcileSettledApprovalWorkers(run: Run): void {
    this.tier3Approvals.reconcileSettledApprovalWorkers(run)
  }
}

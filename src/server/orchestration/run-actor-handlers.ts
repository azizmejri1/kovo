/**
 * C15 split of `src/server/run-actor.ts` — the per-run Tier 3 approval & park/resume coordinator core:
 * approval-gated broker groups / race bursts, judge + human approval-card waits, approval-blocked
 * assignment termination and orphaned-waiter reconciliation. The concrete `RunTier3ApprovalCoordinator`
 * (`run-actor.ts`) extends this base with the synchronized batch path, settled-worker reconciliation,
 * and the single direct approval-row write (`settlePendingApprovalRequest`).
 */
import { and, eq } from 'drizzle-orm'
import { pauseAssignmentClock, resumeAssignmentClock } from './scope/active-clock.ts'
import {
  evaluateTier3Approval,
  type Tier3ApprovalEvaluation,
} from '../boundary/transport/approval-judge.ts'
import {
  BrokerApprovalRequired,
  BrokerDenied,
  type BrokerHttpRequest,
} from '../boundary/transport/broker.ts'
import type { BrokerRaceBurstResult, Grant } from '../boundary/transport/broker.ts'
import type { ExecActiveJob, ExecTier3ApprovalInput } from './exec-exchange.ts'
import { resolveProfilePoolForRole } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { NamedSecret } from '../redact.ts'
import { findings } from '../storage/schema.ts'
import type { Assignment, Run } from '../store.ts'
import { planTier3ApprovalTargets, registerStateChangeGrant } from '../tier3-approval.ts'
import type { Tier3ApprovalCoordinatorHost } from './run-actor-types.ts'
import {
  buildWorkerApprovalRequestFacts,
  resolveAutoApprovalDecidedBy,
} from './run-actor-helpers.ts'

export abstract class RunTier3ApprovalCoordinatorBase {
  protected readonly host: Tier3ApprovalCoordinatorHost
  /** Assignments currently owned by a live in-memory `waitForHumanTier3Card` coroutine. */
  protected readonly activeWaiters = new Set<string>()

  constructor(host: Tier3ApprovalCoordinatorHost) {
    this.host = host
  }

  async executeApprovedBrokerGroup<T>(
    job: ExecActiveJob,
    requests: BrokerHttpRequest[],
    signal: AbortSignal,
    options: {
      isRaceBurst: boolean
      rationale: string
      requestPreview: string
      denyLabel: string
      secrets: readonly NamedSecret[]
      execute: () => Promise<T>
    },
  ): Promise<T> {
    const run = this.host.check(job)
    if (options.isRaceBurst) {
      const phaseRemaining = this.host.phaseRequestRemaining(run)
      if (phaseRemaining !== null && requests.length > phaseRemaining) {
        throw new BudgetExceededError('Race burst would exceed the agent request budget.')
      }
    }
    const approvalPlan = planTier3ApprovalTargets(run, requests, {
      isRaceBurst: options.isRaceBurst,
    })
    try {
      return await options.execute()
    } catch (err) {
      if (!(err instanceof BrokerApprovalRequired)) throw err
      const distinctTargets = approvalPlan.targets
      const multiTarget = distinctTargets.length > 1
      const project = this.host.storage.project(run.projectId)
      const leaseAuthorizes =
        project.environment === 'local-lab'
          ? undefined
          : this.host.storage.approvalLeaseAuthorizer(run.id)
      const fastProfiles = resolveProfilePoolForRole('fast', this.host.storage)
      const approvedGrants: Array<Parameters<typeof registerStateChangeGrant>[3]> = []
      const escalatedTargets: Array<{
        target: (typeof distinctTargets)[number]
        idx: number
        evaluation: Awaited<ReturnType<typeof evaluateTier3Approval>>
      }> = []

      for (let idx = 0; idx < distinctTargets.length; idx += 1) {
        const target = distinctTargets[idx]!
        const facts = buildWorkerApprovalRequestFacts(run, {
          origin: target.origin,
          method: target.method,
          pathAndQuery: target.pathAndQuery,
          personaHandle: target.personaHandle,
          bodyPreview: target.bodyPreview,
          headers: target.headers,
          hasMultipart: target.hasMultipart,
          isRaceBurst: options.isRaceBurst,
          hasCompressedBody: target.hasCompressedBody,
        })
        const evaluation = await evaluateTier3Approval({
          policy: run.approvalPolicy ?? 'auto_review',
          origin: target.origin,
          method: target.method,
          pathAndQuery: target.pathAndQuery,
          scopeRevision: run.scopeRevision,
          personaHandle: target.personaHandle,
          rationale: multiTarget
            ? `${options.rationale} (target ${idx + 1}/${distinctTargets.length}: ${target.method.toUpperCase()} ${target.pathAndQuery})`
            : options.rationale,
          bodyPreview: target.bodyPreview,
          headers: target.headers,
          hasMultipart: facts.hasMultipart,
          isRaceBurst: options.isRaceBurst,
          hasCompressedBody: facts.hasCompressedBody,
          isStructuralMutation: facts.isStructuralMutation,
          mutationKind: facts.mutationKind,
          hostFloor: facts.hostFloor,
          facts,
          environment: project.environment,
          leaseAuthorizes,
          profiles: fastProfiles,
          signal,
          secrets: options.secrets,
          onUsage: usage => {
            this.host.storage.recordLlmSpend(run.id, {
              usd: usage.costUsd,
              tokens: usage.inputTokens + usage.outputTokens,
            })
          },
        })
        if (evaluation.decision === 'approve' || evaluation.decision === 'deny') {
          const approved = evaluation.decision === 'approve'
          this.host.storage.recordAutoApprovalDecision(run, job.assignment, {
            origin: target.origin,
            method: target.method,
            pathAndQuery: target.pathAndQuery,
            personaHandle: target.personaHandle,
            rationale: multiTarget
              ? `${options.rationale} (target ${idx + 1}/${distinctTargets.length}: ${target.method.toUpperCase()} ${target.pathAndQuery})`
              : options.rationale,
            requestPreview: options.requestPreview,
            riskLevel: evaluation.riskLevel,
            policyNote: evaluation.reason,
            originalJudgeDecision: evaluation.originalJudgeDecision ?? null,
            originalRiskLevel: evaluation.originalRiskLevel ?? null,
            hostFloor: evaluation.hostFloor ?? facts.hostFloor,
            failSafeReason: evaluation.failSafeReason ?? null,
            secrets: options.secrets,
            decision: approved ? 'approved' : 'denied',
            decidedBy: resolveAutoApprovalDecidedBy(evaluation),
          })
          if (!approved) {
            throw new BrokerDenied(
              `Tier 3 Safety Judge denied ${options.denyLabel} probe: ${evaluation.reason}`,
            )
          }
          approvedGrants.push({
            origin: target.origin,
            method: target.method,
            pathAndQuery: target.pathAndQuery,
            personaHandle: target.personaHandle,
            bodyHash: target.bodyHash,
            bodyPreview: target.bodyPreview,
            hasMultipart: target.hasMultipart,
            isRaceBurst: options.isRaceBurst,
            instances: target.instances,
          })
        } else {
          escalatedTargets.push({ target, idx, evaluation })
        }
      }

      const canCombineHomogeneousBatch =
        !options.isRaceBurst &&
        escalatedTargets.length > 1 &&
        escalatedTargets.every(
          item =>
            item.target.method.toUpperCase() === escalatedTargets[0]!.target.method.toUpperCase() &&
            item.evaluation.riskLevel === escalatedTargets[0]!.evaluation.riskLevel,
        )

      if (canCombineHomogeneousBatch) {
        const primary = escalatedTargets[0]!
        const human = await this.waitForHumanTier3Card(
          job,
          run,
          {
            origin: primary.target.origin,
            method: primary.target.method,
            pathAndQuery: primary.target.pathAndQuery,
            personaHandle: primary.target.personaHandle,
            rationale: options.rationale,
            requestPreview: options.requestPreview,
            bodyPreview: primary.target.bodyPreview,
            isRaceBurst: false,
            riskLevel: primary.evaluation.riskLevel,
            policyNote: primary.evaluation.reason,
            originalJudgeDecision: primary.evaluation.originalJudgeDecision ?? null,
            originalRiskLevel: primary.evaluation.originalRiskLevel ?? null,
            hostFloor: primary.evaluation.hostFloor ?? null,
            failSafeReason: primary.evaluation.failSafeReason ?? null,
            secrets: options.secrets,
          },
          signal,
        )
        if (!human.approved) {
          throw new BrokerDenied(
            human.deniedReason
              ? `Tier 3 Safety Judge denied ${options.denyLabel} probe: ${human.deniedReason}`
              : `Tier 3 ${options.denyLabel} request was denied or expired.`,
          )
        }
        for (const { target } of escalatedTargets) {
          approvedGrants.push({
            origin: target.origin,
            method: target.method,
            pathAndQuery: target.pathAndQuery,
            personaHandle: target.personaHandle,
            bodyHash: target.bodyHash,
            bodyPreview: target.bodyPreview,
            hasMultipart: target.hasMultipart,
            isRaceBurst: false,
            instances: target.instances,
            ...(human.approvalId ? { approvalId: human.approvalId } : {}),
          })
        }
      } else {
        for (const { target, idx, evaluation } of escalatedTargets) {
          // If an earlier card in this batch granted a durable lease, delegate eligibility to the
          // single authoritative `leaseAuthorizes` -> `evaluateLeaseEligibility` path (R4-H-1).
          const canReuseDurableLease =
            project.environment !== 'local-lab' &&
            evaluation.stage !== 'hard_escalation' &&
            evaluation.riskLevel !== 'high' &&
            this.host.storage.leaseAuthorizes(
              run.id,
              target.origin,
              target.method,
              target.pathAndQuery,
              target.personaHandle,
              {
                body: target.bodyPreview ?? null,
                headers: target.headers,
                hasMultipart: target.hasMultipart,
                isRaceBurst: options.isRaceBurst,
                riskLevel: evaluation.riskLevel,
                environmentMode: run.environmentMode,
              },
            )
          if (canReuseDurableLease) {
            this.host.storage.recordAutoApprovalDecision(run, job.assignment, {
              origin: target.origin,
              method: target.method,
              pathAndQuery: target.pathAndQuery,
              personaHandle: target.personaHandle,
              rationale: multiTarget
                ? `${options.rationale} (target ${idx + 1}/${distinctTargets.length}: ${target.method.toUpperCase()} ${target.pathAndQuery})`
                : options.rationale,
              requestPreview: options.requestPreview,
              riskLevel: evaluation.riskLevel,
              policyNote: 'Authorized by active durable operator approval lease.',
              secrets: options.secrets,
              decision: 'approved',
              decidedBy: 'auto-review:rule',
            })
            approvedGrants.push({
              origin: target.origin,
              method: target.method,
              pathAndQuery: target.pathAndQuery,
              personaHandle: target.personaHandle,
              bodyHash: target.bodyHash,
              bodyPreview: target.bodyPreview,
              hasMultipart: target.hasMultipart,
              isRaceBurst: false,
              instances: target.instances,
            })
            continue
          }
          const targetPreview = multiTarget
            ? JSON.stringify(
                {
                  batchItem: `${idx + 1}/${distinctTargets.length}`,
                  totalRequests: requests.length,
                  instances: target.instances,
                  method: target.method,
                  origin: target.origin,
                  pathAndQuery: target.pathAndQuery,
                  persona: target.personaHandle,
                  bodyPreview: target.bodyPreview?.slice(0, 300) ?? null,
                  hasMultipart: target.hasMultipart,
                },
                null,
                2,
              )
            : options.requestPreview
          const human = await this.waitForHumanTier3Card(
            job,
            run,
            {
              origin: target.origin,
              method: target.method,
              pathAndQuery: target.pathAndQuery,
              personaHandle: target.personaHandle,
              rationale: multiTarget
                ? `${options.rationale} (target ${idx + 1}/${distinctTargets.length}: ${target.method.toUpperCase()} ${target.pathAndQuery})`
                : options.rationale,
              requestPreview: targetPreview,
              bodyPreview: target.bodyPreview,
              isRaceBurst: options.isRaceBurst,
              riskLevel: evaluation.riskLevel,
              policyNote: evaluation.reason,
              originalJudgeDecision: evaluation.originalJudgeDecision ?? null,
              originalRiskLevel: evaluation.originalRiskLevel ?? null,
              hostFloor: evaluation.hostFloor ?? null,
              failSafeReason: evaluation.failSafeReason ?? null,
              secrets: options.secrets,
            },
            signal,
          )
          if (!human.approved) {
            throw new BrokerDenied(
              human.deniedReason
                ? `Tier 3 Safety Judge denied ${options.denyLabel} probe: ${human.deniedReason}`
                : `Tier 3 ${options.denyLabel} request was denied or expired.`,
            )
          }
          approvedGrants.push({
            origin: target.origin,
            method: target.method,
            pathAndQuery: target.pathAndQuery,
            personaHandle: target.personaHandle,
            bodyHash: target.bodyHash,
            bodyPreview: target.bodyPreview,
            hasMultipart: target.hasMultipart,
            isRaceBurst: options.isRaceBurst,
            instances: target.instances,
            ...(human.approvalId ? { approvalId: human.approvalId } : {}),
          })
        }
      }

      const freshRun = this.host.check(job)
      for (const grantTarget of approvedGrants) {
        registerStateChangeGrant(
          this.host.stateChangeApprovals,
          this.host.burstApprovalInstances,
          freshRun,
          grantTarget,
        )
      }
      return await options.execute()
    }
  }

  executeApprovedRaceBurst(
    job: ExecActiveJob,
    requests: BrokerHttpRequest[],
    grant: Grant,
    signal: AbortSignal,
    options: {
      stepTitle: string
      rationale?: string
      secrets: readonly NamedSecret[]
      execute?: () => Promise<BrokerRaceBurstResult>
    },
  ): Promise<BrokerRaceBurstResult> {
    return this.executeApprovedBrokerGroup(job, requests, signal, {
      isRaceBurst: true,
      rationale:
        options.rationale ??
        `Tier 3 concurrent race burst (${requests.length}x) during step "${options.stepTitle}"`,
      requestPreview: JSON.stringify({ count: requests.length, sample: requests[0] }, null, 2),
      denyLabel: 'race-burst',
      secrets: options.secrets,
      execute:
        options.execute ?? (() => this.host.broker.executeRaceBurst(requests, grant, signal)),
    })
  }

  async waitForTier3Approval(
    job: ExecActiveJob,
    input: ExecTier3ApprovalInput & { deferGrant?: boolean },
    signal: AbortSignal,
  ): Promise<{
    approved: boolean
    deniedReason?: string
    grantTarget?: Parameters<typeof registerStateChangeGrant>[3]
  }> {
    const run = this.host.check(job)
    const project = this.host.storage.project(run.projectId)
    if (run.capabilityTier < 3) {
      throw new BrokerDenied('This operation requires Capability Tier 3.')
    }
    if (input.additionalApprovalTargets && input.additionalApprovalTargets.length > 0) {
      return {
        approved: false,
        deniedReason:
          'Distinct batch targets must each be evaluated individually; piggybacking additionalApprovalTargets is forbidden.',
      }
    }

    const facts = buildWorkerApprovalRequestFacts(run, {
      origin: input.origin,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      personaHandle: input.personaHandle ?? null,
      bodyPreview: input.bodyPreview ?? null,
      headers: input.headers,
      hasMultipart: input.hasMultipart,
      isRceProof: input.isRceProof,
      isRaceBurst: input.isRaceBurst,
    })
    const leaseAuthorizes =
      project.environment === 'local-lab'
        ? undefined
        : this.host.storage.approvalLeaseAuthorizer(run.id)
    const evaluation = await evaluateTier3Approval({
      policy: run.approvalPolicy ?? 'auto_review',
      origin: input.origin,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      scopeRevision: run.scopeRevision,
      personaHandle: input.personaHandle ?? null,
      rationale: input.rationale,
      bodyPreview: input.bodyPreview ?? null,
      headers: input.headers,
      hasMultipart: facts.hasMultipart,
      isRceProof: input.isRceProof,
      isRaceBurst: input.isRaceBurst,
      hasCompressedBody: facts.hasCompressedBody,
      isStructuralMutation: facts.isStructuralMutation,
      mutationKind: facts.mutationKind,
      hostFloor: facts.hostFloor,
      facts,
      environment: project.environment,
      leaseAuthorizes,
      profiles: resolveProfilePoolForRole('fast', this.host.storage),
      signal,
      secrets: input.secrets,
      onUsage: usage => {
        this.host.storage.recordLlmSpend(run.id, {
          usd: usage.costUsd,
          tokens: usage.inputTokens + usage.outputTokens,
        })
      },
    })

    const grantTarget = (approvalId?: string) => ({
      origin: input.origin,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      personaHandle: input.personaHandle ?? null,
      bodyHash: input.bodyHash,
      bodyPreview: input.bodyPreview ?? null,
      hasMultipart: facts.hasMultipart,
      isRaceBurst: input.isRaceBurst,
      isRceProof: input.isRceProof,
      ...(approvalId ? { approvalId } : {}),
      instances: input.approvalInstances,
    })

    if (evaluation.decision === 'approve' || evaluation.decision === 'deny') {
      const approved = evaluation.decision === 'approve'
      this.host.storage.recordAutoApprovalDecision(run, job.assignment, {
        origin: input.origin,
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        personaHandle: input.personaHandle,
        rationale: input.rationale,
        requestPreview: input.requestPreview,
        riskLevel: evaluation.riskLevel,
        policyNote: evaluation.reason,
        originalJudgeDecision: evaluation.originalJudgeDecision ?? null,
        originalRiskLevel: evaluation.originalRiskLevel ?? null,
        hostFloor: evaluation.hostFloor ?? facts.hostFloor,
        failSafeReason: evaluation.failSafeReason ?? null,
        secrets: input.secrets,
        decision: approved ? 'approved' : 'denied',
        decidedBy: resolveAutoApprovalDecidedBy(evaluation),
      })
      if (!approved) return { approved: false, deniedReason: evaluation.reason }
      const targetGrant = grantTarget()
      if (!input.deferGrant) {
        registerStateChangeGrant(
          this.host.stateChangeApprovals,
          this.host.burstApprovalInstances,
          run,
          targetGrant,
        )
      }
      return { approved: true, grantTarget: targetGrant }
    }

    const human = await this.waitForHumanTier3Card(
      job,
      run,
      {
        origin: input.origin,
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        personaHandle: input.personaHandle ?? null,
        rationale: input.rationale,
        requestPreview: input.requestPreview,
        bodyPreview: input.bodyPreview ?? null,
        isRceProof: input.isRceProof,
        isRaceBurst: input.isRaceBurst,
        riskLevel: evaluation.riskLevel,
        policyNote: evaluation.reason,
        originalJudgeDecision: evaluation.originalJudgeDecision ?? null,
        originalRiskLevel: evaluation.originalRiskLevel ?? null,
        hostFloor: evaluation.hostFloor ?? facts.hostFloor,
        failSafeReason: evaluation.failSafeReason ?? null,
        secrets: input.secrets,
      },
      signal,
    )
    if (!human.approved) {
      return {
        approved: false,
        ...(human.deniedReason ? { deniedReason: human.deniedReason } : {}),
      }
    }
    const targetGrant = grantTarget(human.approvalId)
    if (!input.deferGrant) {
      registerStateChangeGrant(
        this.host.stateChangeApprovals,
        this.host.burstApprovalInstances,
        run,
        targetGrant,
      )
    }
    return { approved: true, grantTarget: targetGrant }
  }

  private async waitForHumanTier3Card(
    job: ExecActiveJob,
    run: Run,
    input: {
      origin: string
      method: string
      pathAndQuery: string
      personaHandle?: string | null
      rationale: string
      requestPreview: string
      bodyPreview?: string | null
      isRceProof?: boolean
      isRaceBurst?: boolean
      riskLevel: Awaited<ReturnType<typeof evaluateTier3Approval>>['riskLevel']
      policyNote: string
      originalJudgeDecision?: Tier3ApprovalEvaluation['originalJudgeDecision'] | null
      originalRiskLevel?: Tier3ApprovalEvaluation['originalRiskLevel']
      hostFloor?: Tier3ApprovalEvaluation['hostFloor'] | null
      failSafeReason?: Tier3ApprovalEvaluation['failSafeReason'] | null
      secrets: readonly NamedSecret[]
    },
    signal: AbortSignal,
  ): Promise<{ approved: boolean; approvalId?: string; deniedReason?: string }> {
    const approvalKey = [
      run.id,
      run.scopeRevision,
      input.origin,
      input.method.toUpperCase(),
      input.pathAndQuery,
      input.personaHandle ?? '',
      input.isRceProof ? 'rce' : '',
      input.isRaceBurst ? 'race' : '',
      input.bodyPreview ?? '',
    ].join('\0')
    if (this.host.pendingTier3ApprovalKeys.has(approvalKey)) {
      return {
        approved: false,
        deniedReason:
          'An identical Tier 3 probe is already awaiting operator approval; duplicate parallel trial suppressed.',
      }
    }
    this.host.pendingTier3ApprovalKeys.add(approvalKey)
    this.activeWaiters.add(job.assignment.id)
    // Move O4: pause the worker assignment's active wall-clock budget while parked on human approval.
    pauseAssignmentClock(job.assignment.id, 'approval_wait')

    let decision: 'approved' | 'denied' | 'canceled' | 'expired'
    let postedApprovalId: string | undefined
    try {
      try {
        const req = this.host.storage.createApprovalRequest(run, job.assignment, {
          origin: input.origin,
          method: input.method,
          pathAndQuery: input.pathAndQuery,
          personaHandle: input.personaHandle ?? undefined,
          rationale: input.rationale,
          requestPreview: input.requestPreview,
          riskLevel: input.riskLevel,
          policyNote: input.policyNote,
          originalJudgeDecision: input.originalJudgeDecision ?? null,
          originalRiskLevel: input.originalRiskLevel ?? null,
          hostFloor: input.hostFloor ?? null,
          failSafeReason: input.failSafeReason ?? null,
          secrets: input.secrets,
        })
        postedApprovalId = req.id
        this.host.postApprovalCard(
          run,
          job.assignment.id,
          {
            approvalId: req.id,
            origin: input.origin,
            method: input.method,
            pathAndQuery: input.pathAndQuery,
            rationale: input.rationale,
          },
          input.secrets,
        )

        try {
          const parked = this.host.storage.parkWorkerForApproval(run, job.assignment.id)
          if (parked) job.assignment = parked
          this.host.active.delete(job.assignment.id)
          this.host.scheduleWake()
        } catch {
          /* an already-parked or terminal worker keeps its state */
        }

        decision = await new Promise<'approved' | 'denied' | 'canceled' | 'expired'>(
          (resolveDecision, rejectDecision) => {
            const checkCurrent = () => {
              try {
                const latest = this.host.storage.getApprovalRequest(run.id, req.id)
                if (latest.status !== 'pending') {
                  cleanup()
                  resolveDecision(latest.status)
                  return true
                }
                if (Date.now() >= latest.expiresAt) {
                  this.settlePendingApprovalRequest(req.id, 'expired', Date.now())
                  cleanup()
                  resolveDecision('expired')
                  return true
                }
              } catch (err) {
                cleanup()
                rejectDecision(err)
                return true
              }
              return false
            }

            const unsub = this.host.storage.onRunEvent(run.id, () => {
              checkCurrent()
            })
            const timer = setInterval(() => {
              checkCurrent()
            }, 1_000)
            timer.unref?.()
            const unregisterTimer = this.host.registerTimer
              ? this.host.registerTimer(run.id, 'tier3-approval-poll', timer)
              : () => {}
            const onAbort = () => {
              cleanup()
              rejectDecision(
                signal.reason instanceof Error
                  ? signal.reason
                  : new Error('Aborted while waiting for approval.'),
              )
            }
            const cleanup = () => {
              unsub()
              unregisterTimer()
              clearInterval(timer)
              signal.removeEventListener('abort', onAbort)
            }
            signal.addEventListener('abort', onAbort, { once: true })
            if (signal.aborted) {
              onAbort()
              return
            }
            checkCurrent()
          },
        )
      } catch (err) {
        // R2-H-18 / H-28b: On waiter abort (e.g., session wall-clock rotation, stop, kill switch),
        // cancel the still-pending approval card and unpark/terminate the worker so it can never wedge.
        if (postedApprovalId) {
          try {
            this.settlePendingApprovalRequest(postedApprovalId, 'canceled', Date.now())
          } catch {
            /* approval row or store may already be gone */
          }
          try {
            this.host.postApprovalResolution(run, job.assignment.id, {
              approvalId: postedApprovalId,
              decision: 'canceled',
              origin: input.origin,
              method: input.method,
              pathAndQuery: input.pathAndQuery,
            })
          } catch {
            /* best-effort board resolution */
          }
        }
        this.terminateApprovalBlockedAssignment(run.id, job.assignment.id, 'canceled')
        throw err
      } finally {
        this.host.pendingTier3ApprovalKeys.delete(approvalKey)
      }

      if (postedApprovalId) {
        this.host.postApprovalResolution(run, job.assignment.id, {
          approvalId: postedApprovalId,
          decision,
          origin: input.origin,
          method: input.method,
          pathAndQuery: input.pathAndQuery,
        })
      }
      if (decision === 'approved') {
        if (signal.aborted || job.controller.signal.aborted) {
          this.terminateApprovalBlockedAssignment(run.id, job.assignment.id, 'canceled')
          return {
            approved: false,
            deniedReason: 'Session aborted before approval could resume worker.',
          }
        }
        let currentWorker: Assignment | undefined
        try {
          currentWorker = this.host.storage.worker(job.assignment.id)
        } catch {
          currentWorker = undefined
        }
        if (!currentWorker || ['complete', 'failed', 'canceled'].includes(currentWorker.status)) {
          this.host.active.delete(job.assignment.id)
          return { approved: false, deniedReason: 'Assignment already terminated before approval.' }
        }
        try {
          const resumed = this.host.storage.resumeParkedWorker(
            this.host.storage.run(run.id),
            job.assignment.id,
          )
          job.assignment = resumed
          this.host.active.set(resumed.id, job)
          this.host.scheduleWake()
        } catch {
          if (this.host.authorize(job)) {
            try {
              this.host.storage.updateWorker(job.assignment.id, {
                status: 'running',
                approvalParkedAt: null,
              })
            } catch {
              /* ignore */
            }
          }
        }
        return { approved: true, approvalId: postedApprovalId }
      }
      this.terminateApprovalBlockedAssignment(run.id, job.assignment.id, decision)
      return { approved: false }
    } finally {
      resumeAssignmentClock(job.assignment.id, 'approval_wait')
      this.activeWaiters.delete(job.assignment.id)
    }
  }

  terminateApprovalBlockedAssignment(
    runId: string,
    assignmentId: string,
    decision: 'denied' | 'expired' | 'canceled',
  ): void {
    try {
      this.host.storage.transaction(
        () => {
          const current = this.host.storage.worker(assignmentId)
          if (
            current.status !== 'complete' &&
            current.status !== 'canceled' &&
            current.status !== 'failed'
          ) {
            this.host.storage.updateWorker(assignmentId, {
              status: 'failed',
              approvalParkedAt: null,
              lease: null,
              leaseExpiresAt: null,
              outcome: `Tier 3 approval ${decision}.`,
            })
          }
          if (current.phase === 'investigation' && current.stepId) {
            const latestRun = this.host.storage.run(runId)
            const step = this.host.storage
              .listChainSteps(latestRun.id, latestRun.goalRevision)
              .find(s => s.id === current.stepId)
            // H-28e ownership guard: never overwrite a step reassigned to a replacement worker.
            const ownsStep = step
              ? step.status === 'running'
                ? step.assignedWorkerId === assignmentId
                : !step.assignedWorkerId || step.assignedWorkerId === assignmentId
              : false
            if (step && ownsStep && ['pending', 'ready', 'running'].includes(step.status)) {
              this.host.storage.updateChainStep(step.id, {
                status: 'canceled',
                assignedWorkerId: assignmentId,
              })
              this.host.storage.refreshReadyChainSteps(latestRun.id, latestRun.goalRevision)
            }
          } else if (current.phase === 'verification' && current.stepId) {
            // H-28d: durably mark pending verification findings inconclusive when approval is denied/expired/canceled.
            const latestRun = this.host.storage.run(runId)
            const rows = this.host.storage.db
              .select()
              .from(findings)
              .where(
                and(
                  eq(findings.runId, runId),
                  eq(findings.goalRevision, current.goalRevision),
                  eq(findings.replaySpecId, current.stepId),
                ),
              )
              .all()
            for (const row of rows) {
              if (row.finding.status !== 'pending') continue
              this.host.storage.updateProposedFinding(latestRun, row.id, {
                replaySpecId: current.stepId,
                verificationTier: null,
                finding: {
                  status: 'inconclusive',
                  verificationTier: undefined,
                  reason: `Tier 3 approval ${decision}.`,
                  confidence: 'low',
                },
              })
            }
          }
        },
        { behavior: 'immediate' },
      )
    } catch {
      /* worker or run may already be terminal or removed */
    }
    this.host.active.delete(assignmentId)
    this.host.scheduleWake()
  }

  protected reconcileApprovedOrOrphanedWaiter(
    runId: string,
    worker: Assignment,
    reason: string,
  ): void {
    try {
      this.host.storage.transaction(
        () => {
          const current = this.host.storage.worker(worker.id)
          if (current.status !== 'waiting_approval') return
          if (current.phase === 'verification' || current.phase === 'retest') {
            this.host.storage.updateWorker(current.id, {
              status: 'queued',
              approvalParkedAt: null,
              lease: null,
              leaseExpiresAt: null,
              outcome: null,
            })
            return
          }
          this.host.storage.updateWorker(current.id, {
            status: 'canceled',
            approvalParkedAt: null,
            lease: null,
            leaseExpiresAt: null,
            outcome: `Reconciled parked worker (${reason}).`,
          })
          if (current.phase === 'investigation' && current.stepId) {
            const latestRun = this.host.storage.run(runId)
            const step = this.host.storage
              .listChainSteps(latestRun.id, latestRun.goalRevision)
              .find(s => s.id === current.stepId)
            if (step && step.status === 'running' && step.assignedWorkerId === current.id) {
              this.host.storage.updateChainStep(step.id, {
                status: 'ready',
                assignedWorkerId: null,
              })
              this.host.storage.refreshReadyChainSteps(latestRun.id, latestRun.goalRevision)
            }
          }
        },
        { behavior: 'immediate' },
      )
    } catch {
      /* worker or run may already be terminal or removed */
    }
    this.host.active.delete(worker.id)
    this.host.scheduleWake()
  }

  /**
   * Settles a still-`pending` approval row as `expired` / `canceled` (a no-op once decided). The concrete
   * `RunTier3ApprovalCoordinator` (`run-actor.ts`) owns this single direct approval-row write.
   */
  protected abstract settlePendingApprovalRequest(
    approvalId: string,
    status: 'expired' | 'canceled',
    decidedAt: number,
  ): void
}

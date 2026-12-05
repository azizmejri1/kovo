/**
 * C15 split of `src/server/run-actor.ts` — pure Tier 3 approval helpers shared by the approval coordinator
 * (`run-actor-handlers.ts`): per-target rationale / preview / grant shaping for approval-gated broker groups,
 * judge-evaluation card fields, the duplicate-card suppression key, and the parked-worker decision wait.
 */
import type {
  Tier3ApprovalEvaluation,
  evaluateTier3Approval,
} from '../boundary/transport/approval-judge.ts'
import { resolveProfilePoolForRole } from '../runtime/llm/model-settings.ts'
import type { Run } from '../store.ts'
import type { Tier3ApprovalPlanTarget, registerStateChangeGrant } from '../tier3-approval.ts'
import type { buildWorkerApprovalRequestFacts } from './run-actor-helpers.ts'
import type { Tier3ApprovalCoordinatorHost } from './run-actor-types.ts'

export type Tier3GroupGrant = Parameters<typeof registerStateChangeGrant>[3]
export type Tier3ApprovalDecision = 'approved' | 'denied' | 'canceled' | 'expired'

/** Rationale for one distinct target of an approval-gated broker group (annotated only when multi-target). */
export function tier3TargetRationale(
  rationale: string,
  idx: number,
  total: number,
  target: Tier3ApprovalPlanTarget,
): string {
  return total > 1
    ? `${rationale} (target ${idx + 1}/${total}: ${target.method.toUpperCase()} ${target.pathAndQuery})`
    : rationale
}

/** The single-use grant an approved broker-group target registers before the broker retry. */
export function toTier3GroupGrant(
  target: Tier3ApprovalPlanTarget,
  isRaceBurst: boolean,
  approvalId?: string,
): Tier3GroupGrant {
  return {
    origin: target.origin,
    method: target.method,
    pathAndQuery: target.pathAndQuery,
    personaHandle: target.personaHandle,
    bodyHash: target.bodyHash,
    bodyPreview: target.bodyPreview,
    hasMultipart: target.hasMultipart,
    isRaceBurst,
    instances: target.instances,
    ...(approvalId ? { approvalId } : {}),
  }
}

/** Broker-denial message for a human (or judge-escalated) Tier 3 card that was not approved. */
export function tier3HumanDenialMessage(denyLabel: string, deniedReason?: string): string {
  return deniedReason
    ? `Tier 3 Safety Judge denied ${denyLabel} probe: ${deniedReason}`
    : `Tier 3 ${denyLabel} request was denied or expired.`
}

/** Per-target approval-card preview for one item of a multi-target broker group. */
export function tier3BatchTargetPreview(
  target: Tier3ApprovalPlanTarget,
  idx: number,
  total: number,
  totalRequests: number,
): string {
  return JSON.stringify(
    {
      batchItem: `${idx + 1}/${total}`,
      totalRequests,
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
}

type Tier3JudgeInput = Parameters<typeof evaluateTier3Approval>[0]

/** Host-derived worker-request facts forwarded to the Tier 3 safety judge. */
export function tier3JudgeFactFields(facts: ReturnType<typeof buildWorkerApprovalRequestFacts>) {
  return {
    hasMultipart: facts.hasMultipart,
    hasCompressedBody: facts.hasCompressedBody,
    isStructuralMutation: facts.isStructuralMutation,
    mutationKind: facts.mutationKind,
    hostFloor: facts.hostFloor,
    facts,
  }
}

/**
 * Run-scoped Tier 3 judge bindings: environment, the durable-lease authorizer (never in `local-lab`),
 * the `fast` judge profile pool, and the run LLM-spend recorder.
 */
export function tier3JudgeRunBindings(
  storage: Tier3ApprovalCoordinatorHost['storage'],
  run: Run,
  environment: Tier3JudgeInput['environment'],
): Pick<Tier3JudgeInput, 'environment' | 'leaseAuthorizes' | 'profiles' | 'onUsage'> {
  return {
    environment,
    leaseAuthorizes:
      environment === 'local-lab' ? undefined : storage.approvalLeaseAuthorizer(run.id),
    profiles: resolveProfilePoolForRole('fast', storage),
    onUsage: usage => {
      storage.recordLlmSpend(run.id, {
        usd: usage.costUsd,
        tokens: usage.inputTokens + usage.outputTokens,
      })
    },
  }
}

/** Judge-evaluation fields copied onto auto-decision rows and human approval cards. */
export function tier3EvaluationCardFields(
  evaluation: Tier3ApprovalEvaluation,
  hostFloorFallback: Tier3ApprovalEvaluation['hostFloor'] | null,
) {
  return {
    riskLevel: evaluation.riskLevel,
    policyNote: evaluation.reason,
    originalJudgeDecision: evaluation.originalJudgeDecision ?? null,
    originalRiskLevel: evaluation.originalRiskLevel ?? null,
    hostFloor: evaluation.hostFloor ?? hostFloorFallback,
    failSafeReason: evaluation.failSafeReason ?? null,
  }
}

/** Identity of a Tier 3 probe awaiting operator approval (suppresses duplicate parallel cards). */
export function tier3ApprovalKey(
  run: Run,
  input: {
    origin: string
    method: string
    pathAndQuery: string
    personaHandle?: string | null
    bodyPreview?: string | null
    isRceProof?: boolean
    isRaceBurst?: boolean
  },
): string {
  return [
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
}

/**
 * Waits (run-event driven, 1s poll fallback) until a posted approval card leaves `pending`, settling it as
 * `expired` via `onExpired` once its deadline passes. Rejects on abort or on a storage read failure.
 */
export function awaitTier3ApprovalDecision(
  host: Pick<Tier3ApprovalCoordinatorHost, 'storage' | 'registerTimer'>,
  runId: string,
  approvalId: string,
  signal: AbortSignal,
  onExpired: () => void,
): Promise<Tier3ApprovalDecision> {
  return new Promise<Tier3ApprovalDecision>((resolveDecision, rejectDecision) => {
    const checkCurrent = () => {
      try {
        const latest = host.storage.getApprovalRequest(runId, approvalId)
        if (latest.status !== 'pending') {
          cleanup()
          resolveDecision(latest.status)
          return true
        }
        if (Date.now() >= latest.expiresAt) {
          onExpired()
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

    const unsub = host.storage.onRunEvent(runId, () => {
      checkCurrent()
    })
    const timer = setInterval(() => {
      checkCurrent()
    }, 1_000)
    timer.unref?.()
    const unregisterTimer = host.registerTimer
      ? host.registerTimer(runId, 'tier3-approval-poll', timer)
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
  })
}

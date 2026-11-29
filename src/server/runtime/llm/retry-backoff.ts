/**
 * R3-14 / W1-C: LLM provider failure handoff, transport retry/backoff, and the run `RetryGovernor`.
 *
 * Extracted verbatim (W1-C, D5=B demotion) from the confirmation-kernel file
 * `src/server/retry-governor.ts`, which now keeps ONLY the pure typed oracle
 * remediation/verdict helpers. This module is runtime-layer state and must never be
 * reachable from a confirmation verdict root.
 *
 * Owns:
 *   1. Typed provider failure codes (`ProviderFailureCode`) and persisted profile failure
 *      metadata (`PersistedProviderFailureMeta`) so circuits switch on stored typed codes
 *      rather than re-classifying redacted/truncated `lastError` prose.
 *   2. The transient profile-failure handoff cache (keyed by profileId, never runId).
 *   3. One disposer-registered `RetryGovernor` enforcing per-key caps, mid-stream tool-call
 *      idempotency, USD/request/step budgets, and real run wall-clock deadlines across all
 *      three retry paths (`provider_transient`, `provider_stall`, `step_requeue`) plus
 *      provider transport retry backoff calculation.
 */
import { isRetryableStepStatus } from '../../../step-status.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import { FAILURE_POLICY } from './failure-policy.ts'

export type ProviderFailureCode =
  | 'quota'
  | 'auth'
  | 'rate_limited'
  | 'server'
  | 'stall'
  | 'stream_drop'
  | 'context_overflow'

const PROVIDER_FAILURE_CODE_SET: ReadonlySet<string> = new Set<ProviderFailureCode>([
  'quota',
  'auth',
  'rate_limited',
  'server',
  'stall',
  'stream_drop',
  'context_overflow',
])

export function isProviderFailureCode(value: unknown): value is ProviderFailureCode {
  return typeof value === 'string' && PROVIDER_FAILURE_CODE_SET.has(value)
}

export interface PersistedProviderFailureMeta {
  readonly kind: ProviderFailureCode
  readonly hard: boolean
  readonly status: number | null
  readonly recordedAt: number
}

// ---------------------------------------------------------------------------
// Transient profile-failure handoff cache (keyed by profileId, never runId)
// ---------------------------------------------------------------------------

const PROFILE_FAILURE_HANDOFF_TTL_MS = 30_000
const latestProfileFailureMeta = new Map<string, PersistedProviderFailureMeta>()

/**
 * Record the typed failure metadata for `profileId` at the point of production inside
 * `provider.ts` right before invoking `onProfileFailure`, so downstream persistence in
 * `model-settings.ts` receives the typed code even across legacy `(id, errString, hard)` hooks.
 */
export function noteLatestProviderFailureForProfile(
  profileId: string,
  meta: PersistedProviderFailureMeta,
): void {
  if (!profileId) return
  latestProfileFailureMeta.set(profileId, meta)
}

/** Read (without clearing) a recent typed profile failure recorded for `profileId`. */
export function peekLatestProviderFailureForProfile(
  profileId: string,
  nowMs = Date.now(),
): PersistedProviderFailureMeta | null {
  const entry = latestProfileFailureMeta.get(profileId)
  if (!entry) return null
  if (nowMs - entry.recordedAt > PROFILE_FAILURE_HANDOFF_TTL_MS) {
    latestProfileFailureMeta.delete(profileId)
    return null
  }
  return entry
}

/** Consume and clear a recent typed profile failure recorded for `profileId`. */
export function consumeLatestProviderFailureForProfile(
  profileId: string,
  nowMs = Date.now(),
): PersistedProviderFailureMeta | null {
  const entry = peekLatestProviderFailureForProfile(profileId, nowMs)
  latestProfileFailureMeta.delete(profileId)
  return entry
}

// ---------------------------------------------------------------------------
// Provider transport retry backoff & eligibility (single authoritative helper)
// ---------------------------------------------------------------------------

export function shouldRetryProviderTransport(input: {
  retryable: boolean
  hard: boolean
  isLastCandidate: boolean
  transientAttempts: number
  maxTransportRetries: number
}): boolean {
  return (
    input.retryable
    && !input.hard
    && input.isLastCandidate
    && input.transientAttempts < input.maxTransportRetries
  )
}

export function computeProviderRetryBackoffMs(input: {
  retryAfterMs?: number
  attempt: number
  baseMs: number
  maxBackoffMs?: number
  maxRetryAfterMs?: number
}): number {
  const maxRetryAfterMs = input.maxRetryAfterMs ?? FAILURE_POLICY.transport.maxRetryAfterSleepMs
  if (input.retryAfterMs !== undefined && Number.isFinite(input.retryAfterMs) && input.retryAfterMs >= 0) {
    return Math.min(maxRetryAfterMs, Math.max(0, Math.floor(input.retryAfterMs)))
  }
  const maxBackoffMs = input.maxBackoffMs ?? FAILURE_POLICY.transport.maxBackoffMs
  const exp = Math.max(0, Math.floor(input.attempt) - 1)
  return Math.max(0, Math.floor(Math.min(maxBackoffMs, input.baseMs * 2 ** exp)))
}

// ---------------------------------------------------------------------------
// Unified Run RetryGovernor (provider_transient + provider_stall + step_requeue)
// ---------------------------------------------------------------------------

export type RetryPathKind = 'provider_transient' | 'provider_stall' | 'step_requeue'

export type RetryDenyReason =
  | 'not_retryable_status'
  | 'non_retryable_failure'
  | 'midstream_tool_call_executed'
  | 'already_retry_step'
  | 'retry_cap_reached'
  | 'run_not_investigating'
  | 'budget_exhausted'
  | 'request_budget_exhausted'
  | 'wall_clock_exhausted'
  | 'step_budget_exhausted'

export interface RetryEvaluationInput {
  runId: string
  path: RetryPathKind
  retryKey: string
  /** For `step_requeue`, the terminal `ChainStepStatus`; for provider paths, boolean retryability. */
  stepStatus?: string | null
  retryable?: boolean
  failureCode?: ProviderFailureCode | null
  emitted?: boolean
  toolCallsExecutedInTurn?: number
  stepSkills: readonly string[]
  stepTrialIndex?: number
  assignmentAttempt?: number
  alreadyRetriedPersisted?: boolean
  runStatus: string
  runPhase: string
  budgetExhausted: boolean
  requestBudgetExhausted: boolean
  runCreatedAt: number
  maxDurationMs: number
  nowMs?: number
  existingStepCount: number
  effectiveStepCap: number
  maxRetriesPerKey?: number
}

export interface RetryEvaluationDecision {
  readonly allowed: boolean
  readonly reason: 'allowed' | RetryDenyReason
  readonly retryKey: string
  readonly path: RetryPathKind
  readonly failureCode?: ProviderFailureCode | null
  readonly priorKeyRetries: number
  readonly runProviderRetries: number
  readonly runTotalRetries: number
  readonly wallClockExhausted: boolean
}

export interface RunRetryBudgetState {
  readonly byKey: Map<string, number>
  totalRetries: number
  providerRetries: number
  stallRetries: number
  stepRequeues: number
}

/** True when the run's finite wall-clock deadline has been reached or exceeded. */
export function isRunWallClockExhausted(
  runCreatedAt: number,
  maxDurationMs: number,
  nowMs = Date.now(),
): boolean {
  return Number.isFinite(maxDurationMs) && maxDurationMs > 0 && runCreatedAt + maxDurationMs <= nowMs
}

const DEFAULT_MAX_RETRIES_PER_KEY = 1

export class RetryGovernor {
  private readonly stateByRun = new Map<string, RunRetryBudgetState>()

  private peekState(runId: string): RunRetryBudgetState | undefined {
    return this.stateByRun.get(runId)
  }

  private ensureState(runId: string): RunRetryBudgetState {
    let state = this.stateByRun.get(runId)
    if (!state) {
      state = {
        byKey: new Map<string, number>(),
        totalRetries: 0,
        providerRetries: 0,
        stallRetries: 0,
        stepRequeues: 0,
      }
      this.stateByRun.set(runId, state)
    }
    return state
  }

  evaluate(input: RetryEvaluationInput): RetryEvaluationDecision {
    const state = this.peekState(input.runId)
    const priorKeyRetries = state?.byKey.get(input.retryKey) ?? 0
    const runProviderRetries = state?.providerRetries ?? 0
    const runTotalRetries = state?.totalRetries ?? 0
    const wallClockExhausted = isRunWallClockExhausted(input.runCreatedAt, input.maxDurationMs, input.nowMs)
    const cap = Math.max(1, Math.floor(input.maxRetriesPerKey ?? DEFAULT_MAX_RETRIES_PER_KEY))

    const deny = (reason: RetryDenyReason): RetryEvaluationDecision => ({
      allowed: false,
      reason,
      retryKey: input.retryKey,
      path: input.path,
      ...(input.failureCode !== undefined ? { failureCode: input.failureCode } : {}),
      priorKeyRetries,
      runProviderRetries,
      runTotalRetries,
      wallClockExhausted,
    })

    if (input.path === 'step_requeue') {
      const statusRetryable = input.stepStatus !== undefined
        ? isRetryableStepStatus(input.stepStatus)
        : Boolean(input.retryable)
      if (!statusRetryable) return deny('not_retryable_status')
      if ((input.stepTrialIndex ?? 0) > 0 || input.stepSkills.includes('cq5:retry:1')) {
        return deny('already_retry_step')
      }
      if (priorKeyRetries >= cap || input.alreadyRetriedPersisted) {
        return deny('retry_cap_reached')
      }
    } else {
      if (!input.retryable) return deny('non_retryable_failure')
      const toolCalls = input.toolCallsExecutedInTurn ?? 0
      if ((input.path === 'provider_stall' || input.emitted) && toolCalls > 0) {
        return deny('midstream_tool_call_executed')
      }
      if (
        input.stepSkills.includes('r213:provider_retry:1')
        || input.stepSkills.includes('cq5:retry:1')
        || (input.stepTrialIndex ?? 0) > 0
        || (input.assignmentAttempt ?? 0) >= cap
        || priorKeyRetries >= cap
        || input.alreadyRetriedPersisted
      ) {
        return deny('retry_cap_reached')
      }
    }

    if (input.runStatus !== 'running' || input.runPhase !== 'investigation') {
      return deny('run_not_investigating')
    }
    if (input.budgetExhausted) return deny('budget_exhausted')
    if (input.requestBudgetExhausted) return deny('request_budget_exhausted')
    if (wallClockExhausted) return deny('wall_clock_exhausted')

    const projectedSteps = input.path === 'step_requeue'
      ? input.existingStepCount
      : input.existingStepCount + runProviderRetries
    if (projectedSteps >= input.effectiveStepCap) {
      return deny('step_budget_exhausted')
    }

    return {
      allowed: true,
      reason: 'allowed',
      retryKey: input.retryKey,
      path: input.path,
      ...(input.failureCode !== undefined ? { failureCode: input.failureCode } : {}),
      priorKeyRetries,
      runProviderRetries,
      runTotalRetries,
      wallClockExhausted: false,
    }
  }

  recordRetry(
    runId: string,
    retryKey: string,
    path: RetryPathKind,
  ): { keyRetries: number; runProviderRetries: number; runTotalRetries: number } {
    const state = this.ensureState(runId)
    const keyRetries = (state.byKey.get(retryKey) ?? 0) + 1
    state.byKey.set(retryKey, keyRetries)
    state.totalRetries += 1
    if (path === 'step_requeue') {
      state.stepRequeues += 1
    } else {
      state.providerRetries += 1
      if (path === 'provider_stall') state.stallRetries += 1
    }
    return {
      keyRetries,
      runProviderRetries: state.providerRetries,
      runTotalRetries: state.totalRetries,
    }
  }

  clearRun(runId: string): void {
    this.stateByRun.delete(runId)
  }

  getRunStats(runId: string): { totalRetries: number; providerRetries: number; stallRetries: number; stepRequeues: number; keysTracked: number } | null {
    const state = this.stateByRun.get(runId)
    if (!state) return null
    return {
      totalRetries: state.totalRetries,
      providerRetries: state.providerRetries,
      stallRetries: state.stallRetries,
      stepRequeues: state.stepRequeues,
      keysTracked: state.byKey.size,
    }
  }
}

/** Process-wide authoritative retry governor, automatically evicted on run completion/disposal. */
export const defaultRetryGovernor = new RetryGovernor()

registerRunDisposer('retry-governor', runId => {
  defaultRetryGovernor.clearRun(runId)
})

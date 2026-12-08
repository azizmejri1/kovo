/**
 * Ingest layer of the `OobRelay` class chain: canary bindings, durable `pending_oob`
 * subscriptions, per-IP rate limiting, and validated + quota-bounded callback recording.
 */
import { randomUUID } from 'node:crypto'
import { cancelOobDrainForRun } from '../core/ports/oob-drain.ts'
import { assertValidRunId } from '../run-context.ts'
import { RUN_SAFETY_BUDGET_HARD_CEILINGS } from '../run-safety-budgets.ts'
import type { OobCallbackRow as CallbackRow } from './repos/oob-relay-repo.ts'
import { ipInAllowlist, normalizeIp } from './oob-relay-ip.ts'
import { callbackFromRow, deriveCallbackId, subscriptionFromRow } from './oob-relay-rows.ts'
import { OobRelayState } from './oob-relay-state.ts'
import type {
  OobCallback,
  OobCallbackInput,
  OobIpRateLimitResult,
  OobQuotaTelemetry,
  OobRecordResult,
  OobRejection,
  OobRejectionReason,
  OobRelayProfile,
  OobSubscription,
  OobSubscriptionInput,
  OobUnsubscribeRunResult,
} from './oob-relay-types.ts'

export const maxWindowMs = 30 * 60_000
const callbackTokenPattern = /^(kovo-canary-[a-f0-9]{24}|gn2o_[a-f0-9]{8,16})$/

export abstract class OobRelayIngest extends OobRelayState {
  /** Resolved relay profile (loopback by default, public only from explicit config). */
  relayProfile(): OobRelayProfile {
    return this.profile
  }

  /** Register the token↔canary binding so callbacks validate even before a subscription. */
  registerCanary(binding: {
    token: string
    canaryId: string
    runId: string
    assignmentId?: string
  }): void {
    const runId = assertValidRunId(binding.runId, 'OobRelay.registerCanary')
    const token = binding.token.trim().toLowerCase()
    if (!callbackTokenPattern.test(token)) return
    this.assertOpen()
    this.repo.upsertBinding(
      token,
      binding.canaryId,
      runId,
      binding.assignmentId ?? 'canary-broker',
      this.now(),
    )
  }

  subscribe(input: OobSubscriptionInput): OobSubscription {
    this.assertOpen()
    const runId = assertValidRunId(input.runId, 'OobRelay.subscribe')
    const token = input.token.trim().toLowerCase()
    if (!callbackTokenPattern.test(token))
      throw new Error(`Invalid OOB canary token: ${token.slice(0, 32)}`)
    const now = this.now()
    const immediateMs = Math.max(0, input.immediateMs ?? this.defaultImmediateMs)
    const windowMs = Math.min(
      Math.max(immediateMs, input.windowMs ?? this.defaultWindowMs),
      maxWindowMs,
    )
    const allowlist =
      input.allowlist ??
      (this.defaultAllowlist.length ? this.defaultAllowlist : this.profile.allowlist)
    return this.repo.transaction(() => {
      const existing = this.repo.subscriptionForBinding(runId, input.canaryId, input.artifact)
      if (existing) {
        if (existing.status === 'pending') {
          this.repo.refreshSubscriptionWindow(existing.id, now + windowMs, windowMs, immediateMs)
          return this.subscription(existing.id)
        }
        return subscriptionFromRow(existing)
      }

      const id = input.id?.trim() || `oob_${randomUUID()}`
      this.repo.insertSubscription({
        id,
        runId,
        assignmentId: input.assignmentId,
        canaryId: input.canaryId,
        token,
        artifact: input.artifact,
        protocol: input.protocol ?? 'http',
        createdAt: now,
        immediateMs,
        windowMs,
        expiresAt: now + windowMs,
        allowlist: allowlist.length ? JSON.stringify(allowlist) : null,
      })
      this.protectedCallbackCount = null
      return this.subscription(id)
    })
  }

  /**
   * Unsubscribe and clean up all active OOB subscriptions, bindings, and in-flight drains
   * owned by `runId` (called deterministically from `RunContext.dispose()`).
   */
  unsubscribeRun(runId: string): OobUnsubscribeRunResult {
    const validRunId = assertValidRunId(runId, 'OobRelay.unsubscribeRun')
    cancelOobDrainForRun(validRunId)
    if (this.closed) {
      return { runId: validRunId, expiredSubscriptions: 0, removedBindings: 0 }
    }
    return this.repo.transaction(() => {
      const expiredSubscriptions = this.repo.expireRunSubscriptions(validRunId)
      const removedBindings = this.repo.deleteRunBindings(validRunId)
      this.protectedCallbackCount = null
      this.runCallbackCounts.delete(validRunId)
      return { runId: validRunId, expiredSubscriptions, removedBindings }
    })
  }

  subscription(id: string): OobSubscription {
    const row = this.repo.subscriptionById(id)
    if (!row) throw new Error(`Unknown OOB subscription: ${id}`)
    return subscriptionFromRow(row)
  }

  /**
   * Enforce the bounded-memory (LRU) per-IP ingest rate limit.
   * Shared as the single authoritative gate for both `CanaryBroker` listeners and direct `recordCallback()`.
   */
  consumeIpRateLimit(sourceIp: string | undefined, now = this.now()): OobIpRateLimitResult {
    const result = this.ipRateLimiter.consume(sourceIp, now)
    if (!result.allowed) {
      this.droppedPerIp += 1
      this.notifyQuotaOverflow(
        {
          event: 'oob_rejected',
          callbackId: `oob_ip_rl_${result.sourceIp}`,
          token: null,
          reason: 'ip_rate_limited',
          detail: {
            sourceIp: result.sourceIp,
            count: result.count,
            limit: result.limit,
            resetAt: result.resetAt,
          },
          at: now,
        },
        this.droppedPerIp,
      )
    }
    return result
  }

  /** Structured quota and pruning telemetry (overflow counts, prune sweeps, bounded IP tracker size). */
  quotaTelemetry(): OobQuotaTelemetry {
    const totalDropped =
      this.droppedPerToken + this.droppedPerRun + this.droppedProtected + this.droppedPerIp
    return {
      totalDropped,
      droppedPerToken: this.droppedPerToken,
      droppedPerRun: this.droppedPerRun,
      droppedProtected: this.droppedProtected,
      droppedPerIp: this.droppedPerIp,
      pruneRuns: this.pruneRuns,
      prunedRows: this.prunedRows,
      trackedSourceIps: this.ipRateLimiter.size,
      budgets: {
        maxCallbacksPerToken: this.maxCallbacksPerToken,
        maxCallbacksPerRun: this.maxCallbacksPerRun,
        maxProtectedCallbacks: this.maxProtectedCallbacks,
        maxCallbacksPerIpWindow: this.ipRateLimiter.maxPerWindow,
        ipRateLimitWindowMs: this.ipRateLimiter.windowMs,
        maxTrackedSourceIps: this.ipRateLimiter.maxTrackedIps,
      },
    }
  }

  /**
   * Ingest a callback. Validates token↔canary binding, source allowlist, causal artifact,
   * per-IP rate limit, and per-token/per-run/protected quotas BEFORE inserting into SQLite.
   * Validation rejections are persisted as `oob_rejected` events; quota/rate-limit overflows
   * are counted in structured telemetry without writing unbounded rows.
   */
  recordCallback(
    input: OobCallbackInput,
    options?: { ipRateLimitAlreadyConsumed?: boolean },
  ): OobRecordResult {
    this.assertOpen()
    const now = this.now()
    const token = input.token.trim().toLowerCase()
    const callbackId = deriveCallbackId({ ...input, token })
    const sourceIp = normalizeIp(input.sourceIp)
    const artifact = input.artifact?.trim() || null
    const reject = (
      reason: OobRejectionReason,
      detail?: Record<string, unknown>,
    ): OobRecordResult => {
      const rejection: OobRejection = {
        event: 'oob_rejected',
        callbackId,
        token: token || null,
        reason,
        detail: detail ?? null,
        at: now,
      }
      try {
        this.repo.insertRejection(
          {
            callbackId,
            token: token || null,
            reason,
            detail: detail ? JSON.stringify(detail) : null,
            createdAt: now,
          },
          this.maxStoredRejections,
        )
      } catch {
        /* rejection logging is best-effort */
      }
      this.options.logger?.(rejection)
      return { accepted: false, duplicate: false, rejection }
    }

    const rejectQuota = (
      reason:
        | 'token_quota_exceeded'
        | 'run_quota_exceeded'
        | 'protected_quota_exceeded'
        | 'ip_rate_limited',
      detail: Record<string, unknown>,
      counter: number,
    ): OobRecordResult => {
      const rejection: OobRejection = {
        event: 'oob_rejected',
        callbackId,
        token: token || null,
        reason,
        detail,
        at: now,
      }
      this.notifyQuotaOverflow(rejection, counter)
      return { accepted: false, duplicate: false, rejection }
    }

    if (!callbackTokenPattern.test(token)) {
      return reject('invalid_token')
    }

    if (!options?.ipRateLimitAlreadyConsumed) {
      const rate = this.ipRateLimiter.consume(sourceIp, now)
      if (!rate.allowed) {
        this.droppedPerIp += 1
        return rejectQuota(
          'ip_rate_limited',
          { sourceIp: rate.sourceIp, count: rate.count, limit: rate.limit, resetAt: rate.resetAt },
          this.droppedPerIp,
        )
      }
    }

    const binding = this.repo.bindingForToken(token)
    const declaredCanary = input.canaryId?.trim() || null
    if (declaredCanary && binding && binding.canary_id !== declaredCanary) {
      return reject('token_mismatch', {
        declaredCanaryId: declaredCanary,
        boundCanaryId: binding.canary_id,
      })
    }
    if (declaredCanary) {
      const bound = this.repo.bindingForCanary(declaredCanary)
      if (bound && bound.token !== token) {
        return reject('token_mismatch', {
          declaredCanaryId: declaredCanary,
          boundToken: bound.token,
        })
      }
    }

    const known = Boolean(binding) || this.repo.hasPendingSubscription(token)
    if (!known) return reject('unknown_token')

    const subscriptions = this.subscriptionsForToken(token).filter(sub => sub.status === 'pending')
    const allowlist = subscriptions.flatMap(sub => sub.allowlist)
    const effectiveAllowlist = allowlist.length > 0 ? allowlist : this.defaultAllowlist
    if (!ipInAllowlist(sourceIp, effectiveAllowlist)) {
      return reject('source_not_allowlisted', { sourceIp })
    }
    const artifactSubscriptions = subscriptions.filter(sub => sub.artifact)
    const firstArtifactSubscription = artifactSubscriptions[0]
    if (firstArtifactSubscription) {
      if (!artifact)
        return reject('artifact_missing', { subscriptionId: firstArtifactSubscription.id })
      if (!artifactSubscriptions.some(sub => sub.artifact === artifact)) {
        return reject('artifact_mismatch', {
          expected: artifactSubscriptions.map(sub => sub.artifact),
        })
      }
    }

    // Idempotency check BEFORE storage quotas: redelivery of an already-persisted callback succeeds without consuming quota.
    const existing = this.callback(callbackId)
    if (existing) {
      return { accepted: true, duplicate: true, callback: existing }
    }

    const resolvedRunId = binding?.run_id ?? subscriptions[0]?.runId ?? input.runId ?? null
    const isProtected = subscriptions.length > 0

    // Quota-first ingest enforcement BEFORE writing to SQLite.
    const tokenCount = this.getTokenCallbackCount(token)
    if (tokenCount >= this.maxCallbacksPerToken) {
      this.droppedPerToken += 1
      return rejectQuota(
        'token_quota_exceeded',
        { count: tokenCount, limit: this.maxCallbacksPerToken },
        this.droppedPerToken,
      )
    }
    let runCount = 0
    if (resolvedRunId) {
      runCount = this.getRunCallbackCount(resolvedRunId)
      if (runCount >= this.maxCallbacksPerRun) {
        this.droppedPerRun += 1
        return rejectQuota(
          'run_quota_exceeded',
          { runId: resolvedRunId, count: runCount, limit: this.maxCallbacksPerRun },
          this.droppedPerRun,
        )
      }
    }
    let protectedCount = 0
    if (isProtected) {
      protectedCount = this.getProtectedCallbackCount()
      if (protectedCount >= this.maxProtectedCallbacks) {
        this.droppedProtected += 1
        return rejectQuota(
          'protected_quota_exceeded',
          { count: protectedCount, limit: this.maxProtectedCallbacks },
          this.droppedProtected,
        )
      }
    }

    const row: CallbackRow = {
      callback_id: callbackId,
      token,
      protocol: input.protocol ?? 'http',
      source_ip: sourceIp,
      remote_ip: sourceIp,
      method: (input.method ?? 'GET').toUpperCase().slice(0, 16),
      path: (input.path ?? '').slice(0, 512),
      // kovo-cap: render:stored callback query string column width (OobCallbackInput.query is a string)
      query: input.query?.slice(0, 512) ?? null,
      artifact,
      run_id: resolvedRunId,
      assignment_id:
        binding?.assignment_id ?? subscriptions[0]?.assignmentId ?? input.assignmentId ?? null,
      canary_id: declaredCanary ?? binding?.canary_id ?? subscriptions[0]?.canaryId ?? null,
      received_at: input.receivedAt ?? now,
      claimed_by: null,
      detail: input.detail ? JSON.stringify(input.detail) : null,
    }

    const inserted = this.repo.insertCallback(row)
    const callback = this.callback(callbackId)
    if (!callback) return reject('unknown_token')
    if (!inserted) {
      return { accepted: true, duplicate: true, callback }
    }
    this.setCachedCount(this.tokenCallbackCounts, token, tokenCount + 1, this.maxCachedTokenCounts)
    if (resolvedRunId) {
      this.setCachedCount(
        this.runCallbackCounts,
        resolvedRunId,
        runCount + 1,
        this.maxCachedRunCounts,
      )
    }
    if (isProtected) {
      this.protectedCallbackCount = protectedCount + 1
    }
    this.maybePruneCallbacks(now, callbackId)
    return { accepted: true, duplicate: false, callback }
  }

  callback(callbackId: string): OobCallback | null {
    const row = this.repo.callbackById(callbackId)
    return row ? callbackFromRow(row) : null
  }

  callbacksForToken(token: string, limit?: number): OobCallback[] {
    const normalized = token.trim().toLowerCase()
    const effectiveLimit = Math.max(
      1,
      Math.min(
        Math.trunc(limit ?? this.maxCallbacksPerToken),
        RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxCallbacksPerToken,
      ),
    )
    return this.repo.callbacksForToken(normalized, effectiveLimit).map(callbackFromRow)
  }

  subscriptionsForToken(token: string): OobSubscription[] {
    return this.repo.subscriptionsForToken(token.trim().toLowerCase()).map(subscriptionFromRow)
  }

  hasSubscription(token: string): boolean {
    return this.repo.hasPendingSubscription(token.trim().toLowerCase())
  }

  /** Active durable subscriptions (optionally scoped to a run). */
  pending(runId?: string): OobSubscription[] {
    return this.repo.pendingSubscriptions(runId).map(subscriptionFromRow)
  }
}

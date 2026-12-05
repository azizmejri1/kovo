/**
 * Correlation layer of the `OobRelay` class chain: callback lookup, two-stage (immediate +
 * durable) correlation, late promotion, rejection history, status, and DNS / close hooks.
 */
import { RUN_SAFETY_BUDGET_HARD_CEILINGS } from '../run-safety-budgets.ts'
import { ipInAllowlist } from './oob-relay-ip.ts'
import { callbackFromRow, subscriptionFromRow } from './oob-relay-rows.ts'
import { OobRelayIngest } from './oob-relay-ingest.ts'
import type {
  OobAwaitOptions,
  OobCallback,
  OobCheckResult,
  OobCorrelateOptions,
  OobCorrelationResult,
  OobDnsAnswer,
  OobDnsQuery,
  OobPromotion,
  OobRejection,
  OobRejectionReason,
  OobRelayStatus,
  OobSubscription,
  OobSubscriptionInput,
} from './oob-relay-types.ts'

export abstract class OobRelayCorrelator extends OobRelayIngest {
  check(query: {
    token?: string
    callbackId?: string
    runId?: string
    canaryId?: string
    assignmentId?: string
  }): OobCheckResult {
    const callbacks: OobCallback[] = []
    if (query.callbackId) {
      const callback = this.callback(query.callbackId)
      if (callback) callbacks.push(callback)
    } else if (query.token) {
      callbacks.push(...this.callbacksForToken(query.token))
    } else if (query.canaryId) {
      callbacks.push(
        ...this.repo
          .callbacksForCanary(query.canaryId, this.maxCallbacksPerToken)
          .map(callbackFromRow),
      )
    } else if (query.runId) {
      callbacks.push(
        ...this.repo.callbacksForRun(query.runId, this.maxCallbacksPerRun).map(callbackFromRow),
      )
    }
    const filtered = callbacks.filter(callback => {
      if (query.runId && callback.runId !== query.runId) return false
      if (query.assignmentId && callback.assignmentId !== query.assignmentId) return false
      if (query.canaryId && callback.canaryId !== query.canaryId) return false
      return true
    })
    const subscriptions = query.token ? this.subscriptionsForToken(query.token) : []
    return {
      matched: filtered.length > 0,
      callbacks: filtered,
      subscriptions,
      detail: filtered.length > 0 ? filtered[filtered.length - 1] : null,
    }
  }

  /**
   * Two-stage correlation: short immediate window, then a durable subscription.
   * The immediate poll is bounded (default 3 s) and the subscription covers the rest of the
   * configured window (default 15 min), promoting late callbacks on `promoteLate()`.
   */
  async correlate(
    input: OobSubscriptionInput,
    options: OobCorrelateOptions = {},
  ): Promise<OobCorrelationResult> {
    const sleep =
      options.sleep ??
      ((ms: number) =>
        new Promise<void>(resolve => {
          setTimeout(resolve, ms)
        }))
    const pollMs = Math.max(15, options.pollMs ?? 150)
    const immediateMs = Math.max(
      0,
      options.immediateMs ?? input.immediateMs ?? this.defaultImmediateMs,
    )
    const subscription = this.subscribe({ ...input, immediateMs })
    const deadline = this.now() + immediateMs
    const existing = this.callbacksForToken(subscription.token).find(
      callback => callback.claimedBy === null && this.matchesSubscription(subscription, callback),
    )
    if (existing) {
      const promotion = this.claim(subscription, existing, this.now())
      if (
        promotion.subscription.status === 'promoted' &&
        promotion.subscription.callbackId === existing.callbackId
      ) {
        return {
          matched: true,
          stage: 'immediate',
          subscription: promotion.subscription,
          callback: promotion.callback,
        }
      }
    }
    while (this.now() < deadline) {
      if (options.signal?.aborted) break
      await sleep(Math.min(pollMs, Math.max(0, deadline - this.now())))
      const late = this.callbacksForToken(subscription.token).find(
        callback => callback.claimedBy === null && this.matchesSubscription(subscription, callback),
      )
      if (late) {
        const promotion = this.claim(subscription, late, this.now())
        if (
          promotion.subscription.status === 'promoted' &&
          promotion.subscription.callbackId === late.callbackId
        ) {
          return {
            matched: true,
            stage: 'immediate',
            subscription: promotion.subscription,
            callback: promotion.callback,
          }
        }
      }
    }
    return {
      matched: false,
      stage: 'pending',
      subscription: this.subscription(subscription.id),
      callback: null,
    }
  }

  /** Poll until a callback arrives or the timeout elapses. */
  async awaitAny(
    query: { token?: string; canaryId?: string; runId?: string; assignmentId?: string },
    options: OobAwaitOptions = {},
  ): Promise<{ matched: boolean; callback: OobCallback | null }> {
    const timeoutMs = Math.max(0, options.timeoutMs ?? this.defaultImmediateMs)
    const pollMs = Math.max(15, options.pollMs ?? 100)
    const started = Date.now()
    for (;;) {
      const result = this.check(query)
      if (result.matched) return { matched: true, callback: result.detail }
      if (options.signal?.aborted) return { matched: false, callback: null }
      if (Date.now() - started >= timeoutMs) return { matched: false, callback: null }
      await new Promise<void>(resolve => {
        setTimeout(resolve, Math.min(pollMs, timeoutMs))
      })
    }
  }

  /**
   * Promote late callbacks into verified candidates. Idempotent: a subscription is promoted
   * once and a callback can be claimed by at most one subscription.
   */
  promoteLate(
    options: { runId?: string; now?: number; maxCallbacksPerToken?: number } = {},
  ): OobPromotion[] {
    this.assertOpen()
    const now = options.now ?? this.now()
    const callbackLimit = Math.max(
      1,
      Math.min(
        Math.trunc(options.maxCallbacksPerToken ?? this.maxCallbacksPerToken),
        RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxCallbacksPerToken,
      ),
    )
    const rows = this.repo.pendingSubscriptions(options.runId)

    const promotions: OobPromotion[] = []
    let expiredAny = false
    for (const row of rows) {
      const subscription = subscriptionFromRow(row)
      const callbacks = this.repo.unclaimedCallbacksForToken(subscription.token, callbackLimit)
      const candidate = callbacks
        .map(callbackFromRow)
        .find(callback => this.matchesSubscription(subscription, callback))
      if (candidate) {
        const promotion = this.claim(subscription, candidate, now)
        if (
          promotion.subscription.status === 'promoted' &&
          promotion.subscription.callbackId === candidate.callbackId
        ) {
          promotions.push(promotion)
        }
        continue
      }
      if (now > subscription.expiresAt) {
        if (this.repo.expireSubscription(subscription.id)) expiredAny = true
      }
    }
    if (expiredAny) {
      this.protectedCallbackCount = null
    }
    return promotions
  }

  private matchesSubscription(subscription: OobSubscription, callback: OobCallback): boolean {
    if (callback.runId && callback.runId !== subscription.runId) return false
    if (callback.receivedAt > subscription.expiresAt) return false
    if (subscription.artifact && callback.artifact !== subscription.artifact) return false
    if (
      subscription.allowlist.length > 0 &&
      !ipInAllowlist(callback.sourceIp, subscription.allowlist)
    )
      return false
    return true
  }

  private claim(subscription: OobSubscription, callback: OobCallback, now: number): OobPromotion {
    const outcome = this.repo.claimCallback(subscription.id, callback.callbackId, now)
    if (outcome === 'claimed') {
      this.protectedCallbackCount = null
      this.maybePruneCallbacks(now, callback.callbackId)
    }
    return {
      stage: now - subscription.createdAt <= subscription.immediateMs ? 'immediate' : 'late',
      subscription: this.subscription(subscription.id),
      callback: this.callback(callback.callbackId) ?? callback,
      latencyMs: Math.max(0, callback.receivedAt - subscription.createdAt),
    }
  }

  rejections(limit = 50): OobRejection[] {
    return this.repo.recentRejections(Math.max(1, Math.min(1_000, limit))).map(row => ({
      event: 'oob_rejected',
      callbackId: row.callback_id,
      token: row.token,
      reason: row.reason as OobRejectionReason,
      detail: row.detail ? (JSON.parse(row.detail) as Record<string, unknown>) : null,
      at: row.created_at,
    }))
  }

  /** Compact status for the board / executor. */
  status(): OobRelayStatus {
    const counts = this.repo.statusCounts()
    return {
      mode: this.profile.mode,
      publicEnabled: this.profile.publicEnabled,
      pending: counts.pending,
      delivered: counts.delivered,
      promoted: counts.promoted,
      expired: counts.expired,
      rejected: counts.rejected,
      bindings: counts.bindings,
      lastCallbackAt: counts.lastCallbackAt,
      immediateMs: this.defaultImmediateMs,
      windowMs: this.defaultWindowMs,
      problems: [...this.profile.problems],
      quota: this.quotaTelemetry(),
    }
  }

  /** Run a retention prune sweep immediately and return the number of rows evicted. */
  pruneNow(now = this.now()): number {
    this.assertOpen()
    this.opsSinceLastPrune = 0
    this.lastPruneAt = now
    return this.pruneCallbacks(now)
  }

  /** Resolve an authoritative DNS query through the configured provider hook. */
  async resolveDns(query: OobDnsQuery): Promise<OobDnsAnswer | null> {
    const provider = this.profile.dns.provider
    if (!provider) return null
    return await provider.resolve(query)
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    this.repo.close()
  }
}

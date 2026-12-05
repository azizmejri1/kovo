/**
 * Base layer of the `OobRelay` class chain: relay state, quota count caches, and amortized
 * retention pruning. Option/env resolution happens in the `oob-relay.ts` facade, which passes
 * the resolved `OobRelaySettings` in.
 */
import { OobRelayRepo } from './repos/oob-relay-repo.ts'
import type { BoundedIpRateLimiter } from './oob-relay-ip.ts'
import type { OobRejection, OobRelayOptions, OobRelayProfile } from './oob-relay-types.ts'

/** Resolved option/env/budget values for one relay instance (computed by the facade). */
export interface OobRelaySettings {
  profile: OobRelayProfile
  defaultImmediateMs: number
  defaultWindowMs: number
  defaultAllowlist: string[]
  maxStoredRejections: number
  maxClaimedCallbacks: number
  maxUnclaimedCallbacks: number
  claimedCallbackTtlMs: number
  unclaimedCallbackTtlMs: number
  maxCallbacksPerToken: number
  maxCallbacksPerRun: number
  maxProtectedCallbacks: number
  ipRateLimiter: BoundedIpRateLimiter
  pruneBatchSize: number
  pruneIntervalMs: number
  maxCachedTokenCounts: number
  maxCachedRunCounts: number
}

export abstract class OobRelayState {
  readonly directory: string | null
  protected readonly repo: OobRelayRepo
  protected readonly now: () => number
  protected readonly options: OobRelayOptions
  protected readonly profile: OobRelayProfile
  protected readonly defaultImmediateMs: number
  protected readonly defaultWindowMs: number
  protected readonly defaultAllowlist: string[]
  protected readonly maxStoredRejections: number
  protected readonly maxClaimedCallbacks: number
  protected readonly maxUnclaimedCallbacks: number
  protected readonly claimedCallbackTtlMs: number
  protected readonly unclaimedCallbackTtlMs: number
  protected readonly maxCallbacksPerToken: number
  protected readonly maxCallbacksPerRun: number
  protected readonly maxProtectedCallbacks: number
  protected readonly ipRateLimiter: BoundedIpRateLimiter
  protected readonly pruneBatchSize: number
  protected readonly pruneIntervalMs: number
  protected readonly maxCachedTokenCounts: number
  protected readonly maxCachedRunCounts: number
  protected readonly tokenCallbackCounts = new Map<string, number>()
  protected readonly runCallbackCounts = new Map<string, number>()
  protected protectedCallbackCount: number | null = null
  protected opsSinceLastPrune = 0
  protected lastPruneAt: number | null = null
  protected droppedPerToken = 0
  protected droppedPerRun = 0
  protected droppedProtected = 0
  protected droppedPerIp = 0
  protected pruneRuns = 0
  protected prunedRows = 0
  protected closed = false

  constructor(options: OobRelayOptions, settings: OobRelaySettings) {
    this.options = options
    this.directory = options.directory ?? null
    this.now = options.now ?? (() => Date.now())
    this.profile = settings.profile
    this.defaultImmediateMs = settings.defaultImmediateMs
    this.defaultWindowMs = settings.defaultWindowMs
    this.defaultAllowlist = settings.defaultAllowlist
    this.maxStoredRejections = settings.maxStoredRejections
    this.maxClaimedCallbacks = settings.maxClaimedCallbacks
    this.maxUnclaimedCallbacks = settings.maxUnclaimedCallbacks
    this.claimedCallbackTtlMs = settings.claimedCallbackTtlMs
    this.unclaimedCallbackTtlMs = settings.unclaimedCallbackTtlMs
    this.maxCallbacksPerToken = settings.maxCallbacksPerToken
    this.maxCallbacksPerRun = settings.maxCallbacksPerRun
    this.maxProtectedCallbacks = settings.maxProtectedCallbacks
    this.ipRateLimiter = settings.ipRateLimiter
    this.pruneBatchSize = settings.pruneBatchSize
    this.pruneIntervalMs = settings.pruneIntervalMs
    this.maxCachedTokenCounts = settings.maxCachedTokenCounts
    this.maxCachedRunCounts = settings.maxCachedRunCounts
    this.repo = new OobRelayRepo(this.directory)
  }

  protected assertOpen(): void {
    if (this.closed) throw new Error('OOB relay is closed.')
  }

  protected notifyQuotaOverflow(rejection: OobRejection, countForReason: number): void {
    // Emit structured logger notifications on powers of 10 (1, 10, 100, 1000, ...) so floods
    // never spam stderr while operators still see first-hit and order-of-magnitude escalation.
    if (
      this.options.logger &&
      (countForReason === 1 ||
        countForReason === 10 ||
        countForReason === 100 ||
        countForReason % 1_000 === 0)
    ) {
      this.options.logger(rejection)
    }
  }

  protected setCachedCount(
    cache: Map<string, number>,
    key: string,
    value: number,
    maxEntries: number,
  ): void {
    if (cache.has(key)) {
      cache.delete(key)
    } else if (cache.size >= maxEntries) {
      const oldest = cache.keys().next().value
      if (oldest !== undefined) cache.delete(oldest)
    }
    cache.set(key, value)
  }

  protected getTokenCallbackCount(token: string): number {
    const cached = this.tokenCallbackCounts.get(token)
    if (cached !== undefined) return cached
    const count = this.repo.countCallbacksForToken(token)
    this.setCachedCount(this.tokenCallbackCounts, token, count, this.maxCachedTokenCounts)
    return count
  }

  protected getRunCallbackCount(runId: string): number {
    const cached = this.runCallbackCounts.get(runId)
    if (cached !== undefined) return cached
    const count = this.repo.countCallbacksForRun(runId)
    this.setCachedCount(this.runCallbackCounts, runId, count, this.maxCachedRunCounts)
    return count
  }

  protected getProtectedCallbackCount(): number {
    if (this.protectedCallbackCount !== null) return this.protectedCallbackCount
    const count = this.repo.countProtectedCallbacks()
    this.protectedCallbackCount = count
    return count
  }

  private invalidateQuotaCaches(): void {
    this.tokenCallbackCounts.clear()
    this.runCallbackCounts.clear()
    this.protectedCallbackCount = null
  }

  /**
   * Amortized / interval-gated pruning trigger: avoids running synchronous SQLite retention
   * sweeps on every insert/claim while bounding excess rows to at most `pruneBatchSize`.
   */
  protected maybePruneCallbacks(now: number, protectedCallbackId?: string): void {
    this.opsSinceLastPrune += 1
    const elapsed = this.lastPruneAt === null ? 0 : Math.max(0, now - this.lastPruneAt)
    if (this.lastPruneAt === null) {
      this.lastPruneAt = now
    }
    if (this.opsSinceLastPrune < this.pruneBatchSize && elapsed < this.pruneIntervalMs) {
      return
    }
    this.opsSinceLastPrune = 0
    this.lastPruneAt = now
    this.pruneCallbacks(now, protectedCallbackId)
  }

  /**
   * Enforce independent retention caps and TTLs for historical claimed rows (`claimed_by IS NOT NULL`)
   * vs. orphaned unprotected unclaimed rows (`claimed_by IS NULL` without an active `pending_oob`).
   *
   * Critical invariants:
   * - Historical claimed rows are pruned ONLY against `maxClaimedCallbacks` / `claimedCallbackTtlMs`
   *   (oldest first) and can NEVER trigger eviction of unclaimed rows.
   * - Protected unclaimed rows matching an active `pending_oob` subscription (`status = 'pending'`)
   *   are bounded separately at ingest by `maxProtectedCallbacks` and are excluded from the
   *   unprotected unclaimed count so they never trigger wasted O(n) anti-join prune scans.
   */
  protected pruneCallbacks(now = this.now(), protectedCallbackId?: string): number {
    const protectedId = protectedCallbackId ?? null
    this.pruneRuns += 1
    const deleted = this.repo.pruneCallbacks({
      now,
      protectedCallbackId: protectedId,
      claimedTtlMs: this.claimedCallbackTtlMs,
      maxClaimed: this.maxClaimedCallbacks,
      unclaimedTtlMs: this.unclaimedCallbackTtlMs,
      maxUnclaimed: this.maxUnclaimedCallbacks,
    })

    if (deleted > 0) {
      this.prunedRows += deleted
      this.invalidateQuotaCaches()
    }
    return deleted
  }
}

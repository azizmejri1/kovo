/**
 * C26 W0: client-side AIMD LLM concurrency governor (one per model profile, process-wide).
 *
 * A FIFO in-flight semaphore whose limit adapts to provider back-pressure: a `429` / proactive burst cooldown shrinks
 * it multiplicatively (`max(minLimit, floor(limit * decreaseFactor))`, once per `decreaseCooldownMs` so one burst of
 * concurrent throttles counts once), and `increaseAfterCleanResponses` consecutive clean responses grow it by `+1`
 * up to `maxLimit`. Shrinking never revokes held permits: new grants simply wait until `inFlight < limit`.
 *
 * Bounds live in `core/budgets/run-safety-budgets-llm.ts` (`LLM_CONCURRENCY_GOVERNOR_BOUNDS`). Counters
 * (`permitsGranted`, `decreases`, `increases`, `reclaimed`) are exposed via `llmConcurrencyGovernorTotals()` and
 * surfaced by the live seam as `llm.governor_permits_granted` / `llm.governor_adjusted` run events.
 */
import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'

export type ReleaseLlmPermit = () => void
export type LlmGovernorThrottleReason = 'http_429' | 'burst_cooldown'

export interface LlmConcurrencyGovernorSnapshot {
  readonly limit: number
  readonly inFlight: number
  readonly queued: number
  readonly permitsGranted: number
  readonly decreases: number
  readonly increases: number
  readonly reclaimed: number
}

export interface LlmConcurrencyGovernor {
  /** Resolves with an idempotent release once a permit is free (FIFO). Rejects when `signal` aborts first. */
  acquire(signal?: AbortSignal): Promise<ReleaseLlmPermit>
  /** Provider back-pressure: multiplicative decrease (rate-limited by `decreaseCooldownMs`). */
  noteThrottle(reason: LlmGovernorThrottleReason): void
  /** One clean response: additive increase after `increaseAfterCleanResponses` in a row. */
  noteSuccess(): void
  snapshot(): LlmConcurrencyGovernorSnapshot
}

export interface LlmConcurrencyGovernorOptions {
  readonly initialLimit?: number
  readonly minLimit?: number
  readonly maxLimit?: number
  readonly now?: () => number
}

interface Waiter {
  readonly grant: () => void
}

const abortError = (signal: AbortSignal | undefined): unknown =>
  signal?.reason ?? new DOMException('LLM concurrency permit acquisition aborted', 'AbortError')

export function createLlmConcurrencyGovernor(
  options: LlmConcurrencyGovernorOptions = {},
): LlmConcurrencyGovernor {
  const b = LLM_CONCURRENCY_GOVERNOR_BOUNDS
  const now = options.now ?? Date.now
  const minLimit = Math.max(1, Math.floor(options.minLimit ?? b.minLimit))
  const maxLimit = Math.max(minLimit, Math.floor(options.maxLimit ?? b.maxLimit))
  let limit = Math.min(
    maxLimit,
    Math.max(minLimit, Math.floor(options.initialLimit ?? b.initialLimit)),
  )
  let cleanStreak = 0
  let lastDecreaseAt = Number.NEGATIVE_INFINITY
  let permitsGranted = 0
  let decreases = 0
  let increases = 0
  let reclaimed = 0
  // Held permits keyed by token -> grant time, so an abandoned stream's permit is reclaimable.
  const held = new Map<symbol, number>()
  const waiters: Waiter[] = []

  const reclaimStale = (): void => {
    const cutoff = now() - b.permitMaxHoldMs
    for (const [token, grantedAt] of held) {
      if (grantedAt > cutoff) continue
      held.delete(token)
      reclaimed++
    }
  }

  const issue = (): ReleaseLlmPermit => {
    const token = Symbol('llm-permit')
    held.set(token, now())
    permitsGranted++
    return () => {
      if (!held.delete(token)) return
      drain()
    }
  }

  const drain = (): void => {
    if (waiters.length > 0 && held.size >= limit) reclaimStale()
    while (waiters.length > 0 && held.size < limit) waiters.shift()!.grant()
  }

  return {
    acquire(signal) {
      if (signal?.aborted) return Promise.reject(abortError(signal))
      if (held.size >= limit) reclaimStale()
      if (waiters.length === 0 && held.size < limit) return Promise.resolve(issue())
      return new Promise<ReleaseLlmPermit>((resolve, reject) => {
        const onAbort = (): void => {
          const i = waiters.indexOf(waiter)
          if (i >= 0) waiters.splice(i, 1)
          reject(abortError(signal))
        }
        const waiter: Waiter = {
          grant: () => {
            signal?.removeEventListener('abort', onAbort)
            resolve(issue())
          },
        }
        waiters.push(waiter)
        signal?.addEventListener('abort', onAbort, { once: true })
      })
    },
    noteThrottle() {
      cleanStreak = 0
      const t = now()
      if (t - lastDecreaseAt < b.decreaseCooldownMs) return
      lastDecreaseAt = t
      const next = Math.max(minLimit, Math.floor(limit * b.decreaseFactor))
      if (next < limit) {
        limit = next
        decreases++
      }
    },
    noteSuccess() {
      cleanStreak++
      if (cleanStreak < b.increaseAfterCleanResponses) return
      cleanStreak = 0
      if (limit >= maxLimit) return
      limit++
      increases++
      drain()
    },
    snapshot: () => ({
      limit,
      inFlight: held.size,
      queued: waiters.length,
      permitsGranted,
      decreases,
      increases,
      reclaimed,
    }),
  }
}

// Process-wide: one governor per model profile id, shared by every pool / run calling that profile.
const governorsByProfile = new Map<string, LlmConcurrencyGovernor>()

/** The process-wide governor for one model profile (created lazily with the default bounds). */
export function llmConcurrencyGovernorFor(profileId: string): LlmConcurrencyGovernor {
  const key = profileId.trim() || 'default'
  let governor = governorsByProfile.get(key)
  if (!governor) {
    governor = createLlmConcurrencyGovernor()
    governorsByProfile.set(key, governor)
  }
  return governor
}

export interface LlmConcurrencyGovernorTotals {
  readonly permitsGranted: number
  readonly decreases: number
  readonly increases: number
  readonly reclaimed: number
  readonly profiles: Readonly<Record<string, LlmConcurrencyGovernorSnapshot>>
}

/** Summed counters across every profile governor plus per-profile snapshots (structured telemetry source). */
export function llmConcurrencyGovernorTotals(): LlmConcurrencyGovernorTotals {
  const profiles: Record<string, LlmConcurrencyGovernorSnapshot> = {}
  let permitsGranted = 0
  let decreases = 0
  let increases = 0
  let reclaimed = 0
  for (const [id, governor] of governorsByProfile) {
    const s = governor.snapshot()
    profiles[id] = s
    permitsGranted += s.permitsGranted
    decreases += s.decreases
    increases += s.increases
    reclaimed += s.reclaimed
  }
  return { permitsGranted, decreases, increases, reclaimed, profiles }
}

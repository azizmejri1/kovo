/**
 * World Escrow (Council 12, Wave 1A) — zero-penalty `world_not_ready` parking for startup Lane B.
 *
 * `startup-lanes.ts` releases Flash for Turn 1 as soon as Lane A (reachability + primary persona auth + seed ops)
 * lands, while Lane B (deep Phase-0 crawl + World Builder DAG materialization) keeps running. A branch that needs
 * a handle / tenant / persona Lane B has not materialized yet calls `awaitOrEscrow(requirement, timeoutMs)`: the
 * request is PARKED host-side until Lane B publishes readiness (`fulfill`), Lane B settles/fails, the caller
 * aborts, or the physical wait budget elapses. Every outcome carries `penaltyTurns: 0`, so waiting for startup
 * never burns an LLM turn or trips `VerdictGate`; a miss is a typed `world_not_ready_timeout` (never a throw).
 *
 * Run-scoped: one escrow per `runId` (`getOrCreateWorldEscrow`), drained by the `registerRunDisposer` registry
 * so parked waiters resolve (`cause: 'disposed'`) and their timers are cleared when the run ends.
 */
import { registerRunDisposer } from '../run-disposers.ts'

export type WorldRequirementKind = 'handle' | 'tenant' | 'persona'

export interface WorldRequirement {
  readonly kind: WorldRequirementKind
  readonly id: string
}

export type WorldNotReadyCause = 'timeout' | 'lane_b_failed' | 'lane_b_settled' | 'aborted' | 'disposed'

export type WorldEscrowOutcome =
  | { readonly ready: true; readonly escrowed: boolean; readonly waitedMs: number; readonly penaltyTurns: 0; readonly key: string; readonly value?: unknown }
  | { readonly ready: false; readonly escrowed: boolean; readonly waitedMs: number; readonly penaltyTurns: 0; readonly key: string; readonly code: 'world_not_ready_timeout'; readonly cause: WorldNotReadyCause }

export type WorldEscrowState = 'open' | 'settled' | 'failed' | 'disposed'

export interface WorldEscrowStats {
  readonly state: WorldEscrowState
  readonly readyKeys: number
  readonly parked: number
  readonly escrowedTotal: number
  readonly releasedReady: number
  readonly releasedNotReady: number
}

/** Default physical wait budget for one parked request (wall-clock ms). */
export const WORLD_ESCROW_DEFAULT_TIMEOUT_MS = 30_000
/** Hard physical ceiling on any single parked wait (wall-clock ms) so a stuck Lane B can never pin a branch. */
export const WORLD_ESCROW_MAX_TIMEOUT_MS = 120_000

interface ParkedWaiter {
  readonly key: string
  readonly startedAt: number
  readonly settle: (outcome: WorldEscrowOutcome) => void
}

/** Canonical escrow key for a requirement (`<kind>:<trimmed id>`); fails fast on an empty id. */
export function worldRequirementKey(requirement: WorldRequirement): string {
  const id = typeof requirement.id === 'string' ? requirement.id.trim() : ''
  if (!id) throw new Error(`World escrow requirement of kind "${requirement.kind}" requires a non-empty id.`)
  return `${requirement.kind}:${id}`
}

function clampTimeoutMs(timeoutMs: number | undefined): number {
  if (timeoutMs === undefined) return WORLD_ESCROW_DEFAULT_TIMEOUT_MS
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0) throw new Error(`World escrow timeoutMs must be a finite non-negative number (got ${String(timeoutMs)}).`)
  return Math.min(timeoutMs, WORLD_ESCROW_MAX_TIMEOUT_MS)
}

export class WorldEscrow {
  readonly runId: string
  private readonly now: () => number
  private readonly ready = new Map<string, unknown>()
  private readonly parked = new Map<string, Set<ParkedWaiter>>()
  private stateValue: WorldEscrowState = 'open'
  private failedCause: WorldNotReadyCause = 'lane_b_failed'
  private escrowedTotal = 0
  private releasedReady = 0
  private releasedNotReady = 0

  constructor(runId: string, options: { readonly now?: () => number } = {}) {
    this.runId = runId
    this.now = options.now ?? Date.now
  }

  get state(): WorldEscrowState {
    return this.stateValue
  }

  isReady(requirement: WorldRequirement): boolean {
    return this.ready.has(worldRequirementKey(requirement))
  }

  /**
   * Resolve immediately when the requirement is already materialized; otherwise park until Lane B publishes it,
   * Lane B settles/fails, `signal` aborts, or `timeoutMs` (clamped to {@link WORLD_ESCROW_MAX_TIMEOUT_MS}) elapses.
   * Never rejects and never charges a turn.
   */
  awaitOrEscrow(requirement: WorldRequirement, timeoutMs?: number, signal?: AbortSignal): Promise<WorldEscrowOutcome> {
    const key = worldRequirementKey(requirement)
    const budgetMs = clampTimeoutMs(timeoutMs)
    if (this.ready.has(key)) return Promise.resolve({ ready: true, escrowed: false, waitedMs: 0, penaltyTurns: 0, key, value: this.ready.get(key) })
    const closedCause = this.closedCause()
    if (closedCause) return Promise.resolve(this.notReady(key, false, 0, closedCause))
    if (signal?.aborted) return Promise.resolve(this.notReady(key, false, 0, 'aborted'))
    if (budgetMs === 0) return Promise.resolve(this.notReady(key, false, 0, 'timeout'))
    this.escrowedTotal += 1
    return new Promise<WorldEscrowOutcome>(resolve => {
      const startedAt = this.now()
      let timer: ReturnType<typeof setTimeout> | undefined
      const onAbort = (): void => waiter.settle(this.notReady(key, true, this.now() - startedAt, 'aborted'))
      const waiter: ParkedWaiter = {
        key,
        startedAt,
        settle: outcome => {
          const bucket = this.parked.get(key)
          if (!bucket?.delete(waiter)) return
          if (bucket.size === 0) this.parked.delete(key)
          if (timer) clearTimeout(timer)
          signal?.removeEventListener('abort', onAbort)
          if (outcome.ready) this.releasedReady += 1
          else this.releasedNotReady += 1
          resolve(outcome)
        },
      }
      const set = this.parked.get(key) ?? new Set<ParkedWaiter>()
      set.add(waiter)
      this.parked.set(key, set)
      timer = setTimeout(() => waiter.settle(this.notReady(key, true, this.now() - startedAt, 'timeout')), budgetMs)
      timer.unref?.()
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }

  /** Lane B readiness signal: mark the requirement materialized and release every waiter parked on it. */
  fulfill(requirement: WorldRequirement, value?: unknown): void {
    if (this.stateValue === 'disposed') return
    const key = worldRequirementKey(requirement)
    this.ready.set(key, value)
    for (const waiter of [...(this.parked.get(key) ?? [])]) {
      waiter.settle({ ready: true, escrowed: true, waitedMs: this.now() - waiter.startedAt, penaltyTurns: 0, key, value })
    }
  }

  /** Lane B finished: anything still parked was never materialized and resolves as not-ready at once. */
  settle(): void {
    this.close('settled', 'lane_b_settled')
  }

  /** Lane B failed or was aborted: release every parked waiter as not-ready (`lane_b_failed` / `aborted`). */
  fail(cause: Extract<WorldNotReadyCause, 'lane_b_failed' | 'aborted'> = 'lane_b_failed'): void {
    this.close('failed', cause)
  }

  /** Run teardown: release every parked waiter (`disposed`), clear timers and forget materialized state. */
  dispose(): void {
    this.close('disposed', 'disposed')
    this.ready.clear()
  }

  stats(): WorldEscrowStats {
    let parked = 0
    for (const set of this.parked.values()) parked += set.size
    return { state: this.stateValue, readyKeys: this.ready.size, parked, escrowedTotal: this.escrowedTotal, releasedReady: this.releasedReady, releasedNotReady: this.releasedNotReady }
  }

  private closedCause(): WorldNotReadyCause | null {
    if (this.stateValue === 'open') return null
    if (this.stateValue === 'settled') return 'lane_b_settled'
    if (this.stateValue === 'disposed') return 'disposed'
    return this.failedCause
  }

  private close(state: Exclude<WorldEscrowState, 'open'>, cause: WorldNotReadyCause): void {
    if (this.stateValue === 'disposed') return
    if (state !== 'disposed' && this.stateValue !== 'open') return
    this.stateValue = state
    if (state === 'failed') this.failedCause = cause
    for (const set of [...this.parked.values()]) {
      for (const waiter of [...set]) waiter.settle(this.notReady(waiter.key, true, this.now() - waiter.startedAt, cause))
    }
  }

  private notReady(key: string, escrowed: boolean, waitedMs: number, cause: WorldNotReadyCause): WorldEscrowOutcome {
    return { ready: false, escrowed, waitedMs, penaltyTurns: 0, key, code: 'world_not_ready_timeout', cause }
  }
}

const escrowsByRun = new Map<string, WorldEscrow>()

/** The run's escrow, created on first use (a disposed escrow is replaced so a reused runId starts clean). */
export function getOrCreateWorldEscrow(runId: string): WorldEscrow {
  const id = typeof runId === 'string' ? runId.trim() : ''
  if (!id) throw new Error('getOrCreateWorldEscrow requires a non-empty runId.')
  const existing = escrowsByRun.get(id)
  if (existing && existing.state !== 'disposed') return existing
  const escrow = new WorldEscrow(id)
  escrowsByRun.set(id, escrow)
  return escrow
}

/** Dispose and forget the run's escrow (idempotent). */
export function disposeWorldEscrow(runId: string): void {
  const escrow = escrowsByRun.get(runId)
  if (!escrow) return
  escrowsByRun.delete(runId)
  escrow.dispose()
}

registerRunDisposer('engine.world-escrow', disposeWorldEscrow)

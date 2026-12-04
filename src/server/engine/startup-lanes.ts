/**
 * 2-Lane Startup Coordinator (Council 12, Wave 1A) — `<5s` time-to-first-turn without waiting on the deep crawl.
 *
 *   - Lane A (Fast Readiness): reachability -> { primary persona auth || initial seed ops }. `laneA` resolves the
 *     moment these land so Flash can emit Turn 1 immediately.
 *   - Lane B (Async Background): deep Phase-0 crawl + World Builder DAG materialization, started CONCURRENTLY with
 *     Lane A. It publishes each materialized handle / tenant / persona into the run's {@link WorldEscrow}
 *     (`ctx.publish`), so branches that need it park at zero turn penalty instead of failing or burning turns,
 *     and it can seed the run's shared {@link CodeMemo} (`ctx.memo`).
 *
 * Teardown: one AbortController linked to the caller's signal. A Lane A failure aborts Lane B (nothing to build
 * a world for); Lane B success settles the escrow, failure/abort fails it so parked waiters release at once.
 * `laneB` never rejects — its outcome is structured (`status`, `errorMessage`) and reported via `onEvent`.
 * Run teardown (`registerRunDisposer`) aborts any still-running lanes for that run.
 */
import { registerRunDisposer } from '../run-disposers.ts'
import { getOrCreateCodeMemo, HUNTER_LENS_DESCRIPTORS, type CodeMemo, type HunterLens, type HunterLensDescriptor } from './code-memo.ts'
import { getOrCreateWorldEscrow, type WorldEscrow, type WorldRequirement } from './world-escrow.ts'

export interface StartupTimingMetrics {
  /** Wall-clock ms Lane A took (null until it resolves). */
  readonly laneAMs: number | null
  /** Wall-clock ms Lane B took (null until it settles). */
  readonly laneBMs: number | null
  /** Ms from coordinator start until Flash may emit Turn 1 (Lane A ready; null until then). */
  readonly timeToFirstTurnReadyMs: number | null
  readonly laneAStepMs: { readonly reachability: number | null; readonly primaryAuth: number | null; readonly seedOps: number | null }
  readonly laneBStatus: LaneBStatus
}

export type LaneBStatus = 'running' | 'completed' | 'failed' | 'aborted'

export interface LaneAResult<R, P, S> {
  readonly reachability: R
  readonly primaryAuth: P
  readonly seedOps: S
  readonly metrics: StartupTimingMetrics
}

export interface LaneBOutcome<B> {
  readonly status: Exclude<LaneBStatus, 'running'>
  readonly value?: B
  readonly errorMessage?: string
  readonly laneBMs: number
}

export interface LaneBContext {
  readonly runId: string
  readonly signal: AbortSignal
  readonly escrow: WorldEscrow
  readonly memo: CodeMemo
  /** Readiness event: the requirement is materialized; releases every branch parked on it. */
  readonly publish: (requirement: WorldRequirement, value?: unknown) => void
}

export type StartupLaneEvent =
  | { readonly kind: 'startup.lane_a_ready'; readonly metrics: StartupTimingMetrics }
  | { readonly kind: 'startup.lane_a_failed'; readonly errorMessage: string; readonly metrics: StartupTimingMetrics }
  | { readonly kind: 'startup.lane_b_settled'; readonly status: Exclude<LaneBStatus, 'running'>; readonly errorMessage?: string; readonly metrics: StartupTimingMetrics }

export interface StartupLanesInput<R, P, S, B> {
  readonly runId: string
  readonly signal?: AbortSignal
  readonly laneA: {
    readonly reachability: (signal: AbortSignal) => Promise<R>
    readonly primaryAuth: (signal: AbortSignal, reachability: R) => Promise<P>
    readonly seedOps: (signal: AbortSignal, reachability: R) => Promise<S>
  }
  readonly laneB: (ctx: LaneBContext) => Promise<B>
  readonly onEvent?: (event: StartupLaneEvent) => void
  readonly now?: () => number
  /** Override the run-scoped escrow / memo (tests); defaults to the run registries. */
  readonly escrow?: WorldEscrow
  readonly memo?: CodeMemo
}

export interface StartupLanesHandle<R, P, S, B> {
  /** Resolves when Lane A is ready (Flash may emit Turn 1); rejects (and aborts Lane B) when Lane A fails. */
  readonly laneA: Promise<LaneAResult<R, P, S>>
  /** Settles when Lane B finishes; never rejects. */
  readonly laneB: Promise<LaneBOutcome<B>>
  readonly escrow: WorldEscrow
  readonly memo: CodeMemo
  /** The 2 orthogonal hunter lenses Turn-1 branches fan out over (sharing `memo`). */
  readonly hunterLenses: Readonly<Record<HunterLens, HunterLensDescriptor>>
  readonly signal: AbortSignal
  metrics(): StartupTimingMetrics
  abort(reason?: string): void
}

const activeControllers = new Map<string, Set<AbortController>>()

function errorMessageOf(err: unknown): string {
  return (err instanceof Error ? err.message || err.name : String(err)).slice(0, 400) // kovo-cap: render:error-message
}

function trackController(runId: string, controller: AbortController): () => void {
  const set = activeControllers.get(runId) ?? new Set<AbortController>()
  set.add(controller)
  activeControllers.set(runId, set)
  return () => {
    set.delete(controller)
    if (set.size === 0 && activeControllers.get(runId) === set) activeControllers.delete(runId)
  }
}

function emit(onEvent: StartupLanesInput<unknown, unknown, unknown, unknown>['onEvent'], event: StartupLaneEvent): void {
  if (!onEvent) return
  try {
    onEvent(event)
  } catch (err) {
    // A broken event sink must never fail startup; surface it on stderr instead of swallowing it.
    console.warn(`[startup-lanes] onEvent sink threw for ${event.kind}: ${errorMessageOf(err)}`)
  }
}

/** Start both lanes concurrently. Lane B is kicked off before Lane A is awaited. */
export function startStartupLanes<R, P, S, B>(input: StartupLanesInput<R, P, S, B>): StartupLanesHandle<R, P, S, B> {
  const runId = typeof input.runId === 'string' ? input.runId.trim() : ''
  if (!runId) throw new Error('startStartupLanes requires a non-empty runId.')
  const now = input.now ?? Date.now
  const escrow = input.escrow ?? getOrCreateWorldEscrow(runId)
  const memo = input.memo ?? getOrCreateCodeMemo(runId)
  const controller = new AbortController()
  const signal = controller.signal
  const onParentAbort = (): void => controller.abort(input.signal?.reason ?? 'startup_parent_aborted')
  if (input.signal?.aborted) onParentAbort()
  else input.signal?.addEventListener('abort', onParentAbort, { once: true })
  const untrack = trackController(runId, controller)

  const startedAt = now()
  const timing = { laneAMs: null as number | null, laneBMs: null as number | null, timeToFirstTurnReadyMs: null as number | null, reachability: null as number | null, primaryAuth: null as number | null, seedOps: null as number | null, laneBStatus: 'running' as LaneBStatus }
  const metrics = (): StartupTimingMetrics => ({
    laneAMs: timing.laneAMs,
    laneBMs: timing.laneBMs,
    timeToFirstTurnReadyMs: timing.timeToFirstTurnReadyMs,
    laneAStepMs: { reachability: timing.reachability, primaryAuth: timing.primaryAuth, seedOps: timing.seedOps },
    laneBStatus: timing.laneBStatus,
  })
  const timed = async <T>(step: 'reachability' | 'primaryAuth' | 'seedOps', run: () => Promise<T>): Promise<T> => {
    const t0 = now()
    const value = await run()
    timing[step] = now() - t0
    return value
  }

  const laneB = runLaneB({ runId, signal, escrow, memo, laneB: input.laneB, now, startedAt })
    .then(outcome => {
      timing.laneBMs = outcome.laneBMs
      timing.laneBStatus = outcome.status
      emit(input.onEvent, { kind: 'startup.lane_b_settled', status: outcome.status, ...(outcome.errorMessage ? { errorMessage: outcome.errorMessage } : {}), metrics: metrics() })
      return outcome
    })

  const laneA = (async (): Promise<LaneAResult<R, P, S>> => {
    const reachability = await timed('reachability', () => input.laneA.reachability(signal))
    signal.throwIfAborted()
    const [primaryAuth, seedOps] = await Promise.all([
      timed('primaryAuth', () => input.laneA.primaryAuth(signal, reachability)),
      timed('seedOps', () => input.laneA.seedOps(signal, reachability)),
    ])
    signal.throwIfAborted()
    timing.laneAMs = now() - startedAt
    timing.timeToFirstTurnReadyMs = timing.laneAMs
    emit(input.onEvent, { kind: 'startup.lane_a_ready', metrics: metrics() })
    return { reachability, primaryAuth, seedOps, metrics: metrics() }
  })().catch((err: unknown) => {
    controller.abort('startup_lane_a_failed')
    emit(input.onEvent, { kind: 'startup.lane_a_failed', errorMessage: errorMessageOf(err), metrics: metrics() })
    throw err
  })
  // Callers that only observe Lane B must not trip an unhandled rejection; `laneA` still rejects for awaiters.
  laneA.catch(() => undefined)

  void laneB.finally(() => {
    input.signal?.removeEventListener('abort', onParentAbort)
    untrack()
  })

  return { laneA, laneB, escrow, memo, hunterLenses: HUNTER_LENS_DESCRIPTORS, signal, metrics, abort: reason => controller.abort(reason ?? 'startup_aborted') }
}

async function runLaneB<B>(args: {
  readonly runId: string
  readonly signal: AbortSignal
  readonly escrow: WorldEscrow
  readonly memo: CodeMemo
  readonly laneB: (ctx: LaneBContext) => Promise<B>
  readonly now: () => number
  readonly startedAt: number
}): Promise<LaneBOutcome<B>> {
  const { runId, signal, escrow, memo, now, startedAt } = args
  const onAbort = (): void => escrow.fail('aborted')
  signal.addEventListener('abort', onAbort, { once: true })
  const ctx: LaneBContext = {
    runId,
    signal,
    escrow,
    memo,
    publish: (requirement, value) => {
      if (!signal.aborted) escrow.fulfill(requirement, value)
    },
  }
  try {
    signal.throwIfAborted()
    const value = await args.laneB(ctx)
    signal.throwIfAborted()
    escrow.settle()
    return { status: 'completed', value, laneBMs: now() - startedAt }
  } catch (err) {
    const aborted = signal.aborted
    escrow.fail(aborted ? 'aborted' : 'lane_b_failed')
    return { status: aborted ? 'aborted' : 'failed', errorMessage: errorMessageOf(err), laneBMs: now() - startedAt }
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

/** Abort every still-running startup coordinator for `runId` (run teardown). */
function abortStartupLanes(runId: string): void {
  const set = activeControllers.get(runId)
  if (!set) return
  activeControllers.delete(runId)
  for (const controller of set) controller.abort('run_disposed')
}

registerRunDisposer('engine.startup-lanes', abortStartupLanes)

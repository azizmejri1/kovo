/**
 * C27 W1: the async pre-swarm -> engine handoff channel.
 *
 * Agentic runs no longer freeze the `$0` pre-swarm Autorize stage into `deps.preSwarm` before the swarm launches: the
 * stage streams CONCURRENTLY with a `T=0` swarm (`startAsyncPreSwarmStream`). Unconfirmed dossiers ride the run's swarm
 * unit stream (`publishPreSwarmUnits` -> `SwarmCoordinator.admitStreamed`); THIS channel carries the two remaining
 * results: each kernel-confirmed outcome as it persists (so the live swarm fans out its Sibling-Sweep at once) and the
 * settled handoff (matrix-sweep summary + confirmed list) the engine merges into its run result.
 *
 * The channel is weakly attached to the run's `HostFactLog` (the per-run object that already flows seam -> engine deps),
 * so no run-keyed module state and no new engine deps field. A crashed stage never rejects unobserved: `settled` always
 * resolves to an outcome and the engine rethrows the failure once the swarm drains (same fail-closed semantics as the
 * former synchronous stage).
 */
import type { HostFactLog } from '../host-fact-log.ts'
import type { MatrixTenancyCorroborationOutcome } from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { Option7PreSwarmHandoff } from './option7-types.ts'
import { subscribePreSwarmUnits } from './swarm-unit-planning.ts'

export interface AsyncPreSwarmConfirmed {
  readonly outcome: MatrixTenancyCorroborationOutcome
  readonly findingId: string | null
}

export type AsyncPreSwarmOutcome =
  | { readonly ok: true; readonly handoff: Option7PreSwarmHandoff }
  | { readonly ok: false; readonly error: unknown }

type ConfirmedSink = (confirmed: AsyncPreSwarmConfirmed) => void

export class AsyncPreSwarmChannel {
  readonly startedAtMs: number
  private readonly backlog: AsyncPreSwarmConfirmed[] = []
  private sink: ConfirmedSink | null = null
  private outcome: Promise<AsyncPreSwarmOutcome> | null = null

  constructor(startedAtMs: number) {
    this.startedAtMs = startedAtMs
  }

  /** Bind the running stage; its rejection is captured as an outcome (never an unhandled rejection). */
  track(stage: Promise<Option7PreSwarmHandoff>): void {
    if (this.outcome) throw new Error('AsyncPreSwarmChannel already tracks a pre-swarm stage.')
    this.outcome = stage.then(
      (handoff): AsyncPreSwarmOutcome => ({ ok: true, handoff }),
      (error: unknown): AsyncPreSwarmOutcome => ({ ok: false, error }),
    )
  }

  /** Resolves once the tracked stage settles (immediately `null` when no stage was tracked). */
  settled(): Promise<AsyncPreSwarmOutcome | null> {
    return this.outcome ?? Promise.resolve(null)
  }

  /** A kernel-confirmed (already persisted) pre-swarm outcome; buffered until the engine subscribes. */
  confirm(confirmed: AsyncPreSwarmConfirmed): void {
    if (this.sink) this.sink(confirmed)
    else this.backlog.push(confirmed)
  }

  subscribeConfirmed(sink: ConfirmedSink): () => void {
    this.sink = sink
    for (const c of this.backlog.splice(0)) sink(c)
    return () => {
      if (this.sink === sink) this.sink = null
    }
  }
}

const channels = new WeakMap<HostFactLog, AsyncPreSwarmChannel>()

/** Attach a run's async pre-swarm channel to the run's fact log (the engine of that run settles it). */
export function attachAsyncPreSwarm(factLog: HostFactLog, channel: AsyncPreSwarmChannel): void {
  channels.set(factLog, channel)
}

export function asyncPreSwarmOf(factLog: HostFactLog): AsyncPreSwarmChannel | null {
  return channels.get(factLog) ?? null
}

export interface AsyncPreSwarmSettlement {
  readonly handoff: Option7PreSwarmHandoff | null
  /** Streamed units the drained swarm could no longer admit (published after it went idle). */
  readonly unadmittedUnits: number
}

/**
 * After the swarm drains: hold the run open until the concurrent stage settles (its exchanges close coverage with the
 * swarm's and the session closes only after it), count late units that missed the swarm, and emit
 * `swarm.pre_swarm_async_settled`. Rethrows a crashed stage.
 */
export async function settleAsyncPreSwarm(
  channel: AsyncPreSwarmChannel,
  runKey: object | null,
  onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
  now: () => number = Date.now,
): Promise<AsyncPreSwarmSettlement> {
  let unadmittedUnits = 0
  const unsubscribe = runKey
    ? subscribePreSwarmUnits(runKey, units => void (unadmittedUnits += units.length))
    : null
  const waitStartedAt = now()
  const outcome = await channel.settled()
  unsubscribe?.()
  const handoff = outcome?.ok ? outcome.handoff : null
  onEvent(
    'swarm.pre_swarm_async_settled',
    `Concurrent pre-swarm stage settled (${outcome === null ? 'untracked' : outcome.ok ? 'ok' : 'failed'}).`,
    {
      ok: outcome?.ok ?? false,
      tracked: outcome !== null,
      waitedAfterSwarmMs: Math.max(0, now() - waitStartedAt),
      elapsedMs: Math.max(0, now() - channel.startedAtMs),
      confirmed: handoff?.confirmed.length ?? 0,
      dossiers: handoff?.autorizeDossiers.length ?? 0,
      unadmittedUnits,
    },
  )
  if (outcome && !outcome.ok) throw outcome.error
  return { handoff, unadmittedUnits }
}

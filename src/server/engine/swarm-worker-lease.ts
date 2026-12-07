/**
 * C29 finite work-class turn lease enforcement for one swarm worker loop (split from `swarm-worker.ts`).
 *
 * The coordinator stamps every launched worker with its finite lease (`SwarmWorkerSpec.lease`); the loop asks
 * `beforeTurn()` ahead of each turn and feeds host-observed events back (`noteTurn`, `noteVerdict` from the per-unit
 * verify non-progress tracker). Yields, in `evaluateTurnLease` precedence:
 *
 *   - `non_confirming_verify_breaker` / `lease_exhausted` end the worker (`max_turns`, structured `leaseYield`);
 *   - `wind_down` (preemptible workers only: launched before the swarm wound down) grants ONE wrap-up turn carrying
 *     `HUNTER_WIND_DOWN_NOTICE` (verify observed anomalies, then complete), then ends the worker (`wind_down`).
 *
 * Every served turn still reaches the durable transcript (the loop emits it before the next `beforeTurn`), and every
 * yield emits `SWARM_WORKER_LEASE_YIELDED_EVENT`; never silent.
 */
import {
  advanceTurnLease,
  createTurnLeaseState,
  evaluateTurnLease,
  renderWorkClassLeaseLine,
  turnLeaseLimit,
  type TurnLeaseState,
  type TurnLeaseYieldReason,
  type WorkClassLease,
} from './swarm-turn-leases.ts'
import { HUNTER_WIND_DOWN_NOTICE } from './swarm-wind-down.ts'

export const SWARM_WORKER_LEASE_YIELDED_EVENT = 'swarm.worker.lease_yielded'
export const SWARM_WORKER_WIND_DOWN_WRAP_UP_EVENT = 'swarm.worker.wind_down_wrap_up'

export type WorkerLeaseTurnGate =
  | { readonly stop: false; readonly notice?: string }
  | {
      readonly stop: true
      readonly stopReason: 'max_turns' | 'wind_down'
      readonly leaseYield: TurnLeaseYieldReason
    }

export interface WorkerLeaseGate {
  beforeTurn(): WorkerLeaseTurnGate
  noteTurn(): void
  noteVerdict(confirmed: boolean): void
}

/** Kickoff line telling the worker its finite lease (omitted when the host brief already carries it). */
export function workerLeaseKickoffLine(lease: WorkClassLease | undefined, brief: string): string {
  if (!lease) return ''
  const line = renderWorkClassLeaseLine(lease)
  return brief.includes(line) ? '' : line
}

export function createWorkerLeaseGate(input: {
  readonly lease: WorkClassLease
  /** Run-elapsed fraction for the wind-down preemption (`null` = not preemptible / no run budget). */
  readonly windDownFraction: () => number | null
  readonly seam: (kind: string, detail: Readonly<Record<string, unknown>>) => void
}): WorkerLeaseGate {
  let state: TurnLeaseState = { ...createTurnLeaseState({}), lease: input.lease }
  let wrapUpGranted = false
  const detail = () => ({
    workClass: state.lease.workClass,
    turnsUsed: state.turnsUsed,
    turnLimit: turnLeaseLimit(state),
    renewed: state.renewed,
    consecutiveNonConfirmingVerify: state.consecutiveNonConfirmingVerify,
  })
  return {
    beforeTurn() {
      const fraction = input.windDownFraction()
      const verdict = evaluateTurnLease(
        state,
        fraction === null ? {} : { runElapsedFraction: fraction },
      )
      if (verdict.action === 'continue') return { stop: false }
      const leaseYield = verdict.reason!
      if (leaseYield === 'wind_down' && !wrapUpGranted) {
        wrapUpGranted = true
        input.seam(SWARM_WORKER_WIND_DOWN_WRAP_UP_EVENT, detail())
        return { stop: false, notice: HUNTER_WIND_DOWN_NOTICE }
      }
      input.seam(SWARM_WORKER_LEASE_YIELDED_EVENT, { reason: leaseYield, ...detail() })
      return {
        stop: true,
        stopReason: leaseYield === 'wind_down' ? 'wind_down' : 'max_turns',
        leaseYield,
      }
    },
    noteTurn() {
      state = advanceTurnLease(state, { kind: 'turn' })
    },
    noteVerdict(confirmed) {
      state = advanceTurnLease(state, { kind: 'verify', confirmed })
    },
  }
}

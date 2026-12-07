/**
 * C29 W0A universal finite work-class turn leases (replace the CRUD-only unit turn cap and the open-ended hunter lease).
 * Every claimed unit resolves ONE finite lease from its work class (`SWARM_WORK_CLASS_LEASES`):
 *
 *   - one progress-gated `+progressRenewalTurns` renewal, granted on the first kernel confirmation or novel cross-actor
 *     anomaly (never a second time);
 *   - a unit-wide circuit breaker after `maxConsecutiveNonConfirmingVerify` non-confirming verdicts in a row;
 *   - the active-hunter wind-down preemption signal once the run window reaches `SWARM_HUNTER_WIND_DOWN_RUN_FRACTION`.
 *
 * Pure state transitions over host-observed events (never a model claim). Never silent: each yield is counted on
 * `swarm.scheduler.lease_yielded` when a seam trace is supplied.
 */
import {
  SWARM_FAIR_SCHEDULING_BUDGETS,
  SWARM_HUNTER_WIND_DOWN_RUN_FRACTION,
  SWARM_WORK_CLASS_LEASES,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import type { SeamTrace } from '../core/ports/run-graph.ts'
import { SWARM_PROTOCOL_UNIT_PREFIX } from './swarm-blackboard.ts'
import { swarmLaneOf } from './swarm-lane-scheduler.ts'

export type SwarmWorkClass =
  | 'hypHighSpt'
  | 'hyp'
  | 'bp'
  | 'scout'
  | 'autorize'
  | 'proto'
  | 'rest'
  | 'siblingSweep'

/** Structural view of a claimed unit / worker (`SwarmWorkUnit` + `SwarmWorkerRole`). */
export interface LeaseUnit {
  readonly module?: string
  readonly role?: 'scout' | 'hunter' | 'sibling_sweep'
  readonly structuralPriorityTier?: number
}

export interface WorkClassLease {
  readonly workClass: SwarmWorkClass
  readonly baseTurns: number
  readonly renewalTurns: number
  /** `baseTurns + renewalTurns`: the finite ceiling even after the single renewal. */
  readonly maxTurns: number
  readonly maxConsecutiveNonConfirmingVerify: number
}

/** Work class of a unit: worker role first, then lane (crawled-space `hyp/*` at the high-priority SPT floor split). */
export function swarmWorkClassOf(unit: LeaseUnit): SwarmWorkClass {
  if (unit.role === 'scout') return 'scout'
  if (unit.role === 'sibling_sweep') return 'siblingSweep'
  const module = unit.module ?? ''
  const lane = swarmLaneOf(module)
  if (lane === 'hyp') {
    const spt = unit.structuralPriorityTier ?? 0
    return spt >= SWARM_FAIR_SCHEDULING_BUDGETS.highPriorityHypMinSpt ? 'hypHighSpt' : 'hyp'
  }
  if (lane !== 'sweep') return lane
  return module.startsWith(SWARM_PROTOCOL_UNIT_PREFIX) ? 'proto' : 'rest'
}

/** Finite lease of one unit (see `SWARM_WORK_CLASS_LEASES`). Pure. */
export function resolveWorkClassLease(unit: LeaseUnit): WorkClassLease {
  const b = SWARM_WORK_CLASS_LEASES
  const workClass = swarmWorkClassOf(unit)
  const baseTurns = b[workClass]
  return {
    workClass,
    baseTurns,
    renewalTurns: b.progressRenewalTurns,
    maxTurns: baseTurns + b.progressRenewalTurns,
    maxConsecutiveNonConfirmingVerify: b.maxConsecutiveNonConfirmingVerify,
  }
}

/** One brief line telling the hunter its finite lease (rendered into host-authored unit briefs). */
export const renderWorkClassLeaseLine = (lease: WorkClassLease): string =>
  `Turn lease: ${lease.baseTurns} turns (${lease.workClass}); +${lease.renewalTurns} once on a kernel confirmation or ` +
  `novel cross-actor anomaly; ${lease.maxConsecutiveNonConfirmingVerify} non-confirming verify_finding verdicts in a ` +
  'row end the unit.'

export interface TurnLeaseState {
  readonly lease: WorkClassLease
  readonly turnsUsed: number
  readonly renewed: boolean
  readonly consecutiveNonConfirmingVerify: number
}

export type TurnLeaseEvent =
  | { readonly kind: 'turn' }
  | { readonly kind: 'verify'; readonly confirmed: boolean }
  | { readonly kind: 'cross_actor_anomaly'; readonly novel: boolean }

export type TurnLeaseYieldReason = 'lease_exhausted' | 'non_confirming_verify_breaker' | 'wind_down'

export interface TurnLeaseDecision {
  readonly action: 'continue' | 'yield'
  readonly reason: TurnLeaseYieldReason | null
  readonly turnsRemaining: number
}

export const createTurnLeaseState = (unit: LeaseUnit): TurnLeaseState => ({
  lease: resolveWorkClassLease(unit),
  turnsUsed: 0,
  renewed: false,
  consecutiveNonConfirmingVerify: 0,
})

/** Current turn limit: base lease, plus the single renewal once granted. */
export const turnLeaseLimit = (s: TurnLeaseState): number =>
  s.lease.baseTurns + (s.renewed ? s.lease.renewalTurns : 0)

/** Apply one host-observed event. Progress (confirmation / novel anomaly) grants the renewal at most once. Pure. */
export function advanceTurnLease(state: TurnLeaseState, event: TurnLeaseEvent): TurnLeaseState {
  switch (event.kind) {
    case 'turn':
      return { ...state, turnsUsed: state.turnsUsed + 1 }
    case 'verify':
      return event.confirmed
        ? { ...state, renewed: true, consecutiveNonConfirmingVerify: 0 }
        : { ...state, consecutiveNonConfirmingVerify: state.consecutiveNonConfirmingVerify + 1 }
    case 'cross_actor_anomaly':
      return event.novel ? { ...state, renewed: true } : state
  }
}

/**
 * Continue or yield. Breaker first (a unit burning verdicts without confirmation), then the finite lease, then the
 * run-level wind-down preemption (`runElapsedFraction >= SWARM_HUNTER_WIND_DOWN_RUN_FRACTION`).
 */
export function evaluateTurnLease(
  state: TurnLeaseState,
  ctx: { readonly runElapsedFraction?: number } = {},
  trace?: Pick<SeamTrace, 'count'>,
): TurnLeaseDecision {
  const turnsRemaining = Math.max(0, turnLeaseLimit(state) - state.turnsUsed)
  const fraction = ctx.runElapsedFraction ?? 0
  const reason: TurnLeaseYieldReason | null =
    state.consecutiveNonConfirmingVerify >= state.lease.maxConsecutiveNonConfirmingVerify
      ? 'non_confirming_verify_breaker'
      : turnsRemaining === 0
        ? 'lease_exhausted'
        : Number.isFinite(fraction) && fraction >= SWARM_HUNTER_WIND_DOWN_RUN_FRACTION
          ? 'wind_down'
          : null
  if (reason === null) return { action: 'continue', reason, turnsRemaining }
  trace?.count('swarm.scheduler.lease_yielded')
  return { action: 'yield', reason, turnsRemaining }
}

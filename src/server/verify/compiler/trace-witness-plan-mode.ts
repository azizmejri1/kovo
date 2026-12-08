/**
 * Plan-time witness replay mode + factory-seed fallback gate (pure, zero transport). `planTrace` builds every plan
 * through `composeTracePlan`, so planner and replayer share ONE authoritative mode decision resolved before the frozen
 * plan arm is constructed (no post-construction re-resolution; the replayer never flips `plan.mode`):
 *   - a Next.js Server Action terminal whose recorded Flight response echoes a victim seed (or a factory seed's own
 *     target id) is a read-semantics action and replays in `read` mode, so the untouched `tenancy_canary` kernel
 *     settles on the leaked victim canary without a before/after deletion pair;
 *   - otherwise destructive state-deletion is resolved by `resolveWitnessReplayMode` (cross-tenant, non-RBAC,
 *     non-Mode-3 mutating terminal with no free-text writable body slot replays as `delete`).
 * Also the `!seedBound` factory-seed fallback gate and `rbac_setup_free` target-id alignment.
 */
import { baselineIdKeyKind, isValidBaselineId } from '../inline/live-tenancy-baseline-helpers.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { AuxCredPlan } from './trace-witness-cred-mints.ts'
import type { FactorySeedPlan } from './trace-witness-factory-seed.ts'
import { extractFlightAwareJsonLeaves } from './trace-witness-modes.ts'
import type { ReplayTraceInput } from './trace-witness-plan.ts'
import type {
  TracePlan,
  TracePlanArm,
  TracePlanDraft,
  TracePlanWitnessMode,
  TraceReplayMode,
  TraceStep,
} from './trace-witness-plan-types.ts'
import { assertNever } from '../../run-status.ts'
import { resolveWitnessReplayMode } from './trace-witness-rsc-anchor.ts'
import { isOkReadbackStep, nextActionReadEchoedSeeds } from './trace-witness-seed-slots.ts'
import { sameTenant } from './trace-witness-priv-persona.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

type ModeInput = Pick<ReplayTraceInput, 'personas' | 'oracle'>
/** Mode-relevant view of a plan arm before (or after) composition: `mode` is the recorded terminal's base mode. */
interface ReplayModeView {
  readonly mode: TraceReplayMode
  readonly witnessMode: TracePlanWitnessMode
  readonly terminal: TraceStep
  readonly seedSlots: ReadonlyMap<TraceStep, readonly string[]>
  readonly victimPersona: string
  readonly factorySeed?: FactorySeedPlan | undefined
}

const tenantKey = (input: ModeInput, persona: string | null): string =>
  (input.personas.get(persona ?? '')?.tenantRef ?? '').trim().toLowerCase()

function plansNextActionRead(plan: ReplayModeView): boolean {
  const { mode, witnessMode } = plan
  if (mode !== 'write' || witnessMode === 'secondary_fk_write' || witnessMode === 'rbac_setup_free')
    return false
  if (nextActionReadEchoedSeeds(plan.terminal, plan.seedSlots).size > 0) return true
  // A factory-seeded plan carries no recorded seed slots: a read-shaped Flight terminal echoing its own recorded target
  // id (`getX(id)` returning the entity) is the same read-semantics Server Action.
  const { factorySeed: seed, terminal: t } = plan
  if (!seed || t.tpl.decoded.transport !== 'next-action' || !isOkReadbackStep(t)) return false
  const leaves = extractFlightAwareJsonLeaves(t.fact.rawResponseBody, t.fact.responseHeaders).leaves
  return [...leaves.values()].includes(seed.targetValue)
}

/** The authoritative replay mode of a plan arm (see module doc). */
export function resolvePlannedReplayMode(plan: ReplayModeView, input: ModeInput): TraceReplayMode {
  if (plansNextActionRead(plan)) return 'read'
  const victimT = tenantKey(input, plan.victimPersona)
  const sameTenant = victimT !== '' && victimT === tenantKey(input, plan.terminal.persona)
  return resolveWitnessReplayMode(plan, plan.terminal, {
    ...(input.oracle ? { oracle: input.oracle } : {}),
    sameTenant,
  })
}

function armModeInvariant<M extends TraceReplayMode>(
  arm: TracePlanArm,
  base: TraceReplayMode,
  want: M,
): M {
  if (base === want) return want
  throw new Error(
    `${arm.witnessMode} witness plan requires a ${want}-mode terminal (recorded mode: ${base})`,
  )
}

/**
 * Compose the frozen `TracePlan` arm with its replay mode resolved ONCE, before construction. `baseMode` is the recorded
 * terminal's mode; Mode 2 is read-only and Mode 3 write-only by construction (`planAuthzWitnessMode`), and a violated
 * invariant throws instead of building an impossible arm.
 */
export function composeTracePlan(
  draft: TracePlanDraft,
  arm: TracePlanArm,
  aux: AuxCredPlan,
  baseMode: TraceReplayMode,
  input: ModeInput,
): TracePlan {
  const core = { ...draft, auxCredMints: aux.auxCredMints, stepCredBindings: aux.stepCredBindings }
  const view = { ...draft, mode: baseMode, witnessMode: arm.witnessMode }
  switch (arm.witnessMode) {
    case 'victim_seed': {
      const mode = resolvePlannedReplayMode(view, input)
      return Object.freeze({ ...core, witnessMode: arm.witnessMode, mode, anchor: arm.anchor })
    }
    case 'factory_seed': {
      const mode = resolvePlannedReplayMode({ ...view, factorySeed: arm.factorySeed }, input)
      return Object.freeze({
        ...core,
        witnessMode: arm.witnessMode,
        mode,
        factorySeed: arm.factorySeed,
      })
    }
    case 'baseline_read': {
      const mode = armModeInvariant(arm, baseMode, 'read')
      return Object.freeze({
        ...core,
        witnessMode: arm.witnessMode,
        mode,
        baselineRead: arm.baselineRead,
      })
    }
    case 'secondary_fk_write': {
      const mode = armModeInvariant(arm, baseMode, 'write')
      return Object.freeze({
        ...core,
        witnessMode: arm.witnessMode,
        mode,
        secondaryFk: arm.secondaryFk,
      })
    }
    case 'rbac_setup_free': {
      const mode = resolvePlannedReplayMode(view, input)
      return Object.freeze({ ...core, witnessMode: arm.witnessMode, mode })
    }
    default:
      return assertNever(arm, 'Unhandled trace plan witness mode')
  }
}

/**
 * Factory-seed fallback gate: the run entity factory mints a fresh victim entity whenever no recorded victim setup
 * binds the terminal (`!seedBound`) — not only when no victim persona exists — so an unbound recorded victim write
 * that fails Mode 2/3 planning (`no_victim_setup`, `secondary_fk_unplannable`, an unsettled seed miss) still plans.
 */
export function factorySeedFallbackApplies(
  input: Pick<ReplayTraceInput, 'entityFactory'>,
  seedBound: boolean,
): boolean {
  return Boolean(input.entityFactory) && !seedBound
}

/**
 * `rbac_setup_free` target entity ids: the values the terminal addresses its same-tenant target by — path / query
 * scalars plus id-keyed body slots, the same lookup-key rule `trace-witness-rbac-marker.ts` applies when it refuses to
 * salt a privileged control's lookup keys (`isLookupKeySlot`; imported there, not here: rbac-marker -> round-io ->
 * plan is a runtime cycle) — kept only when they are valid opaque entity ids. Bound onto the readback selection so an
 * inherited readback is re-aligned onto the SAME entity the privileged control and attacker probe mutate.
 */
export function rbacSetupFreeTargetIds(terminal: Pick<TraceStep, 'tpl'>): string[] {
  const values = terminal.tpl.tree.leaves
    .filter(
      l =>
        l.location === 'path' ||
        l.location === 'query' ||
        (l.location === 'body' && baselineIdKeyKind(slotPropertyKey(l.path)) !== null),
    )
    .map(l => l.value)
  return [...new Set(values)].filter(isValidBaselineId)
}

/** Setup-free witness replay applies to the RBAC oracle (or an oracle-less trace). */
export const allowsSetupFree = (oracle: string | undefined): boolean =>
  oracle === undefined || oracle === 'intra_tenant_rbac_bfla'

/** A non-REST, non-RBAC terminal keeps its mutation canary on the anonymous control arm. */
export function anonKeepsMutation(
  input: ReplayTraceInput,
  terminal: TraceStep,
  victim: string,
): boolean {
  if (terminal.tpl.decoded.transport === 'rest') return false
  const rbac = input.oracle
    ? input.oracle === 'intra_tenant_rbac_bfla'
    : sameTenant(input, victim, terminal.persona)
  return !rbac
}

/** A same-tenant privileged RBAC mutation that succeeded on the wire needs no recorded victim setup. */
export function isSetupFreeAdminMutation(
  input: ReplayTraceInput,
  terminal: TraceStep,
  privilegedPersona: string,
): boolean {
  if (input.oracle !== 'intra_tenant_rbac_bfla' || terminal.tpl.decoded.isReadOperation)
    return false
  if (!sameTenant(input, privilegedPersona, terminal.persona)) return false
  const { status, responseHeaders: headers, rawResponseBody: body } = terminal.fact
  if (status === null || status < 200 || status >= 300) return false
  return (
    decodeProtocolResponse(terminal.tpl.decoded, {
      status,
      headers,
      ...(body !== null ? { body } : {}),
    }).outcome === 'ok'
  )
}

/**
 * Plan-time witness replay mode + factory-seed fallback gate (pure, zero transport). `planTrace` builds every plan
 * through `withResolvedReplayMode`, so planner and replayer share ONE authoritative mode decision (the replayer never
 * flips `plan.mode` after planning):
 *   - a Next.js Server Action terminal whose recorded Flight response echoes a victim seed (or a factory seed's own
 *     target id) is a read-semantics action and replays in `read` mode, so the untouched `tenancy_canary` kernel
 *     settles on the leaked victim canary without a before/after deletion pair;
 *   - otherwise destructive state-deletion is resolved by `resolveWitnessReplayMode` (cross-tenant, non-RBAC,
 *     non-Mode-3 mutating terminal with no free-text writable body slot replays as `delete`).
 * Also the `!seedBound` factory-seed fallback gate and `rbac_setup_free` target-id alignment.
 */
import { baselineIdKeyKind, isValidBaselineId } from '../inline/live-tenancy-baseline-helpers.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import { extractFlightAwareJsonLeaves } from './trace-witness-modes.ts'
import type {
  ReplayTraceInput,
  TracePlan,
  TraceReplayMode,
  TraceStep,
} from './trace-witness-plan.ts'
import { resolveWitnessReplayMode } from './trace-witness-rsc-anchor.ts'
import { isOkReadbackStep, nextActionReadEchoedSeeds } from './trace-witness-seed-slots.ts'
import { sameTenant } from './trace-witness-priv-persona.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

type ModeInput = Pick<ReplayTraceInput, 'personas' | 'oracle'>
type ModePlan = Pick<
  TracePlan,
  | 'mode'
  | 'secondaryFk'
  | 'witnessMode'
  | 'terminal'
  | 'seedSlots'
  | 'factorySeed'
  | 'victimPersona'
>

const tenantKey = (input: ModeInput, persona: string | null): string =>
  (input.personas.get(persona ?? '')?.tenantRef ?? '').trim().toLowerCase()

function plansNextActionRead(plan: ModePlan): boolean {
  if (plan.mode !== 'write' || plan.secondaryFk || plan.witnessMode === 'rbac_setup_free')
    return false
  if (nextActionReadEchoedSeeds(plan.terminal, plan.seedSlots).size > 0) return true
  // A factory-seeded plan carries no recorded seed slots: a read-shaped Flight terminal echoing its own recorded target
  // id (`getX(id)` returning the entity) is the same read-semantics Server Action.
  const { factorySeed: seed, terminal: t } = plan
  if (!seed || t.tpl.decoded.transport !== 'next-action' || !isOkReadbackStep(t)) return false
  const leaves = extractFlightAwareJsonLeaves(t.fact.rawResponseBody, t.fact.responseHeaders).leaves
  return [...leaves.values()].includes(seed.targetValue)
}

/** The authoritative replay mode of a fully built plan (see module doc). */
export function resolvePlannedReplayMode(plan: ModePlan, input: ModeInput): TraceReplayMode {
  if (plansNextActionRead(plan)) return 'read'
  const victimT = tenantKey(input, plan.victimPersona)
  const sameTenant = victimT !== '' && victimT === tenantKey(input, plan.terminal.persona)
  return resolveWitnessReplayMode(plan, plan.terminal, {
    ...(input.oracle ? { oracle: input.oracle } : {}),
    sameTenant,
  })
}

/** `plan` with its replay mode resolved at plan time (identity when already authoritative). */
export function withResolvedReplayMode<P extends ModePlan>(plan: P, input: ModeInput): P {
  const mode = resolvePlannedReplayMode(plan, input)
  return mode === plan.mode ? plan : { ...plan, mode }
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

/**
 * Privileged-control persona selection with an intra-tenant role-rank guard (witness replay, RBAC).
 *
 * The privileged control replays the terminal operation as a same-tenant persona that must be ALLOWED to run it. When
 * the agent cites the higher-ranked persona's exchange as the terminal (probe) and the lower-ranked persona's exchange
 * before it, the cited "witness" is the lower-ranked persona: replaying the control as that persona is correctly
 * denied and every round fails with `privileged_control_rejected` on exactly the operations that ARE role-gated.
 *
 * Rule (only when both vault privileges map to a known rank via the kernel's `intraTenantRoleRank`, read-only import):
 * a candidate (latest same-op same-tenant witness, then the run's `privilegedPersona`) must strictly outrank the
 * terminal persona. Unknown ranks keep the previous selection unchanged. When no candidate qualifies and a known-rank
 * witness does not outrank the terminal, planning fails closed BEFORE any network call with an actionable detail.
 */
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import type { ReplayTraceInput, TraceStep } from './trace-witness-plan.ts'

export const tenantOf = (input: ReplayTraceInput, persona: string): string =>
  input.personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''

export const sameTenant = (input: ReplayTraceInput, a: string, b: string): boolean =>
  tenantOf(input, a) !== '' && tenantOf(input, a) === tenantOf(input, b)

/** The rank guard applies where setup-free RBAC planning applies (explicit RBAC oracle or the unset default). */
const rankGuarded = (oracle: string | undefined): boolean =>
  oracle === undefined || oracle === 'intra_tenant_rbac_bfla'

const rankOf = (input: ReplayTraceInput, persona: string): number =>
  intraTenantRoleRank(input.personas.get(persona)?.privilege ?? null)

export interface PrivilegedPersonaPick {
  /** Persona replaying the round's `privileged_control` (null: no eligible persona). */
  readonly persona: string | null
  /** Fail-closed detail when the cited witness does not outrank the terminal persona (inverted citation). */
  readonly inverted: string | null
}

export function selectPrivilegedPersona(
  input: ReplayTraceInput,
  terminal: TraceStep,
  witnesses: readonly TraceStep[],
): PrivilegedPersonaPick {
  const witness = witnesses.at(-1)?.persona ?? null
  const fallback =
    input.privilegedPersona && input.privilegedPersona !== terminal.persona
      ? input.privilegedPersona
      : null
  if (!rankGuarded(input.oracle)) return { persona: witness ?? fallback, inverted: null }
  const termRank = rankOf(input, terminal.persona)
  // Only a same-tenant known-rank candidate can be proven not to outrank the terminal; anything else keeps legacy order.
  const outranks = (p: string): boolean => {
    const r = rankOf(input, p)
    return termRank < 0 || r < 0 || !sameTenant(input, p, terminal.persona) || r > termRank
  }
  const persona = [witness, fallback].find(p => p !== null && outranks(p)) ?? null
  if (persona !== null || witness === null) return { persona, inverted: null }
  const inverted =
    `privileged control witness ${witness} (rank ${rankOf(input, witness)}) does not outrank terminal ` +
    `${terminal.persona} (rank ${termRank}) for ${terminal.tpl.operationKey}; cite the lower-ranked persona's ` +
    'exchange as the terminal probe and the higher-ranked persona as the earlier privileged witness'
  return { persona: null, inverted }
}

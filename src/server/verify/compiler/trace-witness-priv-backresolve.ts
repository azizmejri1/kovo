/**
 * Uncited privileged-witness back-resolve for setup-free RBAC planning (witness replay, `intra_tenant_rbac_bfla`).
 *
 * A worker often cites only the low-ranked persona's probe on a role-gated operation. With no cited same-op witness and
 * no eligible run `privilegedPersona` (missing, the terminal persona itself, or another tenant), the planner had no
 * privileged control and fell through to `preflight_no_victim_setup`. This module resolves one, fail-closed:
 *
 *   1. the latest UNCITED same-operation exchange recorded BEFORE the terminal whose status is 2xx AND whose protocol
 *      outcome decodes `ok`, by a persona in the terminal's tenant whose known role rank strictly exceeds the
 *      terminal persona's known rank;
 *   2. otherwise (explicit RBAC oracle only), the highest-ranked same-tenant persona of the run's persona topology
 *      whose known rank strictly exceeds the terminal's (ties broken by persona key, deterministic).
 *
 * Unknown ranks (either side), equal/lower ranks, and cross-tenant personas never qualify (`null`). The picked persona
 * only drives the live privileged control: a control the target rejects still vetoes the round
 * (`privileged_control_rejected`), so a wrong guess can never confirm a finding.
 */
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { ReplayTraceInput, TraceStep } from './trace-witness-plan.ts'

const tenantKey = (input: ReplayTraceInput, persona: string): string =>
  input.personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''

const rankOf = (input: ReplayTraceInput, persona: string): number =>
  intraTenantRoleRank(input.personas.get(persona)?.privilege ?? null)

/** 2xx status AND an `ok` protocol outcome (GraphQL / RPC error envelopes on 200 do not count). */
export function isProtocolOkStep(step: TraceStep): boolean {
  const { status, responseHeaders: headers, rawResponseBody: body } = step.fact
  if (status === null || status < 200 || status >= 300) return false
  const outcome = decodeProtocolResponse(step.tpl.decoded, {
    status,
    headers,
    ...(body !== null ? { body } : {}),
  }).outcome
  return outcome === 'ok'
}

/**
 * Same-tenant persona with a known rank strictly above the terminal persona's known rank, or `null` (fail closed).
 * `uncitedSameOp` lists uncited, same-operation, other-persona steps recorded before the terminal (seq order).
 */
export function backresolvePrivilegedPersona(
  input: ReplayTraceInput,
  terminal: TraceStep,
  uncitedSameOp: () => readonly TraceStep[],
): string | null {
  if (input.oracle !== undefined && input.oracle !== 'intra_tenant_rbac_bfla') return null
  const tenant = tenantKey(input, terminal.persona)
  const termRank = rankOf(input, terminal.persona)
  if (tenant === '' || termRank < 0) return null
  const qualifies = (persona: string): boolean =>
    persona !== terminal.persona &&
    tenantKey(input, persona) === tenant &&
    rankOf(input, persona) > termRank
  const recorded = uncitedSameOp()
    .filter(s => s.fact.seq < terminal.fact.seq && qualifies(s.persona) && isProtocolOkStep(s))
    .at(-1)
  if (recorded) return recorded.persona
  if (input.oracle !== 'intra_tenant_rbac_bfla') return null
  const topology = [...input.personas.keys()]
    .filter(qualifies)
    .sort((a, b) => rankOf(input, b) - rankOf(input, a) || (a < b ? -1 : a > b ? 1 : 0))
  return topology[0] ?? null
}

/**
 * Eligible non-privileged OOB entry-hop personas for `prove.oob` rejection diagnostics.
 *
 * Classification is delegated entirely to `persona-privilege.ts` (lowest-privilege-first ranking and the default
 * low-privilege predicate); anonymous handles use the shared `isAnonReplayPersona` label check, and runtime-derived
 * `cap:` handles are skipped. The named list is bounded by `OOB_PERSONA_HINT_BUDGETS.maxNamedHandles`; the overflow
 * count is returned as `omitted` so the rejection reason reports the truncation.
 */
import { isAnonReplayPersona } from '../../core/auth/replay-sentinel-header.ts'
import { OOB_PERSONA_HINT_BUDGETS } from '../../core/budgets/run-safety-budgets-nonauthz.ts'
import { isDefaultLowPrivPersona, rankPersonasLowestPrivFirst } from '../../persona-privilege.ts'

export interface OobPersonaMetadata {
  roleLabel?: string | null
  privilege?: string | null
  tenantRef?: string | null
}

export interface OobEligiblePersonas {
  handles: string[]
  omitted: number
}

/** Seeded personas a `prove.oob` injection may act as (lowest privilege first), capped with an overflow count. */
export function eligibleOobPersonaHandles(
  personas: ReadonlyMap<string, OobPersonaMetadata> | undefined,
): OobEligiblePersonas {
  if (!personas?.size) return { handles: [], omitted: 0 }
  const candidates = [...personas.entries()].filter(
    ([handle]) => !/^cap:/i.test(handle) && !isAnonReplayPersona(handle),
  )
  const eligible = rankPersonasLowestPrivFirst(candidates, ([handle, p]) => ({
    handle,
    roleLabel: p.roleLabel ?? null,
    privilege: p.privilege ?? null,
    tenantRef: p.tenantRef ?? null,
  }))
    .filter(r => isDefaultLowPrivPersona(r.cls))
    .map(r => r.item[0])
  const max = OOB_PERSONA_HINT_BUDGETS.maxNamedHandles
  return { handles: eligible.slice(0, max), omitted: Math.max(0, eligible.length - max) }
}

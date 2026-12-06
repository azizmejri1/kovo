/**
 * Actionable sub-cause detail for `attacker_step_invalid` witness-plan rejections (pure, zero transport).
 *
 * The planner's fail-closed checks are unchanged; this module only names the EXACT offending exchange and WHY it was
 * rejected (unrecorded, no authenticated persona, unapproved actor, recorded at/after the terminal, or sent by the
 * victim persona) so the investigator self-corrects on the next turn instead of re-citing the same step.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'

interface StepRef {
  readonly fact: Readonly<HostExchangeFact>
  readonly persona: string
}

const ANON = 'anon'

const approvedList = (personas: ReadonlyMap<string, ResolvedPersona>): string =>
  [...personas.keys()].join(', ') || '(none)'

/** Why cited attacker step `id` cannot be a pre-terminal approved-persona hop (resolution-stage sub-causes). */
export function attackerStepInvalidDetail(
  id: string,
  facts: readonly Readonly<HostExchangeFact>[],
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminal: StepRef,
): string {
  const t = terminal.fact.exchangeId
  const fact = facts.find(f => f.exchangeId === id)
  if (!fact)
    return `attacker step ${id} is not a recorded exchange in the host fact log; cite a hostExchangeId returned by http_send`
  const actor = typeof fact.actor === 'string' ? fact.actor.trim() : ''
  if (actor.length === 0 || actor === ANON)
    return (
      `attacker step ${id} has no authenticated persona (unauthenticated request); drop it from attackerSteps ` +
      `or re-send it via http_send as attacker persona ${terminal.persona}`
    )
  if (!personas.has(actor))
    return (
      `attacker step ${id} was sent by actor "${actor}", not an approved persona ` +
      `(approved: ${approvedList(personas)}); re-send it as attacker persona ${terminal.persona}`
    )
  if (fact.seq >= terminal.fact.seq)
    return (
      `attacker step ${id} was recorded at or after terminal ${t}; attackerSteps must precede the terminal ` +
      `(re-send the hop, then re-send the terminal, and cite both in order)`
    )
  return `attacker step ${id} is not an approved-persona exchange before terminal ${t}`
}

/** Which cited attacker hop(s) were sent by the victim persona (planning-stage sub-cause), or null when none. */
export function victimPersonaStepDetail(
  hops: readonly StepRef[],
  victim: string,
  terminal: StepRef,
): string | null {
  const bad = hops.filter(h => h.persona === victim).map(h => h.fact.exchangeId)
  if (bad.length === 0) return null
  const which = bad.length === 1 ? `attacker step ${bad[0]}` : `attacker steps ${bad.join(', ')}`
  return (
    `${which} belongs to victim persona ${victim}; victim exchanges are setup/readback, not attacker hops — ` +
    `drop it from attackerSteps or re-send it as attacker persona ${terminal.persona}`
  )
}

/**
 * Opaque-action victim back-setup resolution for witness replay planning (pure, zero transport).
 *
 * A Next.js Server Action terminal shares one page route with every other action on that page and its action id is
 * opaque, so neither the REST same-path upsert nor a response-minted id always binds the victim write that the
 * attacker's action targeted. This resolver binds an uncited cross-tenant victim action write structurally:
 *   - same origin, same opaque-action transport, 2xx, on the same page-route shape as the terminal;
 *   - one of the terminal's action-BODY argument ids (never the caller's own page-path `:id` segment, never an
 *     attacker-owned value or a tenant ref) is also an action-body argument id of that victim write.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { isOpaqueActionTransport } from '../inline/live-tenancy-opaque-readback.ts'
import { isEntityRefSlotValue } from './trace-witness-modes.ts'
import type { TraceStep } from './trace-witness-plan.ts'
import { isPatchableLeaf } from './trace-witness-seed-slots.ts'
import { samePathShape } from './trace-witness-target-alignment.ts'

const tenantOf = (personas: ReadonlyMap<string, ResolvedPersona>, persona: string): string =>
  personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''

const NONE: ReadonlySet<string> = new Set()
const isOpaqueAction = (s: TraceStep): boolean => isOpaqueActionTransport(s.tpl.decoded.transport)
const isOk = (s: TraceStep): boolean =>
  s.fact.status !== null && s.fact.status >= 200 && s.fact.status < 300

/** Entity-ref values in `s`'s path segments (the page route's own `:id`s). */
function pathIds(s: TraceStep): Set<string> {
  const out = new Set<string>()
  for (const l of s.tpl.tree.leaves)
    if (l.location === 'path' && isEntityRefSlotValue(l)) out.add(String(l.value))
  return out
}

/** Entity-ref values among `s`'s patchable action-body arguments, excluding `excluded`. */
function bodyArgIds(s: TraceStep, excluded: ReadonlySet<string>): Set<string> {
  const out = new Set<string>()
  for (const l of s.tpl.tree.leaves) {
    if (l.location !== 'body' || !isPatchableLeaf(l) || !isEntityRefSlotValue(l)) continue
    const v = String(l.value)
    if (!excluded.has(v) && !excluded.has(v.toLowerCase())) out.add(v)
  }
  return out
}

/**
 * Latest uncited cross-tenant victim opaque-action write (from `earlierLatestFirst`, preferred order first) on the
 * terminal's page-route shape whose action-body argument ids share one with the terminal's; `null` otherwise.
 */
export function opaqueActionVictimWrite(args: {
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminal: TraceStep
  readonly earlierLatestFirst: readonly TraceStep[]
  readonly attackerOwned: () => ReadonlySet<string>
}): TraceStep | null {
  const { personas, terminal } = args
  if (!isOpaqueAction(terminal)) return null
  const attackerTenant = tenantOf(personas, terminal.persona)
  if (attackerTenant === '') return null
  const tenants = [...personas.values()].map(p => p.tenantRef?.trim().toLowerCase() ?? '')
  const excluded = new Set([
    ...pathIds(terminal),
    ...args.attackerOwned(),
    ...tenants.filter(Boolean),
  ])
  const wanted = bodyArgIds(terminal, excluded)
  if (wanted.size === 0) return null
  for (const s of args.earlierLatestFirst) {
    const victimTenant = tenantOf(personas, s.persona)
    if (victimTenant === '' || victimTenant === attackerTenant) continue
    if (s.fact.origin !== terminal.fact.origin || !isOpaqueAction(s) || !isOk(s)) continue
    if (!samePathShape(s.tpl, terminal.tpl)) continue
    const victimArgs = bodyArgIds(s, NONE)
    if ([...wanted].some(v => victimArgs.has(v))) return s
  }
  return null
}

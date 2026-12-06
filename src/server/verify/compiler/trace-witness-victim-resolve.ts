/**
 * Same-path victim upsert back-resolution for witness replay planning. A client-named upsert (`PUT /spaces/S/pages/P`)
 * carries its identifiers in the REQUEST, so the response-minted back-resolution never binds it to the attacker's read
 * of the same resource. This resolver accepts such an uncited victim write only under strict structural evidence:
 * cross-tenant personas, same origin, REST on both sides, a 2xx `PUT`/`PATCH`/`POST` on EXACTLY the terminal's path,
 * a read terminal, and a terminal response that returns a victim-authored body string the attacker never sent. The
 * replayer then re-runs that write with a fresh canary per round and the untouched kernel decides.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { TraceStep } from './trace-witness-plan.ts'
import { stringBodyLeaves } from './trace-witness-seed-slots.ts'

const UPSERT_METHODS: ReadonlySet<string> = new Set(['PUT', 'PATCH', 'POST'])
// Shorter body strings (enums, flags) echo by coincidence.
const MIN_ECHO_CHARS = 6

const tenantOf = (personas: ReadonlyMap<string, ResolvedPersona>, persona: string): string =>
  personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''

/** Path without query string or trailing slash (the root path stays `/`). */
const barePath = (pathAndQuery: string): string => {
  const path = pathAndQuery.split('?')[0] ?? ''
  return path.length > 1 ? path.replace(/\/+$/, '') : path
}

const isRest = (s: TraceStep): boolean => s.tpl.decoded.transport === 'rest'

/**
 * Latest uncited victim write (from `earlierLatestFirst`, newest first) that upserted the very resource the attacker's
 * read terminal returned; `null` when no write meets every structural condition.
 */
export function samePathVictimWrite(
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminal: TraceStep,
  earlierLatestFirst: readonly TraceStep[],
): TraceStep | null {
  if (!terminal.tpl.decoded.isReadOperation || !isRest(terminal)) return null
  const attackerTenant = tenantOf(personas, terminal.persona)
  if (attackerTenant === '') return null
  const path = barePath(terminal.fact.pathAndQuery)
  const attackerSent = `${terminal.fact.pathAndQuery}\n${terminal.fact.rawRequestBody ?? ''}`
  const returned = terminal.fact.rawResponseBody ?? ''
  if (returned.length === 0) return null
  for (const s of earlierLatestFirst) {
    const victimTenant = tenantOf(personas, s.persona)
    if (victimTenant === '' || victimTenant === attackerTenant) continue
    if (s.fact.origin !== terminal.fact.origin || !isRest(s)) continue
    if (!UPSERT_METHODS.has(s.fact.method.toUpperCase())) continue
    const status = s.fact.status ?? 0
    if (status < 200 || status >= 300) continue
    if (barePath(s.fact.pathAndQuery) !== path) continue
    const leaked = stringBodyLeaves(s.tpl).some(l => {
      const v = String(l.value)
      return v.length >= MIN_ECHO_CHARS && !attackerSent.includes(v) && returned.includes(v)
    })
    if (leaked) return s
  }
  return null
}

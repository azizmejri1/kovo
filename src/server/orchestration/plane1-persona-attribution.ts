/**
 * Plane-1 actor attribution: project an `AutorizeAnomaly`'s host-attested actor identity onto the persona map the
 * shared adjudicator stamps `actorTenant` / `actorRole` from (`buildFactLogFromRecordedExchanges`).
 *
 * The `$0` autorize replay resolves each arm's `{ tenant, role }` through the run's `PersonaObjectLedger` (registered
 * principal metadata) and records it on the anomaly (`attackerTenant` / `attackerRole` / `victimTenant`). Operator
 * personas configured without an explicit `tenantRef` / `privilege` would otherwise reach the kernel unattributed
 * (`invalid_actor_attribution`), so the replay's verdict and the kernel's evidence would disagree on who acted.
 *
 * Fill-only: operator-declared `tenantRef` / `privilege` always win; anonymous / unresolved identities are never
 * projected; the input map is never mutated (a per-anomaly copy is returned).
 */
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import { personaPrivileges, type PersonaPrivilege } from '../../domain.ts'
import type { AutorizeAnomaly } from '../engine/autorize-diff.ts'

const UNATTRIBUTED_TENANTS: ReadonlySet<string> = new Set(['', 'public', 'unresolved'])

function asPrivilege(raw: string | null | undefined): PersonaPrivilege | null {
  const v = (raw ?? '').trim().toLowerCase()
  return (personaPrivileges as readonly string[]).includes(v) ? (v as PersonaPrivilege) : null
}

function attributed(
  rec: ResolvedPersona,
  tenant: string,
  replayRole: string | null,
): ResolvedPersona | null {
  const t = tenant.trim().toLowerCase()
  const fillTenant = !rec.tenantRef && !UNATTRIBUTED_TENANTS.has(t)
  // Operator-declared role label first, then the replay's attested role for that arm.
  const privilege = rec.privilege ? null : (asPrivilege(rec.roleLabel) ?? asPrivilege(replayRole))
  if (!fillTenant && !privilege) return null
  return {
    ...rec,
    ...(fillTenant ? { tenantRef: t } : {}),
    ...(privilege ? { privilege } : {}),
  }
}

/** Per-anomaly persona map with the replay-attested attacker / owner attribution filled into unattributed personas. */
export function attributePlane1Personas(
  personas: ReadonlyMap<string, ResolvedPersona>,
  anomaly: AutorizeAnomaly,
): ReadonlyMap<string, ResolvedPersona> {
  const arms: readonly (readonly [string, string, string | null])[] = [
    [anomaly.attackerPersona, anomaly.attackerTenant, anomaly.attackerRole],
    [anomaly.ownerPersona, anomaly.victimTenant, null],
  ]
  let out: Map<string, ResolvedPersona> | null = null
  for (const [handle, tenant, role] of arms) {
    const rec = handle ? (out ?? personas).get(handle) : undefined
    const next = rec ? attributed(rec, tenant, role) : null
    if (!next) continue
    out ??= new Map(personas)
    out.set(handle, next)
  }
  return out ?? personas
}

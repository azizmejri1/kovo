/**
 * Persona origin-allowlist admission helpers shared with broker / oracle tool handlers.
 */
import type { Grant } from '../boundary/transport/broker.ts'
import { personaAllowsOrigin } from './broker-policy.ts'

/** Named (non-anonymous) persona handle. */
export const isNamedPersona = (p?: string): p is string =>
  Boolean(p && p.trim() && !/^(?:anon|anonymous)$/i.test(p.trim()))

/** Persona handle -> broker `originAllowlist` (`undefined` = unrestricted). Same admission semantics as the broker. */
export type V9PersonaOriginScopes = ReadonlyMap<string, readonly string[] | undefined>

/** `true` unless `persona` is a known grant persona whose broker `originAllowlist` excludes `origin` (anonymous/unknown always pass). */
export function v9PersonaAdmitsOrigin(
  scopes: V9PersonaOriginScopes | undefined,
  persona: string | undefined,
  origin: string,
): boolean {
  if (!scopes || !isNamedPersona(persona) || !scopes.has(persona.trim())) return true
  return personaAllowsOrigin(scopes.get(persona.trim()), origin)
}

/** Build the persona -> originAllowlist scope map from a run grant (the exact lists the broker enforces). */
export function v9PersonaOriginScopesFromGrant(
  grant: Pick<Grant, 'personas'>,
): V9PersonaOriginScopes {
  return new Map(
    [...(grant.personas?.entries() ?? [])].map(([handle, p]) => [handle, p.originAllowlist] as const),
  )
}

/**
 * Privileged-control tenant / camelCase salt guards for witness replay (RBAC, pure, zero transport).
 *
 *   - `isSameTenantPrivilegedCandidate`: an intra-tenant RBAC privileged control replays the terminal operation
 *     against the terminal's own tenant-scoped object. A candidate persona whose known tenant differs from the
 *     terminal's known tenant is never ALLOWED to run it (401/403/404 by construction), so it is never selected.
 *     Fail closed: both sides must carry a known, equal `tenantRef`. When either is unset, the personas' own credential
 *     JWTs decide structurally: they must share an equal entity-reference claim (`<x>Id` / `<x>_id`, kernel-shared
 *     `baselineIdKeyKind === 'ref'`) whose value VARIES across the vault (a boundary, never a per-principal or
 *     app-global constant). Still unknown -> rejected, so a cross-workspace admin never masquerades as same-tenant.
 *   - `saltCamelCaseIdentifier` / `selectCitedCamelSlots`: camelCase identifiers (`fooBar`) keep their grammar when
 *     salted (`fooBarK<tail>`, no hyphen/underscore on the control), and become salt-eligible sibling slots only
 *     when the conflict error body names the slot's property key.
 */
import type { HostFactLog } from '../../host-fact-log.ts'
import type { ReplayTraceInput, TraceStep } from './trace-witness-plan.ts'
import { decodeJwtPayloadObject } from '../../boundary/auth/persona-auth-tokens.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { firstSighting, hasToken, isPatchableLeaf } from './trace-witness-seed-slots.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

/** Lower-camel identifier grammar (`fooBar`, `customField2`): one leading lower-case letter, no separators. */
export const CAMEL_IDENT_RE = /^[a-z][a-zA-Z0-9]*$/
const UPPER_RE = /[A-Z]/

const COMPACT_JWT_RE = /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g

type PersonaLike = NonNullable<ReturnType<ReplayTraceInput['personas']['get']>>
type Personas = Pick<ReplayTraceInput, 'personas'>

/** Top-level entity-reference scalar claims of the persona's own credential JWT (minted session, then secret). */
function jwtRefClaims(p: PersonaLike | undefined): ReadonlyMap<string, string> {
  for (const src of [p?.session?.value ?? '', p?.secret ?? '']) {
    for (const jwt of src.match(COMPACT_JWT_RE) ?? []) {
      const claims = decodeJwtPayloadObject(jwt)
      if (!claims) continue
      const refs = Object.entries(claims).flatMap(([k, v]) =>
        (typeof v === 'string' || typeof v === 'number') &&
        String(v).trim() !== '' &&
        baselineIdKeyKind(k) === 'ref'
          ? [[k, String(v).trim().toLowerCase()] as const]
          : [],
      )
      if (refs.length > 0) return new Map(refs)
    }
  }
  return new Map()
}

/** Vault `tenantRef` of the persona (`''` when unset / unknown persona). */
export function resolvePersonaTenant(input: Personas, persona: string): string {
  return input.personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''
}

/** Same tenant by credential JWT: a shared equal ref claim whose value differs for some other vault persona. */
function sameTenantByJwtClaims(input: Personas, a: string, b: string): boolean {
  const [ca, cb] = [jwtRefClaims(input.personas.get(a)), jwtRefClaims(input.personas.get(b))]
  const vault = [...input.personas.values()].map(jwtRefClaims)
  return [...ca].some(
    ([k, v]) => cb.get(k) === v && vault.some(claims => claims.has(k) && claims.get(k) !== v),
  )
}

/** True only when both personas provably share a tenant (`tenantRef`, else JWT boundary claim); fail closed. */
export function isSameTenantPrivilegedCandidate(
  input: Personas,
  candidate: string,
  terminalPersona: string,
): boolean {
  if (!input.personas.has(candidate) || !input.personas.has(terminalPersona)) return false
  const a = resolvePersonaTenant(input, candidate)
  const b = resolvePersonaTenant(input, terminalPersona)
  if (a !== '' && b !== '') return a === b
  return sameTenantByJwtClaims(input, candidate, terminalPersona)
}

/** True for a camelCase identifier carrying at least one upper-case hump (pure lower-case stays snake/slug). */
export const isCamelCaseIdentifier = (raw: string): boolean =>
  CAMEL_IDENT_RE.test(raw) && UPPER_RE.test(raw)

/** Separator-free camelCase salt: `fooBar` + `a1b2c3d4` -> `fooBarKa1b2c3d4` (shared `fooBarK` prefix for parity). */
export function saltCamelCaseIdentifier(raw: string, tail: string, prefixChars: number): string {
  return `${raw.slice(0, prefixChars)}K${tail}`
}

export interface CitedCamelSlotArgs {
  readonly step: TraceStep
  readonly excludePaths: ReadonlySet<string>
  readonly carried: ReadonlySet<string>
  readonly log: HostFactLog | undefined
  readonly personaEmails: ReadonlySet<string>
  readonly errorBody: string
}

/**
 * Body slots holding a camelCase identifier whose property key the conflict error body names (the closed-grammar
 * identifier filter of `selectSiblingSaltSlots` excludes them otherwise). Server-minted values are never salted.
 */
export function selectCitedCamelSlots(args: CitedCamelSlotArgs): string[] {
  if (!args.errorBody) return []
  return args.step.tpl.tree.leaves
    .filter(leaf => {
      if (!isPatchableLeaf(leaf) || leaf.location !== 'body') return false
      const v = leaf.value
      if (typeof v !== 'string' || !isCamelCaseIdentifier(v)) return false
      if (args.excludePaths.has(leaf.path) || args.carried.has(v)) return false
      if (args.personaEmails.has(v.toLowerCase())) return false
      const key = slotPropertyKey(leaf.path)
      if (key.length === 0 || !hasToken(args.errorBody, key)) return false
      return firstSighting(args.log, args.step, v) !== 'response'
    })
    .map(leaf => leaf.path)
}

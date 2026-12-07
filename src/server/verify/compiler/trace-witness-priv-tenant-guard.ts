/**
 * Privileged-control tenant / collision / camelCase salt guards for witness replay (RBAC, pure, zero transport).
 *
 *   - `isSameTenantPrivilegedCandidate`: an intra-tenant RBAC privileged control replays the terminal operation
 *     against the terminal's own tenant-scoped object. A candidate persona whose known tenant differs from the
 *     terminal's known tenant is never ALLOWED to run it (401/403/404 by construction), so it is never selected.
 *     Unknown tenant refs (either side) keep the legacy selection: only a provable mismatch drops a candidate.
 *   - `isPrivControlCollision412`: HTTP `412 Precondition Failed` (stale version / duplicate precondition) is a
 *     target collision that routes to the sibling-twin path; it does NOT widen the setup salt retry statuses.
 *   - `saltCamelCaseIdentifier` / `selectCitedCamelSlots`: camelCase identifiers (`fooBar`) keep their grammar when
 *     salted (`fooBarK<tail>`, no hyphen/underscore on the control), and become salt-eligible sibling slots only
 *     when the conflict error body names the slot's property key.
 */
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { ReplayTraceInput, TraceStep } from './trace-witness-plan.ts'
import { firstSighting, hasToken, isPatchableLeaf } from './trace-witness-seed-slots.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

/** Lower-camel identifier grammar (`fooBar`, `customField2`): one leading lower-case letter, no separators. */
export const CAMEL_IDENT_RE = /^[a-z][a-zA-Z0-9]*$/
const UPPER_RE = /[A-Z]/

const tenantRefOf = (input: Pick<ReplayTraceInput, 'personas'>, persona: string): string =>
  input.personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''

/** False only when both personas carry a known tenant ref and the refs differ (fail closed on provable mismatch). */
export function isSameTenantPrivilegedCandidate(
  input: Pick<ReplayTraceInput, 'personas'>,
  candidate: string,
  terminalPersona: string,
): boolean {
  const a = tenantRefOf(input, candidate)
  const b = tenantRefOf(input, terminalPersona)
  return a === '' || b === '' || a === b
}

/** `412 Precondition Failed`: a version / duplicate precondition collision on the replayed privileged control. */
export const isPrivControlCollision412 = (fact: Pick<HostExchangeFact, 'status'>): boolean =>
  fact.status === 412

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

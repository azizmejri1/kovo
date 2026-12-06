/**
 * CWE-306 `missing_authentication` agent surface: the single alias resolver and the per-reject-code `nextHint` table
 * for the kernel's auth-state differential (`kernel/support/missing-authentication.ts`). Type-only kernel import for
 * the reject codes (TypeScript forces a hint for every code); the kernel label check is reused, never re-implemented.
 */
import {
  isMissingAuthenticationLabel,
  type MissingAuthenticationRejectCode,
} from '../../kernel/support/missing-authentication.ts'

export const MISSING_AUTHENTICATION_ORACLE = 'missing_authentication'

/** Explicit CWE-306 aliases (never `unauthenticated_*`, which stays on the `auth_bypass` claim family). */
const MISSING_AUTH_ALIASES: ReadonlySet<string> = new Set([
  'missing_auth',
  'missing_authn',
  'missing_authentication_for_critical_function',
  'cwe-306',
  'cwe_306',
])

/** True for the kernel `missing_authentication` label or one of its explicit CWE-306 aliases (case-insensitive). */
export function isMissingAuthClass(label: string | null | undefined): boolean {
  if (typeof label !== 'string') return false
  return isMissingAuthenticationLabel(label) || MISSING_AUTH_ALIASES.has(label.trim().toLowerCase())
}

/** Canonical kernel label for a CWE-306 alias; any other label is returned unchanged. */
export function canonicalMissingAuthLabel(label: string): string {
  return isMissingAuthClass(label) ? MISSING_AUTHENTICATION_ORACLE : label
}

const REFUTE = 'Refute the lead and move on; do not retry this route.'

/** Actionable retry guidance per kernel reject code (exhaustive by type). */
export const MISSING_AUTH_NEXT_HINTS: Readonly<Record<MissingAuthenticationRejectCode, string>> =
  Object.freeze({
    probe_denied: `The anonymous probe was denied: the route enforces authentication (clean twin). ${REFUTE}`,
    credential_lifecycle: `The route issues credentials / sessions or is a share-link surface: anonymous by design. ${REFUTE}`,
    publicness: `The route is publicly reachable by design (public reference observed). ${REFUTE}`,
    missing_non_public_premise:
      'In the SAME script, before ctx.prove.isolation, record an anonymous ctx.http.get (no persona) that returns ' +
      '401/403 on a same-verb sibling or a deeper sub-route of the same namespace (never under the probed route).',
    probe_not_anonymous:
      'The probe was not anonymous: remove the query string, custom headers and any token / credential from the ' +
      'probe arm and pass probePersona: null.',
    no_persisted_resource:
      'Target a mutating create endpoint whose 2xx response returns a freshly minted id / *Id in BOTH arms (distinct ' +
      'values); static, echoed or pre-existing responses are not persisted state.',
    operation_mismatch:
      'Control and probe must hit the same route and method on the same origin: drop probeRoute and reuse route.',
    non_mutating_method:
      'missing_authentication needs a state-creating method (POST / PUT / PATCH / DELETE); anonymous reads need a ' +
      'private-canary isolation proof instead.',
    control_not_authenticated:
      "The control must be a credentialed persona served 2xx on the same operation: set controlPersona: '<user>' " +
      'and send a valid body.',
    missing_arms:
      'Record both arms in one ctx.prove.isolation call: an authenticated controlPersona and probePersona: null on ' +
      'the same route.',
  })

const REASON_RE = /missing_authentication rejected \((\w+)\)/

/** The hint for a kernel `missing_authentication rejected (<code>)` reason, or `undefined` for any other reason. */
export function missingAuthHintFromReason(reason: string | null | undefined): string | undefined {
  const code = REASON_RE.exec(reason ?? '')?.[1]
  return code && Object.hasOwn(MISSING_AUTH_NEXT_HINTS, code)
    ? MISSING_AUTH_NEXT_HINTS[code as MissingAuthenticationRejectCode]
    : undefined
}

import type { AdmissionRequest } from './request-admission-types.ts'

/**
 * Single authoritative logout / signout path predicate.
 *
 * An authenticated request to a logout route revokes the persona's server-side session for the rest of the scan, so
 * passive discovery skips these paths for personas and `RequestAdmissionEngine` denies them unless the caller
 * explicitly opts in (`allowSessionDestructive`) for deliberate revocation testing.
 */
export const LOGOUT_PATH_RE = /(?:^|\/)(?:log[-_]?out|sign[-_]?out)(?:[/.;]|$)/i

/** True when the path (query / fragment ignored, percent-encoding decoded) names a logout / signout route. */
export function isLogoutPath(pathOrPathAndQuery: string | null | undefined): boolean {
  if (!pathOrPathAndQuery) return false
  const path = pathOrPathAndQuery.split(/[?#]/, 1)[0] ?? ''
  if (LOGOUT_PATH_RE.test(path)) return true
  try {
    return LOGOUT_PATH_RE.test(decodeURIComponent(path))
  } catch {
    // Malformed percent-encoding: the raw path was already checked above.
    return false
  }
}

/** Structured admission denial for an unmarked persona-authenticated logout / signout request (null => no denial). */
export function sessionDestructiveLogoutDenial(
  request: Pick<
    AdmissionRequest,
    'kind' | 'personaHandle' | 'authMutation' | 'allowSessionDestructive'
  >,
  pathname: string,
): { readonly matchedRule: string; readonly reason: string } | null {
  const kind = request.kind ?? 'http'
  if (kind !== 'http' && kind !== 'http2') return null
  if (!request.personaHandle || request.authMutation) return null
  if (request.allowSessionDestructive === true || !isLogoutPath(pathname)) return null
  return {
    matchedRule: 'session_guard:authenticated_logout',
    reason:
      'Authenticated logout/signout requests are blocked to protect the live persona session; ' +
      'use ctx.prove.revocation or ctx.prove.authTakeover for deliberate revocation testing.',
  }
}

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

/**
 * Shared session-destructive logout predicate: true when a persona-authenticated request (or same-origin redirect hop
 * still carrying persona credentials) would hit a logout / signout route without an explicit revocation opt-in.
 * Used by admission (`sessionDestructiveLogoutDenial`) and the H1 redirect follower so neither path can bypass it.
 */
export function shouldBlockSessionDestructiveLogout(input: {
  readonly hasPersona: boolean
  readonly pathname: string
  readonly allowSessionDestructive: boolean
  readonly hasAuthMutation: boolean
}): boolean {
  if (!input.hasPersona || input.hasAuthMutation || input.allowSessionDestructive) return false
  return isLogoutPath(input.pathname)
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
  const blocked = shouldBlockSessionDestructiveLogout({
    hasPersona: Boolean(request.personaHandle),
    pathname,
    allowSessionDestructive: request.allowSessionDestructive === true,
    hasAuthMutation: Boolean(request.authMutation),
  })
  if (!blocked) return null
  return {
    matchedRule: 'session_guard:authenticated_logout',
    reason:
      'Authenticated logout/signout requests are blocked to protect the live persona session; ' +
      'use ctx.prove.revocation or ctx.prove.authTakeover for deliberate revocation testing.',
  }
}

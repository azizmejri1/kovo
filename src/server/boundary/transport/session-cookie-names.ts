/**
 * Which cookie names carry a server-side identity handle (session id, session token, JWT, access/ID
 * token). Only these take part in the broker's shared-session persona quarantine: two personas
 * presenting the same value for one of them are riding one server session.
 *
 * Auth frameworks also set auxiliary cookies whose names contain `auth`/`session` but which hold no
 * identity: CSRF double-submit tokens, the post-login callback/redirect URL, OAuth `state`/`nonce`,
 * PKCE code verifiers, locale/theme/consent preferences, provider hints, and error flashes (e.g. the
 * `next-auth.` / `authjs.` / `__Host-` / `__Secure-` / `sb-` families). Their values legitimately repeat
 * across identities (the callback URL is the app origin for every user), so treating them as a session
 * handle would quarantine every persona of the app. They are excluded wherever the marker appears in
 * the name, independent of the framework prefix.
 */
const identityCookieNameRegex = /^(?![_.-]*(?:_ga|_gid|amplitude|sentry))(?=[^=]*(?:sid|session|sess|jwt|auth|access_token|refresh_token|id_token))[A-Za-z0-9_.-]{1,64}$/i
const auxiliaryCookieMarkerRegex = /csrf|xsrf|callback[-_.]?url|redirect|return[-_.]?to|state|nonce|pkce|code[-_.]?verifier|locale|lang|theme|consent|provider|error/i

/** True when `name` is a login-minted identity/session cookie (not a CSRF, redirect, PKCE, or preference cookie). */
export function isIdentitySessionCookieName(name: string): boolean {
  return identityCookieNameRegex.test(name) && !auxiliaryCookieMarkerRegex.test(name)
}

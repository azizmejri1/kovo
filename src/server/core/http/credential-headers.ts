/**
 * One authoritative credential-header vocabulary for the broker, redirect stripping, wire provenance, and the
 * non-AuthZ / trace-witness replayers. Lowercased wire names only; pure constants, zero I/O.
 */

/** Credential-bearing request headers: stripped cross-origin, never cloned into an anon control, never attested. */
export const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-session-token',
])

/** Headers the broker owns on the wire (persona injection + framing): never copied from a recorded frame. */
export const BROKER_OWNED_HEADERS: ReadonlySet<string> = new Set([
  ...CREDENTIAL_HEADERS,
  'content-length',
  'host',
])

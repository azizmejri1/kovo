/**
 * Structural self-service subject check for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A handler acts on the CALLER's own record when a value position (object-literal value or call argument) in its body
 * is the authenticated caller's identity read off the request auth context (`ctx.user.id`, `ctx.session.user.id`,
 * `session.user.id`, `ctx.req.user.id`, `req.user.id`). Such a handler cannot be the over-permissive target of a
 * privileged sibling group (fail-closed: binding it would attest an admin floor on a self-service write). Syntax only:
 * the handler's own name never decides it.
 */
const CALLER_ID_VALUE_RE =
  /[:(,]\s*(?:ctx|context|session|req|request|opts\??\.ctx)(?:\??\.(?:req|session))*\??\.user\??\.id\b/

/** True when the 1-based `[start, end]` handler body binds a value to the authenticated caller's own identity. */
export function bindsCallerSubject(lines: readonly string[], start: number, end: number): boolean {
  for (let k = Math.max(0, start - 1); k < Math.min(lines.length, end); k += 1)
    if (CALLER_ID_VALUE_RE.test(lines[k] ?? '')) return true
  return false
}

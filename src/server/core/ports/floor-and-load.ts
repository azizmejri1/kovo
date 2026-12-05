/**
 * Core-owned primitives for the deterministic floor (`floor-heuristics.ts`) and the target load policy
 * (`target-load-policy.ts`).
 *
 * Both modules sit in the `core` layer, so the types and host predicates they need live here instead of
 * being imported upward from discovery (`probes/context.ts`) or boundary (`boundary/egress/**`). Those
 * higher layers re-export from this file, keeping one canonical definition.
 *
 * Zero I/O, zero module-level mutable state.
 */
import ipaddr from 'ipaddr.js'

/** Benign, non-destructive control-vs-variant differential probe classes (`probe_differential`). */
export type DifferentialProbeClass =
  | 'sqli_boolean'
  | 'sqli_time_diff'
  | 'ssti_math'
  | 'ssrf_canary'
  | 'nosqli_type'
  | 'path_traversal_benign'
  | 'graphql_audit'
  | 'authz_matrix'
  | 'workflow_invariant'
  | 'xss_context'
  | 'auth_protocol_audit'
  | 'xxe_canary'
  | 'cache_poison_deception'
  | 'mass_assignment'
  | 'command_injection'
  | 'csrf_state_change'
  | 'webhook_signature_bypass'
  | 'open_redirect_differential'

/** Strip IPv6 literal brackets and any `%zone` suffix from a host or address. */
export function stripBracketsAndZone(address: string): string {
  const bare = address.trim().replace(/^\[|\]$/g, '')
  const zoneIdx = bare.indexOf('%')
  return zoneIdx >= 0 ? bare.slice(0, zoneIdx) : bare
}

/** True for `localhost` and any loopback IP literal (`127.0.0.0/8`, `::1`, IPv4-mapped loopback). */
export function isLoopbackLiteral(host: string): boolean {
  const bare = stripBracketsAndZone(host)
  if (!bare) return false
  if (bare.toLowerCase() === 'localhost') return true
  if (!ipaddr.isValid(bare)) return false
  return ipaddr.process(bare).range() === 'loopback'
}

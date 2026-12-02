/**
 * Broker circuit-breaker status exemptions: which target responses are bounded APPLICATION evidence rather than
 * host/route outage signals. Origin-down gateway/edge statuses (502–504, 520–526), timeouts, and transport failures
 * are NEVER exempt — they always count toward `broker.circuit_open`.
 */
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'

/**
 * Probe classes whose payloads legitimately provoke parser/DB/template errors. Only plain
 * 500/501 responses from these are bounded target evidence; origin-down gateway/edge 5xx
 * statuses (`ORIGIN_DOWN_HTTP_STATUSES`) and transport failures are NEVER exempt.
 */
const errorInducingProbePattern = /(?:sqli|ssti|xxe|xpath|ldap|nosql|injection|traversal|deserial|template|expression|parser)/i

export function isErrorInducingProbe(probeClass: string | undefined): boolean {
  return Boolean(probeClass && errorInducingProbePattern.test(probeClass))
}

export function resolveProbeInduced5xxThreshold(threshold5xx: number): number {
  return Math.max(
    TARGET_LOAD_POLICY_DEFAULTS.minProbeInduced5xxThreshold,
    threshold5xx * TARGET_LOAD_POLICY_DEFAULTS.probeInduced5xxThresholdMultiplier,
  )
}

/** True for a `POST` carrying a (non-empty) Next.js `Next-Action` Server Action header (case-insensitive name). */
export function isServerActionPost(method: string | null | undefined, headers: Readonly<Record<string, string | undefined>> | undefined): boolean {
  if (typeof method !== 'string' || method.trim().toUpperCase() !== 'POST' || !headers) return false
  return Object.entries(headers).some(([name, value]) => name.trim().toLowerCase() === 'next-action' && typeof value === 'string' && value.trim().length > 0)
}

/**
 * C11-A: an HTTP 500 to a `POST` + `Next-Action` request is an application-level Server Action exception (e.g. an
 * unauthenticated caller or a mismatched action payload throws inside the action), NOT a host outage — it never counts
 * toward the origin or route breaker. Every other status (502/503/504, regular 500s, ...) is unaffected.
 */
export function isServerActionApplicationError(status: number, serverActionPost: boolean | undefined): boolean {
  return serverActionPost === true && status === 500
}

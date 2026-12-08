/**
 * C32-W1-K2 request-credential helpers for the capability lattice's causal tiers (pure kernel support).
 *
 * Credential identity lives in request headers only ({@link AUTH_HDR_KEYS}); everything else a request carries is
 * gate identity. Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { AUTH_HDR_KEYS } from '../fact-graph/builder.ts'
import type { FactExchange } from '../fact-graph/types.ts'

const VOLATILE_REQ_HDRS: ReadonlySet<string> = new Set([
  'x-request-id', 'x-correlation-id', 'x-trace-id', 'x-kovo-trace-id', 'traceparent', 'tracestate',
  'date', 'content-length', 'connection', 'accept-encoding', 'user-agent',
])

/** Request-header parity modulo credentials and volatile transport headers. */
export function nonCredHeadersMatch(a: FactExchange, b: FactExchange): boolean {
  const collect = (h: Readonly<Record<string, string>>): Map<string, string> => {
    const out = new Map<string, string>()
    for (const [k, v] of Object.entries(h)) {
      const lk = k.trim().toLowerCase()
      if (!lk || AUTH_HDR_KEYS.has(lk) || VOLATILE_REQ_HDRS.has(lk)) continue
      out.set(lk, v.trim())
    }
    return out
  }
  const am = collect(a.requestHeaders), bm = collect(b.requestHeaders)
  return am.size === bm.size && [...am].every(([k, v]) => bm.get(k) === v)
}

/** Credential secrets presented by `f` (scheme-stripped header values and cookie values). */
export function credentialSecrets(f: FactExchange): string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(f.requestHeaders)) {
    const lk = k.trim().toLowerCase(), val = v.trim()
    if (!AUTH_HDR_KEYS.has(lk) || !val) continue
    if (lk === 'cookie') {
      for (const part of val.split(';')) { const eq = part.indexOf('='); out.push((eq >= 0 ? part.slice(eq + 1) : part).trim()) }
    } else {
      const sp = val.indexOf(' ')
      out.push(sp > 0 ? val.slice(sp + 1).trim() : val)
    }
  }
  return out
}

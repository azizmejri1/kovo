/**
 * `ScopedHttpClient` for discovery providers (W1-D discovery SPI).
 *
 * Wraps one narrow injected transport port (`send`) — no sockets, no DNS, no second transport
 * stack — and enforces, in order, before any byte leaves:
 *   1. scope        -> `{ skipped: 'scope' }`     (no send, no budget)
 *   2. dedupe       -> `{ skipped: 'duplicate' }` (no send, no budget) on
 *                      `(canonicalOrigin, UPPERCASE_METHOD, normalizeRouteTemplate(path))`
 *   3. budget       -> `{ skipped: 'budget' }`    (no send) once `maxRequests` were dispatched
 * then optionally tags `soft404` on the returned exchange. An aborted signal rejects with its reason.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { DiscoveryExchange, DiscoveryRequest, DiscoverySkipped, ScopedHttpClient } from '../spi.ts'

/** Scope is mandatory: either an exact canonical-origin allowlist or a policy callback. */
export type ScopedHttpScope =
  | { readonly allowedOrigins: readonly string[] }
  | { readonly isInScope: (origin: string, path: string) => boolean }

export interface ScopedHttpClientOptions {
  /** The single transport port (broker-backed in production). */
  readonly send: (req: DiscoveryRequest, signal: AbortSignal | undefined) => Promise<DiscoveryExchange>
  readonly scope: ScopedHttpScope
  /** Hard ceiling on dispatched discovery requests (finite, >= 0). */
  readonly maxRequests: number
  readonly isSoft404?: (exchange: DiscoveryExchange) => boolean
  readonly signal?: AbortSignal
}

const ABSOLUTE_OR_PROTOCOL_RELATIVE_RE = /^(?:[a-z][a-z0-9+.-]*:|\/\/|\\\\)/i
const HTTP_METHOD_RE = /^[A-Z]{3,10}$/

function canonicalOrigin(origin: string): string | null {
  try {
    const url = new URL(origin)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
    return url.origin
  } catch {
    return null
  }
}

function buildScopeCheck(scope: ScopedHttpScope): (origin: string, path: string) => boolean {
  if ('isInScope' in scope) {
    if (typeof scope.isInScope !== 'function') throw new TypeError('createScopedHttpClient: scope.isInScope must be a function')
    return scope.isInScope
  }
  if (!Array.isArray(scope.allowedOrigins)) throw new TypeError('createScopedHttpClient: scope.allowedOrigins must be an array')
  const allowed = new Set<string>()
  for (const origin of scope.allowedOrigins) {
    const canonical = canonicalOrigin(origin)
    if (canonical === null) throw new TypeError('createScopedHttpClient: scope.allowedOrigins entries must be http(s) origins')
    allowed.add(canonical)
  }
  return origin => allowed.has(origin)
}

function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException('discovery request aborted', 'AbortError')
}

/** Build a scope-checked, deduplicated, budgeted discovery HTTP client over `options.send`. */
export function createScopedHttpClient(options: ScopedHttpClientOptions): ScopedHttpClient {
  if (typeof options.send !== 'function') throw new TypeError('createScopedHttpClient: send must be a function')
  if (!Number.isFinite(options.maxRequests) || options.maxRequests < 0) {
    throw new TypeError('createScopedHttpClient: maxRequests must be a finite number >= 0')
  }
  const inScope = buildScopeCheck(options.scope)
  const maxRequests = Math.floor(options.maxRequests)
  const seen = new Set<string>()
  let dispatched = 0

  return Object.freeze({
    async request(req: DiscoveryRequest): Promise<DiscoveryExchange | DiscoverySkipped> {
      const signal = options.signal
      if (signal?.aborted) throw abortReason(signal)
      const origin = canonicalOrigin(req.origin)
      const method = String(req.method ?? '').trim().toUpperCase()
      const path = String(req.path ?? '')
      if (origin === null || !HTTP_METHOD_RE.test(method) || !path.startsWith('/') || ABSOLUTE_OR_PROTOCOL_RELATIVE_RE.test(path) || !inScope(origin, path)) {
        return { skipped: 'scope' }
      }
      const key = `${origin} ${method} ${normalizeRouteTemplate(path)}`
      if (seen.has(key) && req.allowDuplicate !== true) return { skipped: 'duplicate' }
      if (dispatched >= maxRequests) return { skipped: 'budget' }
      dispatched += 1
      seen.add(key)
      const exchange = await options.send({ ...req, origin, method }, signal)
      if (signal?.aborted) throw abortReason(signal)
      return options.isSoft404 ? { ...exchange, soft404: options.isSoft404(exchange) === true } : exchange
    },
  })
}

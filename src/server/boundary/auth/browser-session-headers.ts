/**
 * Observed auth-header bookkeeping for `browser_session` personas (capture + headless refresh).
 *
 * Multi-origin apps (app. + api. siblings) send different auth headers per origin; flattening them
 * into one last-origin-wins map attaches the wrong credential to sibling origins. These helpers keep
 * a per-origin map (`observedHeadersByOrigin`) beside the legacy flat `observedHeaders` map, which is
 * still written for backward compatibility with single-map bundles.
 */
import { normalizeHostname } from '../../public-suffix.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'

export const OBSERVABLE_AUTH_HEADER_RE = /^(?:authorization|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)$/i
const JWT_SHAPE_RE = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/

type HeaderMap = Record<string, string>
type HeadersByOrigin = Record<string, HeaderMap>

function hasAuthorization(headers: HeaderMap | undefined): boolean {
  return Boolean(headers && Object.keys(headers).some(name => name.toLowerCase() === 'authorization'))
}

/**
 * Capture-time header maps. `orderedOrigins` lists first-party app origins with `primaryOrigin` last
 * (it wins the flat map). The per-origin map is emitted only when 2+ origins observed headers, so a
 * single-origin capture keeps the exact legacy single-map bundle shape.
 */
export function buildObservedHeaderMaps(
  bucketsByOrigin: ReadonlyMap<string, HeaderMap>,
  orderedOrigins: readonly string[],
  primaryOrigin: string,
  storageJwt: () => string | null,
): { observedHeaders: HeaderMap; observedHeadersByOrigin?: HeadersByOrigin } {
  const observedHeaders: HeaderMap = {}
  const byOrigin: HeadersByOrigin = {}
  for (const origin of orderedOrigins) {
    const bucket = bucketsByOrigin.get(origin)
    if (!bucket || !Object.keys(bucket).length) continue
    Object.assign(observedHeaders, bucket)
    byOrigin[origin] = { ...bucket }
  }
  const multiOrigin = Object.keys(byOrigin).length >= 2
  if (!hasAuthorization(observedHeaders) || (multiOrigin && !hasAuthorization(byOrigin[primaryOrigin]))) {
    const jwt = storageJwt()
    if (jwt) {
      if (!hasAuthorization(observedHeaders)) observedHeaders.Authorization = `Bearer ${jwt}`
      if (multiOrigin && !hasAuthorization(byOrigin[primaryOrigin])) {
        byOrigin[primaryOrigin] = { ...(byOrigin[primaryOrigin] ?? {}), Authorization: `Bearer ${jwt}` }
      }
    }
  }
  return { observedHeaders, ...(multiOrigin ? { observedHeadersByOrigin: byOrigin } : {}) }
}

/**
 * Refresh-time merge: fresh headers win per origin over prior ones and prior per-origin buckets for
 * origins not re-observed are preserved (never dropped on refresh). A legacy single-map prior bundle
 * upgrades to a per-origin map only when the refresh observed 2+ origins, seeding the target origin
 * from the prior flat map so it keeps its credential.
 */
export function mergeRefreshObservedHeaders(params: {
  targetOrigin: string
  priorObservedHeaders?: HeaderMap | undefined
  priorObservedHeadersByOrigin?: HeadersByOrigin | undefined
  freshObservedHeaders: HeaderMap
  freshObservedHeadersByOrigin: HeadersByOrigin
  storageJwt: () => string | null
}): { observedHeaders: HeaderMap; observedHeadersByOrigin?: HeadersByOrigin } {
  const observedHeaders: HeaderMap = { ...(params.priorObservedHeaders ?? {}), ...params.freshObservedHeaders }
  const prior = params.priorObservedHeadersByOrigin ?? {}
  const fresh = params.freshObservedHeadersByOrigin
  const hadPerOrigin = Object.keys(prior).length > 0
  const perOrigin = hadPerOrigin || Object.keys(fresh).length >= 2
  const byOrigin: HeadersByOrigin = {}
  if (perOrigin) {
    if (!hadPerOrigin && Object.keys(params.priorObservedHeaders ?? {}).length) {
      byOrigin[params.targetOrigin] = { ...params.priorObservedHeaders }
    }
    for (const [origin, headers] of Object.entries(prior)) byOrigin[origin] = { ...headers }
    for (const [origin, headers] of Object.entries(fresh)) byOrigin[origin] = { ...(byOrigin[origin] ?? {}), ...headers }
  }
  const freshTargetAuth = hasAuthorization(params.freshObservedHeaders)
  if (!freshTargetAuth) {
    const jwt = params.storageJwt()
    if (jwt) {
      observedHeaders.Authorization = `Bearer ${jwt}`
      if (perOrigin && !hasAuthorization(fresh[params.targetOrigin])) {
        byOrigin[params.targetOrigin] = { ...(byOrigin[params.targetOrigin] ?? {}), Authorization: `Bearer ${jwt}` }
      }
    }
  }
  return { observedHeaders, ...(perOrigin && Object.keys(byOrigin).length ? { observedHeadersByOrigin: byOrigin } : {}) }
}

/** Observe auth headers on persona (non-IdP) origins, kept per origin plus a flat last-wins map. */
export function createTargetRequestObserver(
  observedOrigins: ReadonlySet<string>,
  targetOrigin: string,
): {
  observedHeaders: Record<string, string>
  observedHeadersByOrigin: Record<string, Record<string, string>>
  onRequest: (req: unknown) => void
} {
  const observedHeaders: Record<string, string> = {}
  const observedHeadersByOrigin: Record<string, Record<string, string>> = {}
  const targetHost = (() => {
    try { return normalizeHostname(new URL(targetOrigin).hostname) } catch { return '' }
  })()

  const onRequest = (rawReq: unknown) => {
    if (!rawReq || typeof rawReq !== 'object') return
    const req = rawReq as { url?: () => string; headers?: () => Record<string, string> }
    if (typeof req.url !== 'function' || typeof req.headers !== 'function') return
    let reqUrl: URL
    try {
      reqUrl = new URL(req.url())
    } catch {
      return
    }
    const reqHost = normalizeHostname(reqUrl.hostname)
    const inTargetScope = observedOrigins.has(reqUrl.origin) || (Boolean(targetHost) && reqHost === targetHost)
    if (!inTargetScope) return

    const hdrs = req.headers()
    for (const [name, value] of Object.entries(hdrs)) {
      if (!OBSERVABLE_AUTH_HEADER_RE.test(name)) continue
      const trimmed = typeof value === 'string' ? value.trim() : ''
      if (!trimmed || /[\r\n\0]/.test(trimmed)) continue
      const canonical = name.toLowerCase() === 'authorization' ? 'Authorization' : name
      observedHeaders[canonical] = trimmed
      ;(observedHeadersByOrigin[reqUrl.origin] ??= {})[canonical] = trimmed
    }
  }

  return { observedHeaders, observedHeadersByOrigin, onRequest }
}

/** First JWT-shaped localStorage value on an allowed origin (SPA bearer fallback). */
export function findJwtInStorage(storageState: PlaywrightStorageState, allowedOrigins: ReadonlySet<string>): string | null {
  const looksJwt = (v: string) => v.length > 40 && v.length < 8192 && v.startsWith('eyJ') && JWT_SHAPE_RE.test(v)
  const keyHint = /(?:token|jwt|auth|access|id_token|session)/i
  const visit = (val: unknown, depth: number): string | null => {
    if (depth > 3 || val === null || val === undefined) return null
    if (typeof val === 'string') {
      const t = val.trim()
      if (looksJwt(t)) return t
      if ((t.startsWith('{') || t.startsWith('"')) && t.length < 8192) {
        try { return visit(JSON.parse(t), depth + 1) } catch { return null }
      }
      return null
    }
    if (Array.isArray(val)) {
      for (const item of val.slice(0, 32)) {
        const hit = visit(item, depth + 1)
        if (hit) return hit
      }
      return null
    }
    if (typeof val === 'object') {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        if (typeof v === 'string' && looksJwt(v) && (keyHint.test(k) || v.startsWith('eyJ'))) return v
        if (typeof v === 'object') {
          const hit = visit(v, depth + 1)
          if (hit) return hit
        }
      }
    }
    return null
  }

  for (const originEntry of storageState.origins) {
    if (!allowedOrigins.has(originEntry.origin)) continue
    for (const item of originEntry.localStorage) {
      const hit = visit(item.value, 0)
      if (hit) return hit
    }
  }
  return null
}

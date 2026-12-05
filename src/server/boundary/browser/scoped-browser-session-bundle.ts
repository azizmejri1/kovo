/**
 * Persona session-bundle normalization for {@link ScopedBrowser} contexts (split verbatim from `scoped-browser.ts`):
 * structural, bounded reads of caller/vault session material (cookies, web storage, init script, headers).
 */
import type { Grant } from '../transport/broker.ts'
import { cookieRecordsFromHeader } from '../auth/persona-auth.ts'
import { buildPersonaBrowserAttachment } from '../custody/vault.ts'
import { alignSeedCookieDomain } from './session-seed.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import type { BrowserSessionBundle } from './scoped-browser-types.ts'

export function normalizeSeedBundle(raw: unknown): BrowserSessionBundle | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const record = raw as Record<string, unknown>
  const hasShape =
    'cookies' in record ||
    'localStorage' in record ||
    'sessionStorage' in record ||
    'initScript' in record
  if (!hasShape) return null
  const bundle: BrowserSessionBundle = {}
  if (Array.isArray(record.cookies)) {
    const cookies: BrowserSeedCookie[] = []
    // kovo-cap: physical:SEED_BUNDLE_INPUT_DOS_GUARD — untrusted session-bundle cookie count bound
    for (const candidate of record.cookies.slice(0, 64)) {
      if (!candidate || typeof candidate !== 'object') continue
      const c = candidate as Record<string, unknown>
      if (typeof c.name !== 'string' || typeof c.value !== 'string' || typeof c.domain !== 'string')
        continue
      const expiresRaw =
        typeof c.expires === 'number' && Number.isFinite(c.expires) ? c.expires : undefined
      const sameSiteRaw = typeof c.sameSite === 'string' ? c.sameSite : undefined
      // kovo-cap: physical:SEED_BUNDLE_INPUT_DOS_GUARD — untrusted cookie field size bounds
      cookies.push({
        name: c.name.slice(0, 256),
        value: c.value.slice(0, 8192),
        domain: c.domain.slice(0, 255),
        path: typeof c.path === 'string' && c.path ? c.path.slice(0, 512) : '/',
        secure: c.secure === true,
        httpOnly: c.httpOnly === true,
        ...(sameSiteRaw === 'Strict' || sameSiteRaw === 'Lax' || sameSiteRaw === 'None'
          ? { sameSite: sameSiteRaw }
          : {}),
        // Playwright expects epoch seconds; accept millisecond timestamps defensively.
        ...(expiresRaw !== undefined
          ? { expires: Math.floor(expiresRaw > 1e12 ? expiresRaw / 1000 : expiresRaw) }
          : {}),
      })
    }
    if (cookies.length > 0) bundle.cookies = cookies
  }
  const normalizeStorage = (value: unknown): Record<string, string> | undefined => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
    const out: Record<string, string> = {}
    // kovo-cap: physical:SEED_BUNDLE_INPUT_DOS_GUARD — untrusted web-storage entry count bound
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 64)) {
      if (!k || typeof v !== 'string') continue
      // kovo-cap: physical:SEED_BUNDLE_INPUT_DOS_GUARD — untrusted web-storage key/value size bound
      out[k.slice(0, 256)] = v.slice(0, 8192)
    }
    return Object.keys(out).length > 0 ? out : undefined
  }
  const local = normalizeStorage(record.localStorage)
  const session = normalizeStorage(record.sessionStorage)
  if (local) bundle.localStorage = local
  if (session) bundle.sessionStorage = session
  if (typeof record.initScript === 'string' && record.initScript)
    bundle.initScript = record.initScript
  if (record.headers && typeof record.headers === 'object' && !Array.isArray(record.headers)) {
    const headers: Record<string, string> = {}
    // kovo-cap: physical:SEED_BUNDLE_INPUT_DOS_GUARD — untrusted header count bound
    for (const [k, v] of Object.entries(record.headers as Record<string, unknown>).slice(0, 32)) {
      if (typeof v === 'string' && !/[\r\n\0]/.test(k + v))
        // kovo-cap: physical:SEED_BUNDLE_INPUT_DOS_GUARD — untrusted header name/value size bound
        headers[k.slice(0, 128)] = v.slice(0, 4096)
    }
    if (Object.keys(headers).length > 0) bundle.headers = headers
  }
  return Object.keys(bundle).length > 0 ? bundle : null
}

/** Structural read of optional persona session material (legacy `headerType`/`value` sessions keep working). */
export function personaSessionBundle(
  grant: Grant,
  persona: string | undefined,
  origin?: string,
): BrowserSessionBundle | null {
  if (!persona) return null
  const resolved = grant.personas?.get(persona)
  if (!resolved) return null
  if (origin) {
    try {
      const attachment = buildPersonaBrowserAttachment(resolved, origin)
      if (attachment) {
        const cookies = attachment.cookies.map(cookie => ({
          name: cookie.name,
          value: cookie.value,
          domain: alignSeedCookieDomain(cookie, origin).domain,
          path: cookie.path,
          secure: cookie.secure,
          httpOnly: cookie.httpOnly,
          ...(cookie.sameSite ? { sameSite: cookie.sameSite } : {}),
          ...(cookie.expires !== undefined ? { expires: cookie.expires } : {}),
        }))
        const headers: Record<string, string> = { ...attachment.headers }
        // A cookie-auth persona stores a raw Cookie header. A pooled context must own the jar
        // instead: split the header into individual HttpOnly cookies and never forward it.
        const rawCookieHeader = headers.Cookie ?? headers.cookie
        if (rawCookieHeader) {
          if (cookies.length === 0) {
            for (const record of cookieRecordsFromHeader(rawCookieHeader, origin)) {
              cookies.push({
                name: record.name,
                value: record.value,
                domain: record.domain,
                path: record.path,
                secure: record.secure === true,
                httpOnly: record.httpOnly === true,
                ...(record.sameSite ? { sameSite: record.sameSite } : {}),
                ...(record.expires !== undefined ? { expires: record.expires } : {}),
              })
            }
          }
          delete headers.Cookie
          delete headers.cookie
        }
        return {
          ...(cookies.length > 0 ? { cookies } : {}),
          ...(attachment.storage?.localStorage
            ? { localStorage: attachment.storage.localStorage }
            : {}),
          ...(attachment.storage?.sessionStorage
            ? { sessionStorage: attachment.storage.sessionStorage }
            : {}),
          ...(attachment.initScript ? { initScript: attachment.initScript } : {}),
          ...(Object.keys(headers).length > 0 ? { headers } : {}),
        }
      }
    } catch {
      // Fall through to structural legacy material.
    }
  }
  const record = resolved as unknown as Record<string, unknown>
  for (const key of ['sessionBundle', 'bundle']) {
    const bundle = normalizeSeedBundle(record[key])
    if (bundle) return bundle
  }
  return normalizeSeedBundle({
    cookies: record.cookies,
    localStorage: record.localStorage,
    sessionStorage: record.sessionStorage,
  })
}

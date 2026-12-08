/**
 * Persona cookie-jar primitives shared by `PersonaSessionCloneImpl` and the login adapters.
 *
 * - `parseSetCookieLine` records deletions (`name=`, `Max-Age<=0`, past `Expires`) as tombstones
 *   instead of dropping them, so a server-side logout/rotation masks the stale bundle cookie.
 * - `mergeBundleCookies` applies tombstones as removals and never emits them.
 * - `promoteFlatSessionBundle` lifts a flat `Cookie` / `Bearer` / custom-header session into an
 *   equivalent composite bundle so a Set-Cookie overlay never drops the base credential.
 */
import type { MintedPersonaSession, PersonaCookieRecord, PersonaCredentialBundle } from '../custody/vault.ts'

const COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

/** True when a jar record represents a deleted/expired cookie (`value === ''` or `expires` in the past). */
export function isCookieTombstone(cookie: PersonaCookieRecord, nowMs = Date.now()): boolean {
  if (cookie.value === '') return true
  return typeof cookie.expires === 'number' && Number.isFinite(cookie.expires) && cookie.expires <= nowMs
}

function cookieJarKey(cookie: PersonaCookieRecord): string {
  return `${cookie.name}\0${cookie.domain.toLowerCase().replace(/^\.+/, '')}\0${cookie.path}`
}

/** Overlay `cookies` onto `bundle.cookies` (later wins by name/domain/path); tombstones remove the match. */
export function mergeBundleCookies(
  bundle: PersonaCredentialBundle | undefined,
  cookies: readonly PersonaCookieRecord[],
): PersonaCredentialBundle | undefined {
  const merged = new Map<string, PersonaCookieRecord>()
  for (const cookie of bundle?.cookies ?? []) merged.set(cookieJarKey(cookie), cookie)
  const now = Date.now()
  for (const cookie of cookies) {
    if (isCookieTombstone(cookie, now)) merged.delete(cookieJarKey(cookie))
    else merged.set(cookieJarKey(cookie), cookie)
  }
  const all = [...merged.values()]
  if (!bundle && !all.length) return undefined
  const { cookies: _prior, ...rest } = bundle ?? {}
  return { ...rest, v: 2, ...(all.length ? { cookies: all } : {}) }
}

/**
 * Parse one `Set-Cookie` line scoped to `origin`. Deletions return a tombstone (`value: ''`,
 * `expires: 0`) rather than `null` so callers can mask the previously jarred cookie.
 */
export function parseSetCookieLine(line: string, origin: URL): PersonaCookieRecord | null {
  const parts = line.split(';')
  const first = parts[0]?.trim() ?? ''
  const eq = first.indexOf('=')
  if (eq <= 0) return null
  const name = first.slice(0, eq).trim()
  const value = first.slice(eq + 1).trim()
  if (!name) return null
  let domain = origin.hostname.toLowerCase()
  let path = '/'
  let httpOnly: boolean | undefined
  let secure: boolean | undefined
  let sameSite: PersonaCookieRecord['sameSite']
  let maxAgeExpires: number | undefined
  let expiresAttr: number | undefined
  for (const attr of parts.slice(1)) {
    const [rawKey = '', ...rest] = attr.split('=')
    const key = rawKey.trim().toLowerCase()
    const val = rest.join('=').trim()
    if (key === 'domain' && val) domain = val.replace(/^\.+/, '').toLowerCase()
    else if (key === 'path' && val.startsWith('/')) path = val
    else if (key === 'httponly') httpOnly = true
    else if (key === 'secure') secure = true
    else if (key === 'samesite') {
      const normalized = val.toLowerCase()
      if (normalized === 'strict') sameSite = 'Strict'
      else if (normalized === 'lax') sameSite = 'Lax'
      else if (normalized === 'none') sameSite = 'None'
    } else if (key === 'max-age') {
      const secs = Number(val)
      if (Number.isFinite(secs)) {
        // RFC 6265 §5.2.2: Max-Age wins over Expires; zero/negative means "expire now".
        maxAgeExpires = secs <= 0 ? 0 : Date.now() + secs * 1000
      }
    } else if (key === 'expires') {
      const at = Date.parse(val)
      if (Number.isFinite(at)) expiresAttr = at <= 0 ? 0 : at
    }
  }
  const expires = maxAgeExpires ?? expiresAttr
  const base = { name, domain, path }
  if (!value || (expires !== undefined && expires <= Date.now())) return { ...base, value: '', expires: 0 }
  return {
    ...base,
    value,
    ...(httpOnly ? { httpOnly } : {}),
    ...(secure ? { secure } : {}),
    ...(sameSite ? { sameSite } : {}),
    ...(expires !== undefined ? { expires } : {}),
  }
}

/**
 * Parse a raw `Cookie:` header secret into Playwright-compatible cookie records scoped to one
 * origin. A cookie-auth persona stores the header verbatim (`sid=abc; theme=dark`); a pooled browser
 * context needs individual HttpOnly cookies, not a header it is forbidden to forward.
 */
export function cookieRecordsFromHeader(
  cookieHeader: string | null | undefined,
  origin: string,
): PersonaCookieRecord[] {
  if (!cookieHeader || typeof cookieHeader !== 'string') return []
  let host = ''
  let secure = true
  try {
    const url = new URL(origin)
    host = url.hostname
    secure = url.protocol === 'https:'
  } catch {
    return []
  }
  if (!host) return []
  const out: PersonaCookieRecord[] = []
  const seen = new Set<string>()
  for (const pair of cookieHeader.split(';').slice(0, 32)) {
    const eq = pair.indexOf('=')
    if (eq <= 0) continue
    const name = pair.slice(0, eq).trim()
    const value = pair.slice(eq + 1).trim()
    if (!name || !COOKIE_NAME_RE.test(name) || /[\r\n\0;]/.test(value)) continue
    if (seen.has(name)) continue
    seen.add(name)
    out.push({
      name: name.slice(0, 256),
      value: value.slice(0, 4096),
      domain: host,
      path: '/',
      httpOnly: true,
      secure,
    })
  }
  return out
}

/**
 * Lift a flat (`bundle: undefined`) session into an equivalent composite bundle so overlaying
 * jarred Set-Cookie records keeps the base credential: flat `Cookie` pairs become per-allowlisted-host
 * cookie records (scheme-agnostic, like the flat header), `Bearer`/custom headers become bundle headers.
 */
export function promoteFlatSessionBundle(
  session: MintedPersonaSession,
  allowlist: readonly string[],
  legacyHeaderName?: string | null,
): PersonaCredentialBundle | undefined {
  if (session.bundle) return session.bundle
  if (!session.value) return undefined
  if (session.headerType === 'bearer') return { v: 2, headers: { Authorization: `Bearer ${session.value}` } }
  if (session.headerType === 'header') {
    return { v: 2, headers: { [session.headerName || legacyHeaderName || 'X-Api-Key']: session.value } }
  }
  const cookies: PersonaCookieRecord[] = []
  const seenHosts = new Set<string>()
  for (const origin of allowlist) {
    let host: string
    try { host = new URL(origin).hostname.toLowerCase() } catch { continue }
    if (!host || seenHosts.has(host)) continue
    seenHosts.add(host)
    for (const record of cookieRecordsFromHeader(session.value, origin)) {
      const { secure: _secure, ...flat } = record
      cookies.push(flat)
    }
  }
  return cookies.length ? { v: 2, cookies } : { v: 2, headers: { Cookie: session.value } }
}

/**
 * `Origin` / `Referer` for a credential POST (JSON login / refresh) so NextAuth / tRPC / Documenso
 * CSRF origin checks accept it. Operator-configured values (case-insensitive) always win.
 */
export function credentialOriginHeaders(url: string, explicit?: Record<string, string> | null): Record<string, string> {
  const pick = (name: string) => Object.entries(explicit ?? {}).find(([key]) => key.toLowerCase() === name)?.[1]
  let parsed: URL
  try { parsed = new URL(url) } catch { return {} }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return {}
  return { Origin: pick('origin') ?? parsed.origin, Referer: pick('referer') ?? parsed.href }
}

/**
 * Keep a harvested Bearer JWT alongside session cookies: bind it to `origin`'s header bucket
 * (an operator-configured `Authorization` always wins) so building the bundle never drops it.
 */
export function bindBearerToOrigin(
  headersByOrigin: Map<string, Record<string, string>>,
  origin: string | null,
  bearerToken: string | null | undefined,
): Map<string, Record<string, string>> {
  if (!bearerToken || !origin) return headersByOrigin
  const existing = headersByOrigin.get(origin) ?? {}
  if (Object.keys(existing).some(name => name.toLowerCase() === 'authorization')) return headersByOrigin
  return headersByOrigin.set(origin, { ...existing, Authorization: `Bearer ${bearerToken}` })
}

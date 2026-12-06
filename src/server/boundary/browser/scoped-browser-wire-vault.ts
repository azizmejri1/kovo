import { randomBytes } from 'node:crypto'
import { filterCookiesForOrigin } from './session-seed.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import type { BrowserSessionBundle } from './scoped-browser-types.ts'

// ---------------------------------------------------------------------------------------------
// H-8: SPA-compatible HttpOnly cookie & Authorization wire placeholder substitution
// ---------------------------------------------------------------------------------------------

export const BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX = 'kovo_ph_ck_'
export const BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX = 'kovo_ph_auth_'
export const BROWSER_CUSTOM_HEADER_PLACEHOLDER_PREFIX = 'kovo_ph_hdr_'
/** Common marker of every host placeholder above (never forwarded verbatim to a target). */
export const BROWSER_PLACEHOLDER_MARKER = 'kovo_ph_'

/** Header names the browser owns or the broker injects; never hydrated from a persona bundle. */
const NON_HYDRATABLE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|host|content-length|content-type|transfer-encoding|connection|upgrade|te|trailer|keep-alive|accept-encoding|origin|referer|sec-.*)$/i
/** Credential-bearing custom header names: hydrated only as origin-scoped opaque placeholders. */
const CREDENTIAL_HEADER_NAME_RE =
  /api[-_]?key|token|secret|signature|password|passwd|credential|auth/i
const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/

const AUTH_SCHEME_RE = /^([A-Za-z][A-Za-z0-9_-]{0,31})\s+(.+)$/

function normalizeAllowedOrigins(origins: readonly string[]): Set<string> {
  const out = new Set<string>()
  for (const raw of origins) {
    if (typeof raw !== 'string') continue
    const trimmed = raw.trim()
    if (!trimmed || trimmed === '*' || trimmed.includes('*')) continue
    try {
      const parsed = new URL(trimmed)
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        out.add(parsed.origin)
      }
    } catch {
      // Fail closed on malformed origins.
    }
  }
  return out
}

interface CookiePlaceholderEntry {
  name: string
  placeholder: string
  realValue: string
  allowedOrigins: Set<string>
}

interface AuthPlaceholderEntry {
  opaqueToken: string
  fullPlaceholder: string
  realValue: string
  allowedOrigins: Set<string>
}

/**
 * Host-owned vault mapping opaque browser-side placeholders for HttpOnly cookies and
 * `Authorization` headers to real credential bytes swapped on the wire strictly inside the
 * loopback proxy for allowlisted origins. Client-readable SPA tokens (`localStorage`,
 * `sessionStorage`, and non-HttpOnly SDK cookies) are preserved untouched.
 */
interface CustomHeaderPlaceholderEntry {
  headerName: string
  realValue: string
  allowedOrigins: Set<string>
}

export class BrowserWirePlaceholderVault {
  private readonly customByPlaceholder = new Map<string, CustomHeaderPlaceholderEntry>()
  private readonly customPlaceholderIndex = new Map<string, string>()
  private readonly cookiesByPlaceholder = new Map<string, CookiePlaceholderEntry>()
  private readonly cookiePlaceholderIndex = new Map<string, string>()
  private readonly authByToken = new Map<string, AuthPlaceholderEntry>()
  private readonly authTokenIndex = new Map<string, string>()

  /**
   * Replace an `httpOnly: true` cookie's raw secret with a per-context opaque placeholder.
   * Non-HttpOnly cookies (`httpOnly !== true`) are returned untouched for SPA JS compatibility.
   */
  registerHttpOnlyCookie(
    cookie: BrowserSeedCookie,
    allowedOrigins: readonly string[],
  ): BrowserSeedCookie {
    if (cookie.httpOnly !== true) {
      return { ...cookie }
    }
    const normalized = normalizeAllowedOrigins(allowedOrigins)
    const indexKey = `${cookie.name}\0${cookie.value}`
    const existingPlaceholder = this.cookiePlaceholderIndex.get(indexKey)
    if (existingPlaceholder) {
      const entry = this.cookiesByPlaceholder.get(existingPlaceholder)
      if (entry) {
        for (const origin of normalized) entry.allowedOrigins.add(origin)
        return { ...cookie, value: existingPlaceholder, httpOnly: true }
      }
    }
    const placeholder = `${BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX}${randomBytes(16).toString('hex')}`
    this.cookiesByPlaceholder.set(placeholder, {
      name: cookie.name,
      placeholder,
      realValue: cookie.value,
      allowedOrigins: normalized,
    })
    this.cookiePlaceholderIndex.set(indexKey, placeholder)
    return { ...cookie, value: placeholder, httpOnly: true }
  }

  /**
   * Mint an opaque placeholder for an `Authorization` header value, preserving any auth scheme
   * prefix (e.g., `Bearer kovo_ph_auth_<hex>`), strictly scoped to `allowedOrigins`.
   */
  registerAuthorizationHeader(realHeaderValue: string, allowedOrigins: readonly string[]): string {
    const normalized = normalizeAllowedOrigins(allowedOrigins)
    const trimmed = realHeaderValue.trim()
    const existingToken = this.authTokenIndex.get(trimmed)
    if (existingToken) {
      const entry = this.authByToken.get(existingToken)
      if (entry) {
        for (const origin of normalized) entry.allowedOrigins.add(origin)
        return entry.fullPlaceholder
      }
    }
    const schemeMatch = AUTH_SCHEME_RE.exec(trimmed)
    const opaqueToken = `${BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX}${randomBytes(16).toString('hex')}`
    const fullPlaceholder = schemeMatch ? `${schemeMatch[1]} ${opaqueToken}` : opaqueToken
    this.authByToken.set(opaqueToken, {
      opaqueToken,
      fullPlaceholder,
      realValue: trimmed,
      allowedOrigins: normalized,
    })
    this.authTokenIndex.set(trimmed, opaqueToken)
    return fullPlaceholder
  }

  /**
   * Prepare a session bundle for browser hydration:
   * - HttpOnly cookies -> opaque placeholders scoped strictly to domain-matching allowlisted origins.
   * - Non-HttpOnly SDK cookies -> preserved as-is for SPA JS (`document.cookie` / XSRF / token rotation).
   * - `Authorization` header -> registered as an opaque placeholder scoped strictly to allowlisted origins.
   * - `localStorage`/`sessionStorage`/`initScript` -> preserved untouched by caller.
   */
  prepareSeedBundle(
    bundle: BrowserSessionBundle | null,
    targetOrigin: string,
    allowedOrigins?: readonly string[],
  ): { cookies: BrowserSeedCookie[]; placeholderHeaders: Record<string, string> } {
    if (!bundle) return { cookies: [], placeholderHeaders: {} }
    const baseAllowlist = normalizeAllowedOrigins(
      allowedOrigins && allowedOrigins.length > 0 ? allowedOrigins : [targetOrigin],
    )
    const allowlistArray = [...baseAllowlist]
    const scopedCookies = filterCookiesForOrigin(bundle.cookies ?? [], targetOrigin)
    const cookies = scopedCookies.map(cookie => {
      if (cookie.httpOnly !== true) return { ...cookie }
      const cookieOrigins = allowlistArray.filter(
        o => filterCookiesForOrigin([cookie], o).length > 0,
      )
      return this.registerHttpOnlyCookie(
        cookie,
        cookieOrigins.length > 0 ? cookieOrigins : [targetOrigin],
      )
    })

    const placeholderHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(bundle.headers ?? {})) {
      const lower = k.toLowerCase()
      const value = v.trim()
      if (!value || /[\r\n\0]/.test(value)) continue
      if (lower === 'authorization') {
        placeholderHeaders.authorization = this.registerAuthorizationHeader(v, allowlistArray)
      } else if (HEADER_NAME_RE.test(k) && !NON_HYDRATABLE_HEADER_RE.test(k)) {
        // Tenant / persona context headers (`x-team-id`, `x-org-id`, ...) ride in plain; credential-bearing
        // custom headers (`x-api-key`, ...) only as opaque placeholders swapped on allowlisted origins.
        placeholderHeaders[lower] = CREDENTIAL_HEADER_NAME_RE.test(lower)
          ? this.registerCustomHeader(lower, value, allowlistArray)
          : value
      }
    }
    return { cookies, placeholderHeaders }
  }

  /** Mint an origin-scoped opaque placeholder for a credential-bearing custom header value. */
  registerCustomHeader(
    headerName: string,
    realValue: string,
    allowedOrigins: readonly string[],
  ): string {
    const normalized = normalizeAllowedOrigins(allowedOrigins)
    const name = headerName.toLowerCase()
    const indexKey = `${name}\0${realValue}`
    const existing = this.customPlaceholderIndex.get(indexKey)
    const existingEntry = existing ? this.customByPlaceholder.get(existing) : undefined
    if (existing && existingEntry) {
      for (const origin of normalized) existingEntry.allowedOrigins.add(origin)
      return existing
    }
    const placeholder = `${BROWSER_CUSTOM_HEADER_PLACEHOLDER_PREFIX}${randomBytes(16).toString('hex')}`
    this.customByPlaceholder.set(placeholder, {
      headerName: name,
      realValue,
      allowedOrigins: normalized,
    })
    this.customPlaceholderIndex.set(indexKey, placeholder)
    return placeholder
  }

  /**
   * Swap opaque placeholders for real HttpOnly cookies and `Authorization` headers strictly on
   * allowlisted origins inside the loopback proxy. Off-origin requests NEVER receive real values
   * and have placeholder credentials stripped fail-closed.
   */
  substituteWireHeaders(
    url: URL,
    headers: Record<string, string>,
    isOriginAllowed?: (origin: string) => boolean,
  ): Record<string, string> {
    const targetOrigin = url.origin
    const grantAllowed = isOriginAllowed ? isOriginAllowed(targetOrigin) : true
    const out: Record<string, string> = {}

    for (const [rawKey, rawValue] of Object.entries(headers)) {
      const lower = rawKey.toLowerCase()
      if (lower === 'cookie') {
        const rewrittenPairs: string[] = []
        for (const segment of rawValue.split(';')) {
          const trimmed = segment.trim()
          if (!trimmed) continue
          const eqIdx = trimmed.indexOf('=')
          if (eqIdx <= 0) {
            rewrittenPairs.push(trimmed)
            continue
          }
          const name = trimmed.slice(0, eqIdx).trim()
          const val = trimmed.slice(eqIdx + 1).trim()
          const entry = this.cookiesByPlaceholder.get(val)
          if (entry) {
            if (grantAllowed && entry.allowedOrigins.has(targetOrigin) && entry.name === name) {
              rewrittenPairs.push(`${name}=${entry.realValue}`)
            }
            // Off-origin or mismatched cookie name: strip placeholder fail-closed (never leak!).
            continue
          }
          if (val.startsWith(BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX)) {
            // Unknown or stale placeholder: strip fail-closed.
            continue
          }
          // Preserve non-HttpOnly SPA cookies untouched.
          rewrittenPairs.push(`${name}=${val}`)
        }
        if (rewrittenPairs.length > 0) {
          out[rawKey] = rewrittenPairs.join('; ')
        }
        continue
      }

      if (lower === 'authorization') {
        const trimmed = rawValue.trim()
        const schemeMatch = AUTH_SCHEME_RE.exec(trimmed)
        const candidateToken = schemeMatch ? schemeMatch[2]!.trim() : trimmed
        const entry = this.authByToken.get(candidateToken)
        if (entry) {
          if (grantAllowed && entry.allowedOrigins.has(targetOrigin)) {
            out[rawKey] = entry.realValue
          }
          // Off-origin or grant-denied: strip Authorization header fail-closed!
          continue
        }
        if (trimmed.includes(BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX)) {
          // Unknown or stale placeholder: strip fail-closed.
          continue
        }
        // Preserve client-rotated SPA Authorization headers untouched.
        out[rawKey] = rawValue
        continue
      }

      const custom = this.customByPlaceholder.get(rawValue.trim())
      if (custom) {
        if (
          grantAllowed &&
          custom.headerName === lower &&
          custom.allowedOrigins.has(targetOrigin)
        ) {
          out[rawKey] = custom.realValue
        }
        // Off-origin or mismatched header name: strip fail-closed.
        continue
      }
      if (rawValue.includes(BROWSER_CUSTOM_HEADER_PLACEHOLDER_PREFIX)) {
        // Unknown, stale, or embedded custom placeholder: strip fail-closed.
        continue
      }

      // Never substitute placeholders into arbitrary non-credential headers; strip if off-origin.
      let safeValue = rawValue
      if (safeValue.includes(BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX)) {
        for (const [placeholder, entry] of this.cookiesByPlaceholder.entries()) {
          if (
            safeValue.includes(placeholder) &&
            (!grantAllowed || !entry.allowedOrigins.has(targetOrigin))
          ) {
            safeValue = safeValue.split(placeholder).join('[stripped]')
          }
        }
      }
      if (safeValue.includes(BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX)) {
        for (const [token, entry] of this.authByToken.entries()) {
          if (
            safeValue.includes(token) &&
            (!grantAllowed || !entry.allowedOrigins.has(targetOrigin))
          ) {
            safeValue = safeValue.split(token).join('[stripped]')
          }
        }
      }
      out[rawKey] = safeValue
    }
    return out
  }

  hasPlaceholder(token: string): boolean {
    const trimmed = token.trim()
    if (this.cookiesByPlaceholder.has(trimmed)) return true
    if (this.customByPlaceholder.has(trimmed)) return true
    const schemeMatch = AUTH_SCHEME_RE.exec(trimmed)
    const candidate = schemeMatch ? schemeMatch[2]!.trim() : trimmed
    return this.authByToken.has(candidate)
  }

  clear(): void {
    this.customByPlaceholder.clear()
    this.customPlaceholderIndex.clear()
    this.cookiesByPlaceholder.clear()
    this.cookiePlaceholderIndex.clear()
    this.authByToken.clear()
    this.authTokenIndex.clear()
  }
}

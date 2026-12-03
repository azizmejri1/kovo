/**
 * Persona session seeding primitives for scoped browser contexts.
 *
 * - Storage hydration init scripts (origin-locked) plus a content fingerprint so a pooled context
 *   created with a pre-refresh token is retired instead of re-seeding the stale token on `goto()`.
 * - Cookie normalization for Playwright `context.addCookies`: epoch-ms `expires` -> Unix seconds,
 *   `SameSite=None` without `Secure` repaired (Chromium otherwise rejects the WHOLE batch), and vault
 *   domain cookies (leading `.` stripped) re-dotted only for strict subdomains of the cookie domain.
 */
import { createHash } from 'node:crypto'
import { isIpLiteralHost } from '../../public-suffix.ts'
import type { BrowserSeedCookie, BrowserSessionBundle } from './scoped-browser.ts'

/** Wrap any storage hydration script so it executes ONLY when `window.location.origin === targetOrigin`. */
export function originLockInitScript(script: string, targetOrigin: string): string {
  const originJson = JSON.stringify(targetOrigin)
  return `(() => {
  try {
    if (window.location.origin !== ${originJson}) return;
  } catch { return; }
  ${script}
})();`
}

export function seedStorageInitScript(bundle: BrowserSessionBundle | null, origin: string): string | null {
  if (!bundle) return null
  if (bundle.initScript) {
    return originLockInitScript(bundle.initScript, origin)
  }
  const local = bundle.localStorage ?? {}
  const session = bundle.sessionStorage ?? {}
  if (Object.keys(local).length === 0 && Object.keys(session).length === 0) return null
  const payload = JSON.stringify({ origin, local, session })
  return `(() => {
  try {
    const seed = ${payload};
    if (window.location.origin !== seed.origin) return;
    const apply = (store, entries) => {
      for (const key of Object.keys(entries || {})) {
        try { if (store.getItem(key) === null) store.setItem(key, entries[key]); } catch {}
      }
    };
    apply(window.localStorage, seed.local);
    apply(window.sessionStorage, seed.session);
  } catch {}
})();`
}

/**
 * Strictly filter bundle cookies to those applicable to `targetOrigin` (H9):
 * - Host-only cookies (no leading `.`) require exact hostname match.
 * - Domain cookies (leading `.`) require domain or subdomain match (never IP suffix matches).
 * - `Secure` cookies are never hydrated onto plaintext `http:` origins.
 */
export function filterCookiesForOrigin(
  cookies: readonly BrowserSeedCookie[],
  targetOrigin: string,
): BrowserSeedCookie[] {
  let parsed: URL
  try {
    parsed = new URL(targetOrigin)
  } catch {
    return []
  }
  const targetHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '')
  const isHttps = parsed.protocol === 'https:'
  const targetIsIp = isIpLiteralHost(targetHost)

  return cookies.filter(cookie => {
    if (!cookie.name || !cookie.domain) return false
    if (cookie.secure && !isHttps) return false
    const rawDomain = cookie.domain.trim().toLowerCase().replace(/^\[|\]$/g, '')
    if (!rawDomain) return false
    if (rawDomain.startsWith('.')) {
      const base = rawDomain.slice(1)
      if (!base || targetIsIp || isIpLiteralHost(base)) {
        return targetHost === base
      }
      return targetHost === base || targetHost.endsWith(`.${base}`)
    }
    return targetHost === rawDomain
  })
}

/** Stable, non-secret fingerprint of a storage seed script (`none` when there is nothing to seed). */
export function storageSeedFingerprint(seedScript: string | null): string {
  if (!seedScript) return 'none'
  return createHash('sha256').update(seedScript).digest('hex').slice(0, 16)
}

/** Pooled-context key `<baseKey>::seed:<fingerprint>` plus the storage seed script baked into that context. */
export function seededPoolKey(baseKey: string, bundle: BrowserSessionBundle | null, origin: string): { key: string; storageSeed: string | null } {
  const storageSeed = seedStorageInitScript(bundle, origin)
  return { key: `${baseKey}::seed:${storageSeedFingerprint(storageSeed)}`, storageSeed }
}

/**
 * Vault cookie records store domains without the leading dot and apply them to subdomains. When the
 * target host is a strict subdomain of such a domain, restore the dot so Playwright treats it as a
 * domain cookie; an exact-host match stays host-only so it never leaks to unrelated sibling subdomains.
 */
export function alignSeedCookieDomain<T extends { domain: string }>(cookie: T, origin: string): T {
  const domain = cookie.domain.trim().toLowerCase()
  if (!domain || domain.startsWith('.')) return cookie
  let host: string
  try { host = new URL(origin).hostname.toLowerCase().replace(/^\[|\]$/g, '') } catch { return cookie }
  if (host === domain || isIpLiteralHost(host) || isIpLiteralHost(domain) || !domain.includes('.')) return cookie
  return host.endsWith(`.${domain}`) ? { ...cookie, domain: `.${domain}` } : cookie
}

/**
 * Normalize one cookie for Playwright `context.addCookies` on `origin`; returns `null` for an
 * already-expired cookie. `expires` is accepted in epoch ms (`> 1e11`) or Unix seconds.
 */
export function toPlaywrightSeedCookie<T extends BrowserSeedCookie>(cookie: T, origin: string, nowMs = Date.now()): T | null {
  const { expires: rawExpires, ...rest } = cookie
  let expires: number | undefined
  if (typeof rawExpires === 'number' && Number.isFinite(rawExpires) && rawExpires > 0) {
    expires = Math.floor(rawExpires > 1e11 ? rawExpires / 1000 : rawExpires)
    if (expires * 1000 <= nowMs) return null
  }
  let https = false
  try { https = new URL(origin).protocol === 'https:' } catch { https = false }
  let secure = cookie.secure === true
  let sameSite = cookie.sameSite
  if (sameSite === 'None' && !secure) {
    if (https) secure = true
    else sameSite = 'Lax'
  }
  return {
    ...(rest as T),
    secure,
    ...(sameSite ? { sameSite } : {}),
    ...(expires !== undefined ? { expires } : {}),
  }
}

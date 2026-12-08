/**
 * Browser-session host/origin admission, Chromium launch options, and refresh-time storage
 * scoping (split from `browser-session-auth.ts`).
 */
import { canonicalPathAndQuery, normalizeScopeOrigin } from '../../core/scope/policy.ts'
import {
  isIpLiteralHost,
  isMultiTenantPublicSuffix,
  isPublicSuffixHost,
  normalizeHostname,
  registrableDomain,
} from '../../public-suffix.ts'
import {
  buildChromiumLaunchArgs,
  buildPlaywrightChromiumLaunchOptions,
  isInsecureNoSandboxEnabled,
  launchPlaywrightChromium,
} from '../browser/launch.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import { classifyDetailedAddress, isLoopbackLiteral } from '../egress/gateway.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightBrowserLike,
} from './browser-session-auth-types.ts'
import { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'

// ---------------------------------------------------------------------------
// Helpers: Validation, Proxy Setup & Chromium Launch
// ---------------------------------------------------------------------------

export function assertAllowedBrowserHost(
  hostname: string,
  allowLocalLab: boolean,
  label: string,
): void {
  const host = normalizeHostname(hostname)
  if (!host) {
    throw new Error(`${label} must include a valid hostname.`)
  }
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    (isIpLiteralHost(host) && classifyDetailedAddress(host) === 'metadata_or_link_local')
  ) {
    throw new Error(`${label} cannot target cloud metadata or link-local addresses.`)
  }
  if (allowLocalLab) return
  if (
    isLoopbackLiteral(host) ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error(`${label} cannot target loopback or local hosts for public projects.`)
  }
  if (isIpLiteralHost(host)) {
    const cls = classifyDetailedAddress(host)
    if (cls !== 'public') {
      throw new Error(
        `${label} cannot target loopback, private, or non-public IP addresses for public projects.`,
      )
    }
  }
}

export function normalizeTargetOrigin(raw: string, allowLocalLab: boolean): URL {
  let parsed: URL
  try {
    parsed = new URL(raw.trim())
  } catch {
    throw new Error('targetOrigin must be a valid HTTP(S) origin.')
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('targetOrigin must use http:// or https://.')
  }
  if (parsed.username || parsed.password) {
    throw new Error('targetOrigin must not contain embedded credentials.')
  }
  if (parsed.protocol === 'http:' && !allowLocalLab) {
    throw new Error('Plaintext HTTP targetOrigin is blocked for public projects.')
  }
  assertAllowedBrowserHost(parsed.hostname, allowLocalLab, 'targetOrigin')
  return parsed
}

export function browserSessionChromiumArgs(
  options: { insecureNoSandbox?: boolean; env?: NodeJS.ProcessEnv } = {},
): string[] {
  return buildChromiumLaunchArgs({
    insecureNoSandbox: options.insecureNoSandbox ?? isInsecureNoSandboxEnabled(options.env),
  })
}

/**
 * Build Playwright `chromium.launch(...)` options for browser-session capture and refresh.
 * Delegates to the single authoritative Chromium launch builder in `src/server/chromium-launch.ts`.
 */
export function buildBrowserSessionChromiumLaunchOptions(
  options: { insecureNoSandbox?: boolean; env?: NodeJS.ProcessEnv } = {},
): BrowserSessionChromiumLaunchOptions {
  const base = buildPlaywrightChromiumLaunchOptions(options)
  return {
    ...base,
    args: browserSessionChromiumArgs({ insecureNoSandbox: !base.chromiumSandbox }),
  }
}

export function validateAndNormalizeOriginEntry(
  raw: string,
  allowLocalLab: boolean,
  label: string,
  strict: boolean,
): string | null {
  let parsed: URL
  try {
    parsed = new URL(raw.trim())
  } catch {
    if (strict) throw new Error(`${label} entry "${raw}" must be a valid HTTP(S) origin.`)
    return null
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    if (strict) throw new Error(`${label} entry "${raw}" must use http:// or https://.`)
    return null
  }
  if (parsed.username || parsed.password) {
    if (strict) throw new Error(`${label} entry "${raw}" must not contain embedded credentials.`)
    return null
  }
  if (parsed.protocol === 'http:' && !allowLocalLab) {
    if (strict)
      throw new Error(`Plaintext HTTP ${label} entry "${raw}" is blocked for public projects.`)
    return null
  }
  try {
    assertAllowedBrowserHost(parsed.hostname, allowLocalLab, label)
  } catch (err) {
    if (strict) throw err
    return null
  }
  return normalizeScopeOrigin(parsed.origin)
}

/**
 * Return the exact `apex <-> www.` sibling origin for a first-party registrable domain origin
 * (e.g. `https://dyad.sh` <-> `https://www.dyad.sh`), or `null` for IP literals, localhost,
 * public suffixes, multi-tenant PaaS suffixes (`vercel.app`, `github.io`, …), or non-apex subdomains.
 */
export function wwwSiblingOrigin(rawOrigin: string): string | null {
  let parsed: URL
  try {
    parsed = new URL(rawOrigin.trim())
  } catch {
    return null
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null
  const host = normalizeHostname(parsed.hostname)
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    isIpLiteralHost(host) ||
    isPublicSuffixHost(host) ||
    isMultiTenantPublicSuffix(host)
  ) {
    return null
  }
  const apex = registrableDomain(host)
  if (!apex) return null
  let siblingHost: string | null = null
  if (host === apex) {
    siblingHost = `www.${apex}`
  } else if (host === `www.${apex}`) {
    siblingHost = apex
  }
  if (!siblingHost) return null
  const defaultPort = parsed.protocol === 'https:' ? '443' : '80'
  const port = parsed.port && parsed.port !== defaultPort ? `:${parsed.port}` : ''
  return `${parsed.protocol}//${siblingHost}${port}`
}

/**
 * Determine whether a cookie's `domain` applies to at least one origin in `allowedOrigins`.
 * Rejects public suffixes (e.g. `.com`, `.co.uk`, `.github.io`) so broad cookies can never match.
 */
export function cookieMatchesAllowedOrigins(
  cookieDomain: string,
  allowedOrigins: ReadonlySet<string>,
): boolean {
  const cleanCookie = normalizeHostname(cookieDomain.replace(/^\.+/, ''))
  if (!cleanCookie) return false
  if (!isIpLiteralHost(cleanCookie) && isPublicSuffixHost(cleanCookie)) return false
  for (const origin of allowedOrigins) {
    let originHost: string
    try {
      originHost = normalizeHostname(new URL(origin).hostname)
    } catch {
      continue
    }
    if (!originHost) continue
    if (isIpLiteralHost(originHost) || isIpLiteralHost(cleanCookie)) {
      if (originHost === cleanCookie) return true
    } else if (originHost === cleanCookie || originHost.endsWith(`.${cleanCookie}`)) {
      return true
    }
  }
  return false
}

/**
 * R3-H-3: Strip third-party cookies (and out-of-scope localStorage origins) from `storageState`
 * before seeding a refresher browser context, unless `allowThirdPartyCookies: true` is opted in.
 */
export function filterStorageStateForRefresh(
  storageState: PlaywrightStorageState,
  options: {
    allowedOrigins: ReadonlySet<string>
    allowThirdPartyCookies?: boolean | undefined
  },
): {
  storageState: PlaywrightStorageState
  droppedCookiesCount: number
  droppedOriginsCount: number
} {
  const { allowedOrigins, allowThirdPartyCookies = false } = options
  const keptCookies = allowThirdPartyCookies
    ? [...storageState.cookies]
    : storageState.cookies.filter(c => cookieMatchesAllowedOrigins(c.domain, allowedOrigins))
  const keptOrigins = storageState.origins.filter(entry => {
    const normalized = normalizeScopeOrigin(entry.origin)
    return Boolean(normalized && allowedOrigins.has(normalized))
  })
  return {
    storageState: {
      cookies: keptCookies,
      origins: keptOrigins,
    },
    droppedCookiesCount: storageState.cookies.length - keptCookies.length,
    droppedOriginsCount: storageState.origins.length - keptOrigins.length,
  }
}

function normalizePathnameForMatch(pathname: string): string {
  const trimmed = pathname.trim()
  if (!trimmed || trimmed === '/') return '/'
  return trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed
}

/**
 * R3-H-3: Check whether `verifyPath` on `targetOrigin` matches any path or URL known to have
 * been modified by the active run (preventing automated JS refresh on stored-XSS / mutated routes).
 */
export function isVerifyPathModifiedByRun(
  verifyPath: string,
  targetOrigin: string,
  modifiedPaths: readonly string[] | ReadonlySet<string>,
): boolean {
  if (modifiedPaths == null) {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing automated browser session refresh: modifiedPaths is required.',
      'VERIFY_PATH_MODIFIED',
    )
  }
  const entries = Array.isArray(modifiedPaths) ? modifiedPaths : [...modifiedPaths]
  if (entries.length === 0) return false
  const canonicalVerify = canonicalPathAndQuery(verifyPath) ?? verifyPath
  const verifyPathname = normalizePathnameForMatch(canonicalVerify.split('?', 1)[0] ?? '/')
  const normalizedTargetOrigin = normalizeScopeOrigin(targetOrigin)

  for (const rawEntry of entries) {
    if (typeof rawEntry !== 'string') continue
    const trimmed = rawEntry.trim()
    if (!trimmed) continue
    let candidatePath = trimmed
    if (/^https?:\/\//i.test(trimmed)) {
      try {
        const parsed = new URL(trimmed)
        const entryOrigin = normalizeScopeOrigin(parsed.origin)
        if (!entryOrigin || !normalizedTargetOrigin || entryOrigin !== normalizedTargetOrigin)
          continue
        candidatePath = `${parsed.pathname}${parsed.search}`
      } catch {
        continue
      }
    }
    if (candidatePath.endsWith('/*') || candidatePath.endsWith('/**')) {
      const prefix = normalizePathnameForMatch(candidatePath.replace(/\/\*+$/, ''))
      if (prefix === '/' || verifyPathname === prefix || verifyPathname.startsWith(`${prefix}/`)) {
        return true
      }
      continue
    }
    const canonicalEntry = canonicalPathAndQuery(candidatePath) ?? candidatePath
    if (canonicalEntry === canonicalVerify) return true
    const entryPathname = normalizePathnameForMatch(canonicalEntry.split('?', 1)[0] ?? '/')
    if (entryPathname === verifyPathname) return true
  }
  return false
}

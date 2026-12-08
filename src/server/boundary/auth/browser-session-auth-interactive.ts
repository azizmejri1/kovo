/**
 * Interactive login capture helpers: request observation, navigation error surfacing, captured
 * origin classification, and capture summaries (split from `browser-session-auth.ts`).
 */
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import {
  isMultiTenantPublicSuffix,
  normalizeHostname,
  registrableApex,
} from '../../public-suffix.ts'
import type { BrowserStorageBundle, PlaywrightStorageState } from '../custody/vault.ts'
import {
  validateAndNormalizeOriginEntry,
  wwwSiblingOrigin,
} from './browser-session-auth-origins.ts'
import type { CaptureSummary, InteractiveCaptureMetadata } from './browser-session-auth-types.ts'
import { OBSERVABLE_AUTH_HEADER_RE } from './browser-session-headers.ts'

// ---------------------------------------------------------------------------
// Interactive Human Sign-In Egress (Separate from Strict Unattended Refresher)
// ---------------------------------------------------------------------------

const AUTH_SUBDOMAIN_LABEL_RE =
  /^(?:clerk|auth|sso|accounts?|login|signin|sign-in|id|idp|oauth|oauth2|fapi|identity|sts)\./i

export function formatInteractiveNavigationError(err: unknown, attemptedUrl: string): string {
  const raw = err instanceof Error ? err.message : String(err ?? '')
  const firstLine = raw.split('\n')[0]?.trim() || 'Navigation failed.'
  if (/ERR_TUNNEL_CONNECTION_FAILED/i.test(firstLine)) {
    return `Could not connect to ${attemptedUrl} through the security proxy (ERR_TUNNEL_CONNECTION_FAILED). Check that the hostname resolves to a public address or try another host.`
  }
  if (/ERR_NAME_NOT_RESOLVED/i.test(firstLine)) {
    return `Could not resolve hostname for ${attemptedUrl} (ERR_NAME_NOT_RESOLVED). Check the URL in the address bar.`
  }
  if (/ERR_CONNECTION_REFUSED/i.test(firstLine)) {
    return `Connection refused by ${attemptedUrl} (ERR_CONNECTION_REFUSED). Verify the target server is reachable.`
  }
  if (/ERR_CERT_|ERR_SSL_/i.test(firstLine)) {
    return `TLS/certificate error while loading ${attemptedUrl}.`
  }
  if (/Timeout|ERR_TIMED_OUT/i.test(firstLine)) {
    return `Timed out while loading ${attemptedUrl}. You can retry or enter another URL in the address bar.`
  }
  return `Failed to load ${attemptedUrl}: ${firstLine.replace(/^page\.goto:\s*/i, '').slice(0, 220)}`
}

export function createInteractiveRequestObserver(onNavigationOrigin?: (origin: string) => void): {
  observedRequestOrigins: Set<string>
  headersByOrigin: Map<string, Record<string, string>>
  onRequest: (req: unknown) => void
} {
  const observedRequestOrigins = new Set<string>()
  const headersByOrigin = new Map<string, Record<string, string>>()

  const onRequest = (rawReq: unknown) => {
    if (!rawReq || typeof rawReq !== 'object') return
    const req = rawReq as {
      url?: () => string
      headers?: () => Record<string, string>
      isNavigationRequest?: () => boolean
      resourceType?: () => string
    }
    if (typeof req.url !== 'function') return
    let reqUrl: URL
    try {
      reqUrl = new URL(req.url())
    } catch {
      return
    }
    if (reqUrl.protocol !== 'https:' && reqUrl.protocol !== 'http:') return
    const normOrigin = normalizeScopeOrigin(reqUrl.origin)
    if (!normOrigin) return
    observedRequestOrigins.add(normOrigin)

    // Record intermediate 302/308 document redirect hops (e.g. apex -> www. and app -> IdP -> callback)
    // that Chromium's `framenavigated` event skips because only the final committed document fires it.
    const isDocNav =
      (typeof req.isNavigationRequest === 'function' && req.isNavigationRequest()) ||
      (typeof req.resourceType === 'function' && req.resourceType() === 'document')
    if (isDocNav) {
      onNavigationOrigin?.(normOrigin)
    }

    if (typeof req.headers !== 'function') return
    const hdrs = req.headers()
    for (const [name, value] of Object.entries(hdrs)) {
      if (!OBSERVABLE_AUTH_HEADER_RE.test(name)) continue
      const trimmed = typeof value === 'string' ? value.trim() : ''
      if (!trimmed || /[\r\n\0]/.test(trimmed)) continue
      const canonical = name.toLowerCase() === 'authorization' ? 'Authorization' : name
      let bucket = headersByOrigin.get(normOrigin)
      if (!bucket) {
        bucket = {}
        headersByOrigin.set(normOrigin, bucket)
      }
      bucket[canonical] = trimmed
    }
  }

  return { observedRequestOrigins, headersByOrigin, onRequest }
}

export async function detectInteractiveProxyResponseError(
  response: unknown,
  attemptedUrl: string,
): Promise<string | null> {
  if (!response || typeof response !== 'object') return null
  const res = response as {
    status?: () => number
    headers?: () => Record<string, string>
    text?: () => Promise<string>
  }
  const status = typeof res.status === 'function' ? res.status() : 0
  const headers = typeof res.headers === 'function' ? res.headers() : {}
  const deniedCode = Object.entries(headers).find(
    ([k]) => k.toLowerCase() === 'x-kovo-egress-denied',
  )?.[1]
  if (!deniedCode) return null
  const bodyText =
    typeof res.text === 'function' ? (await res.text().catch(() => '')).trim().slice(0, 220) : ''
  if (deniedCode === 'upstream_error' || status === 502 || status === 504) {
    return `Failed to load ${attemptedUrl}: ${bodyText || 'Upstream connection failed (connection refused or unreachable).'} (HTTP ${status || 502})`
  }
  return `Blocked while loading ${attemptedUrl}: ${bodyText || deniedCode} (HTTP ${status || 403})`
}

/**
 * Classify origins visited/observed during interactive sign-in into:
 * - `verifyOrigin` + `verifyPath`: exact signed-in origin & path (e.g. `https://academy.dyad.sh` + `/dashboard`)
 * - `capturedAppOrigins`: visited first-party app origins (same apex or initial allowlist)
 * - `capturedIdpOrigins`: visited auth/IdP origins approved by the human operator during sign-in
 *
 * `isKnownHostedIdpHost` is the facade-owned hosted-IdP suffix predicate (`classifyInteractiveCapturedOrigins`).
 */
export function classifyCapturedOriginsWithIdpHosts(
  isKnownHostedIdpHost: (hostname: string) => boolean,
  params: {
    targetOrigin: string
    initialAllowedOrigins?: readonly string[]
    finalUrl: string
    visitedDocOrigins: ReadonlySet<string>
    observedRequestOrigins?: ReadonlySet<string>
    storageState?: PlaywrightStorageState | undefined
    allowLocalLab: boolean
  },
): InteractiveCaptureMetadata {
  const {
    targetOrigin,
    initialAllowedOrigins = [],
    finalUrl,
    visitedDocOrigins,
    observedRequestOrigins = new Set<string>(),
    storageState,
    allowLocalLab,
  } = params

  const fallbackOrigin = normalizeScopeOrigin(targetOrigin) ?? targetOrigin
  let verifyOrigin = fallbackOrigin
  let verifyPath = '/'

  try {
    const parsedFinal = new URL(finalUrl)
    if (parsedFinal.protocol === 'https:' || (allowLocalLab && parsedFinal.protocol === 'http:')) {
      const normalizedFinal = validateAndNormalizeOriginEntry(
        parsedFinal.origin,
        allowLocalLab,
        'verifyOrigin',
        false,
      )
      if (normalizedFinal) {
        verifyOrigin = normalizedFinal
        const rawPath = `${parsedFinal.pathname || '/'}${parsedFinal.search || ''}`
        verifyPath =
          rawPath.startsWith('/') && !rawPath.startsWith('//') ? rawPath.slice(0, 512) : '/'
      }
    }
  } catch {
    // Keep fallbackOrigin + '/'
  }

  const initialAppSet = new Set<string>([fallbackOrigin])
  for (const raw of initialAllowedOrigins) {
    const norm = validateAndNormalizeOriginEntry(raw, allowLocalLab, 'originAllowlist', false)
    if (norm) initialAppSet.add(norm)
  }

  const appApexes = new Set<string>()
  const addApex = (origin: string) => {
    try {
      const host = normalizeHostname(new URL(origin).hostname)
      if (!host || isMultiTenantPublicSuffix(host)) return
      const apex = registrableApex(host)
      if (apex) appApexes.add(apex)
    } catch {
      /* ignore */
    }
  }
  addApex(verifyOrigin)
  for (const o of initialAppSet) addApex(o)

  const isAuthSubdomainOfApp = (origin: string): boolean => {
    try {
      const host = normalizeHostname(new URL(origin).hostname)
      const apex = registrableApex(host)
      if (!apex || !appApexes.has(apex) || host === apex) return false
      return AUTH_SUBDOMAIN_LABEL_RE.test(host)
    } catch {
      return false
    }
  }

  const isFirstPartyAppOrigin = (origin: string): boolean => {
    if (origin === verifyOrigin) return true
    if (initialAppSet.has(origin)) return true
    const sib = wwwSiblingOrigin(origin)
    if (sib && (sib === verifyOrigin || initialAppSet.has(sib))) return true
    if (isAuthSubdomainOfApp(origin)) return false
    try {
      const host = normalizeHostname(new URL(origin).hostname)
      if (!host || isMultiTenantPublicSuffix(host)) return false
      const apex = registrableApex(host)
      if (apex && appApexes.has(apex)) return true
    } catch {
      /* ignore */
    }
    return false
  }

  const appOriginsSet = new Set<string>([verifyOrigin])
  const idpOriginsSet = new Set<string>()

  const normalizedDocOrigins: string[] = []
  for (const raw of visitedDocOrigins) {
    const norm = validateAndNormalizeOriginEntry(raw, allowLocalLab, 'visitedOrigins', false)
    if (norm) normalizedDocOrigins.push(norm)
  }

  for (const origin of normalizedDocOrigins) {
    if (isFirstPartyAppOrigin(origin)) {
      appOriginsSet.add(origin)
    } else {
      idpOriginsSet.add(origin)
    }
  }

  // Also detect embedded/XHR auth origins (e.g. Clerk FAPI `clerk.dyad.sh`, `*.clerk.accounts.dev`,
  // Auth0, Supabase, Firebase, Google/Microsoft OAuth) seen during the login flow.
  const storageOrigins = new Set<string>()
  for (const entry of storageState?.origins ?? []) {
    const norm = validateAndNormalizeOriginEntry(
      entry.origin,
      allowLocalLab,
      'storageOrigins',
      false,
    )
    if (norm) storageOrigins.add(norm)
  }
  const candidateAuthOrigins = new Set<string>([...observedRequestOrigins, ...storageOrigins])
  for (const raw of candidateAuthOrigins) {
    const norm = validateAndNormalizeOriginEntry(raw, allowLocalLab, 'idpOrigins', false)
    if (!norm || appOriginsSet.has(norm)) continue
    let host = ''
    try {
      host = normalizeHostname(new URL(norm).hostname)
    } catch {
      continue
    }
    if (isAuthSubdomainOfApp(norm) || isKnownHostedIdpHost(host)) {
      idpOriginsSet.add(norm)
    }
  }

  // Ensure verifyOrigin is always first in capturedAppOrigins.
  const capturedAppOrigins = [
    verifyOrigin,
    ...[...appOriginsSet].filter(o => o !== verifyOrigin).sort(),
  ]
  const capturedIdpOrigins = [...idpOriginsSet].filter(o => !appOriginsSet.has(o)).sort()

  return {
    verifyOrigin,
    verifyPath,
    capturedAppOrigins,
    capturedIdpOrigins,
  }
}

export function summarizeBrowserStorageBundle(
  bundle: BrowserStorageBundle,
  metadata?: Partial<InteractiveCaptureMetadata>,
): CaptureSummary {
  const originSet = new Set<string>()
  for (const entry of bundle.storageState.origins) {
    if (entry.origin) originSet.add(entry.origin)
  }
  const headerNames = Object.keys(bundle.observedHeaders ?? {}).sort()
  const verifyOrigin = metadata?.verifyOrigin || bundle.targetOrigin
  const verifyPath =
    metadata?.verifyPath &&
    metadata.verifyPath.startsWith('/') &&
    !metadata.verifyPath.startsWith('//')
      ? metadata.verifyPath
      : '/'
  const capturedAppOrigins =
    metadata?.capturedAppOrigins && metadata.capturedAppOrigins.length > 0
      ? [...new Set(metadata.capturedAppOrigins)]
      : [verifyOrigin]
  const capturedIdpOrigins = metadata?.capturedIdpOrigins
    ? [...new Set(metadata.capturedIdpOrigins)]
    : []
  return {
    targetOrigin: bundle.targetOrigin,
    capturedAt: bundle.capturedAt,
    cookieCount: bundle.storageState.cookies.length,
    originCount: bundle.storageState.origins.length,
    origins: [...originSet].sort(),
    headerNames,
    hasAuthorizationHeader: Boolean(bundle.observedHeaders?.Authorization),
    verifyOrigin,
    verifyPath,
    capturedAppOrigins,
    capturedIdpOrigins,
  }
}

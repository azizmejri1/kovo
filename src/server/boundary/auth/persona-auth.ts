/**
 * Persona authentication facade: `PersonaAuthManager` (credential transport, target validation, adapter
 * dispatch, session pool + run refresher lifecycle) and the provider-specific pieces that stay beside it.
 * Strategy and helper bodies live in the `persona-auth-*.ts` sub-modules; every historical export of this
 * module is re-exported here unchanged.
 */

import type { AuthAdapterContext, AuthAdapterRegistry, AuthStrategyHost, CredentialAuthRequest } from './spi.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  EphemeralPersonaSessionHandle,
  EphemeralSessionBootstrapOptions,
  PersonaAuthStrategyDeps,
  PersonaSessionClone,
  PersonaSessionPoolOptions,
  PersonaSessionRegistration,
  PlaywrightFormBrowserLike,
  RunRefresherControllerEntry,
  ValidatedCredentialTarget,
} from './persona-auth-types.ts'
import type { BrowserSessionChromiumLaunchOptions, PlaywrightBrowserLike } from './browser-session-auth.ts'
import { extractScrubbableCookieMapNeedles, isBrowserSessionConfig, normalizeClerkClientCookie, resolveRunPersonas, writePersonaSessionFile } from '../custody/vault.ts'
import type { BrowserSessionLoginConfig, MintedPersonaSession, PersonaCookieRecord, PersonaStorageSnapshot, ResolvedPersona } from '../custody/vault.ts'
import { defaultCustodyVault } from '../custody/spi.ts'
import type { CustodyVault } from '../custody/spi.ts'
import { defaultEgressBoundary } from '../egress/spi.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import { EgressDeniedError, classifyAddress, defaultResolveHost, isLoopbackLiteral, warnIfEnvProxyEnabled } from '../egress/gateway.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { KillSwitchTrippedError, globalKillSwitch } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { mintedSessionToIsolatedResult, resolveIsolatedPersonaTarget } from '../../broker-session-isolation.ts'
import type { IsolatedPersonaSession } from '../../broker-session-isolation.ts'
import type { PersonaLoginAdapter, PersonaLoginConfig } from '../../../domain.ts'
import { PersonaSessionPool, normalizePoolRunId, personaPoolKey } from './persona-auth-pool.ts'
import { bootstrapEphemeralPersonaSessions, startPersonaRunRefreshers } from './persona-auth-refresh.ts'
import type { PersonaRunRefresherHost } from './persona-auth-refresh.ts'
import { detectSoft200SessionExpiry, poolRefreshToReauthOutcome, reauthErrorClass, reauthSucceeded } from './session-expiry.ts'
import type { ReauthOutcome, SessionExpiryResponseInput, SessionExpirySignal } from './session-expiry.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import type { ScopeEvaluator } from '../../core/scope/spi.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { and, desc, eq, inArray, notInArray } from 'drizzle-orm'
import { brokerExchanges, projectAssets, runs } from '../../storage/schema.ts'
import { buildImportedBundle, cookiesToHeader, extractSetCookies, isOriginInScope, storageStateCookieToRecord } from './persona-auth-cookies.ts'
import {
  checkResponseForCaptchaOrMfa,
  createClerkTokenMinter,
  decodeClerkPublishableKey,
  decodeJwtPayload,
  decodeJwtPayloadObject,
  extractBearerToken,
  getJsonPath,
  isJwtTokenCharCode,
  rejectUnexpectedRedirect,
  sanitizeErrorText,
} from './persona-auth-tokens.ts'
import { clerkFapiAllowlist, clerkLoginStrategy, isClerkCredentialHost, oidcLoginStrategy, resolveClerkFapiOrigin } from './persona-auth-login.ts'
import { collectRunModifiedPaths } from './run-modified-paths.ts'
import { credentialOriginHeaders } from './persona-cookie-jar.ts'
import { defaultAuthAdapterRegistry } from './registry.ts'
import { isCredentialScopeHost, normalizeHostname } from '../../public-suffix.ts'
import { latestPersonaRefreshToken, personaRefreshFlightKey, recordPersonaRefreshToken, runPersonaRefreshFlight } from './persona-refresh-flight.ts'
import { browserSessionLoginStrategy, formLoginStrategy, launchDefaultChromium } from './persona-auth-browser.ts'

export {
  PersonaAuthError,
  type AuthenticateResult,
  type EphemeralPersonaSessionHandle,
  type EphemeralSessionBootstrapOptions,
  type FormChromiumLaunchOptions,
  type PersonaAuthErrorCode,
  type PersonaSessionClone,
  type PersonaSessionPoolOptions,
  type PersonaSessionRefreshOptions,
  type PersonaSessionRefreshOutcome,
  type PersonaSessionRegistration,
  type PlaywrightFormBrowserLike,
} from './persona-auth-types.ts'
export {
  decodeClerkPublishableKey,
  generateTotp,
  normalizeTotpSeed,
} from './persona-auth-tokens.ts'
export {
  isHostInScope,
  isOriginInScope,
} from './persona-auth-cookies.ts'
export {
  PersonaSessionCloneImpl,
  PersonaSessionPool,
  personaPoolKey,
} from './persona-auth-pool.ts'
export {
  isClerkCredentialHost,
} from './persona-auth-login.ts'
export {
  buildFormChromiumLaunchOptions,
  formChromiumLaunchArgs,
  launchDefaultChromium,
} from './persona-auth-browser.ts'
export { cookieRecordsFromHeader } from './persona-cookie-jar.ts'
export {
  formatChromiumSandboxError,
  isChromiumSandboxFailure,
  isInsecureNoSandboxEnabled,
  launchPlaywrightChromium,
  type ChromiumPlaywrightLauncher,
  type PlaywrightChromiumLaunchOptions,
} from '../browser/launch.ts'

export { classifyAddress, createPinnedLookup } from '../egress/gateway.ts'
export type { AddressClass } from '../egress/gateway.ts'
export { registrableDomain } from '../../public-suffix.ts'

export interface PersonaAuthManagerOptions {
  /**
   * Transport override for tests/embedders. When supplied without `resolveHost`, Kovo cannot
   * observe or pin that transport's DNS, so the injector owns the pinning contract. Production
   * (default fetch) always resolves and connects to the validated address.
   */
  fetchImpl?: typeof fetch
  launchBrowser?: (pinnedHosts?: ReadonlyMap<string, readonly string[]>) => Promise<PlaywrightFormBrowserLike>
  /** Injectable Chromium launcher for universal `browser_session` refresh (deterministic contract tests). */
  launchBrowserSession?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>
  timeoutMs?: number
  /** Minimum interval between broker-invoked 401 re-auths per persona (default 60s). */
  reauthMinIntervalMs?: number
  /** Injectable DNS resolver for deterministic SSRF/rebinding checks in tests. */
  resolveHost?: (hostname: string) => Promise<string[]>
  /** Kill switch checked before every credential/refresh request (defaults to `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
  /** Optional pacing/backoff/circuit options for the owned `PersonaSessionPool`. */
  sessionPoolOptions?: PersonaSessionPoolOptions
  /** Auth strategy registry (defaults to `defaultAuthAdapterRegistry`; override for custom adapters/tests). */
  authAdapters?: AuthAdapterRegistry
  /** Boundary SPIs exposed to adapters (default: canonical egress gateway / custody vault / scope evaluator). */
  egressBoundary?: EgressBoundary
  custodyVault?: CustodyVault
  scopeEvaluator?: ScopeEvaluator
}

const DEFAULT_TIMEOUT_MS = 15_000
const DEFAULT_CLERK_REFRESH_SEC = 35

function mfaAbortMessage(email: string): string {
  return `Authentication aborted: Multi-factor authentication (MFA / second factor) is required for ${email}. Kovo cannot bypass MFA — use a Clerk __client cookie (auto-refresh), a Session Cookie / Bearer persona, or a test account without MFA.`
}

/** Import a Playwright `storageState` object (passkey / hardware-MFA apps). */
export function importStorageState(input: unknown, allowlist: readonly string[]): { session: MintedPersonaSession; origins: string[] } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new PersonaAuthError('AUTH_FAILED', 'storageState must be a JSON object.')
  }
  const rec = input as { cookies?: unknown; origins?: unknown }
  const cookies = Array.isArray(rec.cookies)
    ? rec.cookies.map(storageStateCookieToRecord).filter((cookie): cookie is PersonaCookieRecord => Boolean(cookie))
    : []
  const storageByOrigin = new Map<string, PersonaStorageSnapshot>()
  if (Array.isArray(rec.origins)) {
    for (const entry of rec.origins.slice(0, 64)) {
      if (!entry || typeof entry !== 'object') continue
      const originRec = entry as { origin?: unknown; localStorage?: unknown }
      if (typeof originRec.origin !== 'string') continue
      let origin: string
      try { origin = new URL(originRec.origin).origin } catch { continue }
      const local: Record<string, string> = {}
      if (Array.isArray(originRec.localStorage)) {
        for (const item of originRec.localStorage.slice(0, 256)) {
          if (!item || typeof item !== 'object') continue
          const pair = item as { name?: unknown; value?: unknown }
          if (typeof pair.name === 'string' && typeof pair.value === 'string') local[pair.name] = pair.value
        }
      }
      if (Object.keys(local).length) storageByOrigin.set(origin, { localStorage: local })
    }
  }
  return buildImportedBundle({ cookies, headersByOrigin: new Map(), storageByOrigin, allowlist })
}

const HAR_HEADER_ALLOW = /^(authorization|cookie|x-[a-z0-9-]*csrf[a-z0-9-]*|x-xsrf-token|x-tenant-id|x-org-id|x-organization-id)$/i

/** Import a HAR capture: cookies, Authorization/Cookie, tenant/org/CSRF headers per origin. */
export function importHar(input: unknown, allowlist: readonly string[]): { session: MintedPersonaSession; origins: string[] } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new PersonaAuthError('AUTH_FAILED', 'HAR must be a JSON object.')
  }
  const log = (input as { log?: unknown }).log
  const entries = log && typeof log === 'object' ? (log as { entries?: unknown }).entries : undefined
  if (!Array.isArray(entries)) {
    throw new PersonaAuthError('AUTH_FAILED', 'HAR is missing log.entries.')
  }
  const headersByOrigin = new Map<string, Record<string, string>>()
  const cookies: PersonaCookieRecord[] = []
  for (const entry of entries.slice(0, 5_000)) {
    if (!entry || typeof entry !== 'object') continue
    const request = (entry as { request?: unknown }).request
    if (!request || typeof request !== 'object') continue
    const req = request as { url?: unknown; headers?: unknown; cookies?: unknown }
    if (typeof req.url !== 'string') continue
    let origin: string
    let parsed: URL
    try {
      parsed = new URL(req.url)
      origin = parsed.origin
    } catch {
      continue
    }
    if (isOriginInScope(origin, allowlist)) {
      const headers = headersByOrigin.get(origin) ?? {}
      if (Array.isArray(req.headers)) {
        for (const header of req.headers) {
          if (!header || typeof header !== 'object') continue
          const pair = header as { name?: unknown; value?: unknown }
          if (typeof pair.name !== 'string' || typeof pair.value !== 'string') continue
          if (!HAR_HEADER_ALLOW.test(pair.name)) continue
          headers[pair.name] = pair.value
        }
      }
      if (Object.keys(headers).length) headersByOrigin.set(origin, headers)
    }
    if (Array.isArray(req.cookies)) {
      for (const rawCookie of req.cookies.slice(0, 64)) {
        const cookie = storageStateCookieToRecord({
          ...(rawCookie && typeof rawCookie === 'object' ? rawCookie : {}),
          domain: (rawCookie && typeof rawCookie === 'object' && typeof (rawCookie as { domain?: unknown }).domain === 'string'
            ? (rawCookie as { domain: string }).domain
            : parsed.hostname),
        })
        if (cookie) cookies.push(cookie)
      }
    }
  }
  return buildImportedBundle({ cookies, headersByOrigin, storageByOrigin: new Map(), allowlist })
}

const MAX_PINNED_RESPONSE_BYTES = 2 * 1024 * 1024

/**
 * Test/embedder transport seam only. Production traffic ALWAYS routes through
 * `EgressGateway.egressFetch` (single-resolution DNS pinning + SSRF enforcement).
 */
async function fetchWithInjectedTransport(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  outerSignal?: AbortSignal,
): Promise<Response> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(new Error(`Login request timed out after ${timeoutMs}ms.`)), timeoutMs)
  const onOuterAbort = () => controller.abort(outerSignal?.reason)
  outerSignal?.addEventListener('abort', onOuterAbort, { once: true })
  try {
    // Credential-bearing requests must never replay across a redirect. Every caller (including
    // provider discovery) opts out of automatic redirect following and fails closed on 3xx.
    return await fetchImpl(url, { ...init, redirect: 'manual', signal: controller.signal })
  } finally {
    clearTimeout(timer)
    outerSignal?.removeEventListener('abort', onOuterAbort)
  }
}

const HOSTED_SUPABASE_HOST_PATTERN = /^[a-z0-9][a-z0-9-]{1,62}\.supabase\.(?:co|in|net)$/i

export function isHostedSupabaseHost(originOrHost: string): boolean {
  try {
    const parsed = originOrHost.includes('://') ? new URL(originOrHost) : new URL(`https://${originOrHost}`)
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) return false
    return HOSTED_SUPABASE_HOST_PATTERN.test(normalizeHostname(parsed.hostname))
  } catch {
    return false
  }
}

/**
 * A Supabase Auth credential destination must either lie inside the persona allowlist, or be a
 * strict hosted Supabase project origin (`https://<ref>.supabase.co|in|net`) explicitly named by
 * the operator (`loginUrl`) or explicitly allowlisted. Untrusted HTML/JS-discovered origins are
 * NEVER self-authorizing (R2-H-3).
 */
export function isSupabaseCredentialHost(
  originOrHost: string,
  allowlist: readonly string[],
  operatorNamed?: string,
  /** @deprecated Ignored for R2-H-3 security; untrusted discovered origins are never self-authorizing. */
  _deprecatedDiscoveredOrigin?: string | null,
): boolean {
  void _deprecatedDiscoveredOrigin
  let parsed: URL
  try {
    parsed = originOrHost.includes('://') ? new URL(originOrHost) : new URL(`https://${originOrHost}`)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false
  if (parsed.username || parsed.password) return false
  if (isOriginInScope(parsed.origin, allowlist)) return true
  if (allowlist.some(entry => {
    try { return new URL(entry).origin === parsed.origin } catch { return false }
  })) return true
  if (!isHostedSupabaseHost(parsed.origin)) return false
  if (operatorNamed) {
    try {
      if (new URL(operatorNamed).origin === parsed.origin) return true
    } catch {
      // Ignore malformed operator URL.
    }
  }
  return false
}

const MAX_SUPABASE_SCAN_CHARS = 256 * 1024
const MAX_LINEAR_JWT_LENGTH = 4_096

/**
 * Strictly linear O(N) single-pass JWT candidate scanner (R2-H-23).
 * Visits every character at most once by partitioning input into disjoint `[A-Za-z0-9_.-]+` runs,
 * eliminating quadratic backtracking on crafted `-eyJ...` or dotted inputs.
 */
export function scanJwtCandidatesLinear(
  text: string,
  options: { maxInputChars?: number; maxTokenChars?: number; maxCandidates?: number } = {},
): string[] {
  const limit = Math.min(text.length, Math.max(0, options.maxInputChars ?? MAX_SUPABASE_SCAN_CHARS))
  const maxTokenChars = Math.max(64, options.maxTokenChars ?? MAX_LINEAR_JWT_LENGTH)
  const maxCandidates = Math.max(1, options.maxCandidates ?? 24)
  const out: string[] = []
  let i = 0
  while (i < limit) {
    if (!isJwtTokenCharCode(text.charCodeAt(i))) {
      i += 1
      continue
    }
    const start = i
    let dot1 = -1
    let dot2 = -1
    let extraDot = false
    while (i < limit && isJwtTokenCharCode(text.charCodeAt(i))) {
      if (text.charCodeAt(i) === 46) {
        if (dot1 === -1) dot1 = i
        else if (dot2 === -1) dot2 = i
        else extraDot = true
      }
      i += 1
    }
    const len = i - start
    if (extraDot || dot1 === -1 || dot2 === -1) continue
    if (len < 38 || len > maxTokenChars) continue
    const seg1Len = dot1 - start
    const seg2Len = dot2 - (dot1 + 1)
    const seg3Len = i - (dot2 + 1)
    if (seg1Len < 13 || seg2Len < 13 || seg3Len < 10) continue
    if (!text.startsWith('eyJ', start) || !text.startsWith('eyJ', dot1 + 1)) continue
    out.push(text.slice(start, i))
    if (out.length >= maxCandidates) break
  }
  return out
}

export function extractSupabaseConfigFromText(
  text: string,
  allowlist: readonly string[],
  operatorLoginUrl?: string,
): { supabaseOrigin: string | null; supabaseAnonKey: string | null } {
  const boundedText = text.length > MAX_SUPABASE_SCAN_CHARS ? text.slice(0, MAX_SUPABASE_SCAN_CHARS) : text
  let supabaseOrigin: string | null = null
  let supabaseAnonKey: string | null = null

  const acceptOrigin = (candidate: string): string | null => {
    try {
      const parsed = new URL(candidate.trim())
      if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.username || parsed.password) return null
      if (isSupabaseCredentialHost(parsed.origin, allowlist, operatorLoginUrl)) return parsed.origin
      return null
    } catch {
      return null
    }
  }

  // 1. Hosted Supabase URLs embedded in HTML/JS — ONLY accepted when explicitly allowlisted
  //    or matching the operator-configured `loginUrl` origin (R2-H-3).
  let hostedChecked = 0
  for (const hostedMatch of boundedText.matchAll(/https:\/\/([a-z0-9][a-z0-9-]{1,62}\.supabase\.(?:co|in|net))\b/gi)) {
    if (++hostedChecked > 24) break
    if (hostedMatch[1]) {
      const accepted = acceptOrigin(`https://${hostedMatch[1].toLowerCase()}`)
      if (accepted) {
        supabaseOrigin = accepted
        break
      }
    }
  }

  // 2. Named Supabase URL config keys or data attributes (supports self-hosted / allowlisted origins too)
  if (!supabaseOrigin) {
    const namedUrlPatterns = [
      /(?:NEXT_PUBLIC_SUPABASE_URL|VITE_SUPABASE_URL|PUBLIC_SUPABASE_URL|REACT_APP_SUPABASE_URL|NUXT_PUBLIC_SUPABASE_URL|SUPABASE_URL|supabaseUrl|supabase_url)\s*[:=]\s*["'`](https?:\/\/[^"'`\s]{1,1024})["'`]/gi,
      /data-supabase-url=["'](https?:\/\/[^"'\s]{1,1024})["']/gi,
      /["'`](https?:\/\/[^"'`\s]{1,1024}?)\/auth\/v1\b/gi,
    ]
    for (const pattern of namedUrlPatterns) {
      let checked = 0
      for (const match of boundedText.matchAll(pattern)) {
        if (++checked > 16) break
        if (match[1]) {
          const accepted = acceptOrigin(match[1])
          if (accepted) {
            supabaseOrigin = accepted
            break
          }
        }
      }
      if (supabaseOrigin) break
    }
  }

  // 3. Modern Supabase publishable key (`sb_publishable_...`)
  const publishableMatch = /\b(sb_publishable_[A-Za-z0-9_-]{16,512})\b/.exec(boundedText)
  if (publishableMatch?.[1]) {
    supabaseAnonKey = publishableMatch[1]
  }

  const isAuthorizedAnonJwt = (candidate: string): { ok: boolean; refOrigin: string | null } => {
    const payload = decodeJwtPayloadObject(candidate)
    if (!payload) return { ok: false, refOrigin: null }
    if (payload.role === 'service_role') return { ok: false, refOrigin: null }
    const ref = typeof payload.ref === 'string' ? payload.ref.trim().toLowerCase() : ''
    const refOrigin = /^[a-z0-9][a-z0-9-]{3,62}$/.test(ref) ? acceptOrigin(`https://${ref}.supabase.co`) : null
    if (ref && !refOrigin) {
      // Do not adopt an anon JWT bound to a hosted Supabase project outside allowlist / operator loginUrl
      // unless we already resolved an authorized self-hosted Supabase origin.
      const hasSelfHostedOrigin = supabaseOrigin !== null && !isHostedSupabaseHost(supabaseOrigin)
      if (!hasSelfHostedOrigin) return { ok: false, refOrigin: null }
    }
    return { ok: true, refOrigin }
  }

  // 4. Named Supabase anon/publishable key config entries or data attributes
  if (!supabaseAnonKey) {
    const namedKeyPatterns = [
      /(?:NEXT_PUBLIC_SUPABASE_ANON_KEY|NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY|VITE_SUPABASE_ANON_KEY|VITE_SUPABASE_PUBLISHABLE_KEY|PUBLIC_SUPABASE_ANON_KEY|REACT_APP_SUPABASE_ANON_KEY|NUXT_PUBLIC_SUPABASE_ANON_KEY|SUPABASE_ANON_KEY|SUPABASE_PUBLISHABLE_KEY|supabaseAnonKey|supabaseKey|supabase_anon_key|anonKey)\s*[:=]\s*["'`]([A-Za-z0-9._-]{16,2048})["'`]/gi,
      /data-supabase-(?:anon-key|publishable-key|key)=["']([A-Za-z0-9._-]{16,2048})["']/gi,
    ]
    for (const pattern of namedKeyPatterns) {
      let checked = 0
      for (const match of boundedText.matchAll(pattern)) {
        if (++checked > 16) break
        if (match[1]) {
          const candidate = match[1].trim()
          // Never accidentally adopt a service_role JWT or an unauthorized foreign project's JWT.
          if (candidate.startsWith('eyJ')) {
            const verdict = isAuthorizedAnonJwt(candidate)
            if (!verdict.ok) continue
            if (!supabaseOrigin && verdict.refOrigin) supabaseOrigin = verdict.refOrigin
          }
          supabaseAnonKey = candidate
          break
        }
      }
      if (supabaseAnonKey) break
    }
  }

  // 5. Classic Supabase anon JWTs (`role === 'anon'`), scanned strictly in O(N) linear time (R2-H-23).
  if (!supabaseAnonKey || !supabaseOrigin) {
    const candidates = scanJwtCandidatesLinear(boundedText, { maxInputChars: MAX_SUPABASE_SCAN_CHARS, maxCandidates: 24 })
    for (const token of candidates) {
      const payload = decodeJwtPayloadObject(token)
      if (!payload) continue
      if (payload.role !== 'anon') continue
      const iss = typeof payload.iss === 'string' ? payload.iss.toLowerCase() : ''
      const ref = typeof payload.ref === 'string' ? payload.ref.trim().toLowerCase() : ''
      if (iss === 'supabase' || iss.includes('supabase') || /^[a-z0-9-]{8,63}$/.test(ref)) {
        const verdict = isAuthorizedAnonJwt(token)
        if (!verdict.ok) continue
        if (!supabaseAnonKey) supabaseAnonKey = token
        if (!supabaseOrigin && verdict.refOrigin) {
          supabaseOrigin = verdict.refOrigin
        }
        break
      }
    }
  }

  return { supabaseOrigin, supabaseAnonKey }
}

export { fingerprintLoginShell } from './session-expiry.ts'
export { reauthSucceeded }
export type { ReauthOutcome, SessionExpiryReason, SessionExpiryResponseInput, SessionExpirySignal } from './session-expiry.ts'

const LOGIN_REDIRECT_PATH_RE = /(?:^|\/)(?:sign[-_]?in|log[-_]?in|auth(?:enticate)?|session\/new|sso(?:\/|$)|oauth2?\/authorize|oidc\/auth|accounts\/login)(?:\/|$|\?)/i
const LOGIN_REDIRECT_QUERY_RE = /[?&](?:session_expired|expired|reauth)=(?:1|true)\b/i
const SESSION_EXPIRED_403_BODY_RE = /(?:(?:session|token|jwt|cookie|credential)s?\s+(?:has\s+)?(?:expired|invalid|revoked|missing|not\s+found)|(?:expired|invalid|revoked|missing)\s+(?:session|token|jwt|auth(?:entication)?|credential)|(?:token_expired|session_expired|invalid_token|jwt_expired|unauthenticated|not_authenticated|login_required|authentication_required|please\s+(?:log|sign)\s*in|must\s+be\s+(?:logged|signed)\s*in))/i
const SESSION_EXPIRED_WWW_AUTH_RE = /(?:invalid_token|expired|token_expired|session_expired)/i

function headerFirstValue(
  headers: Record<string, string | string[] | undefined> | undefined,
  nameLower: string,
): string {
  if (!headers) return ''
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== nameLower) continue
    if (typeof v === 'string') return v
    if (Array.isArray(v) && typeof v[0] === 'string') return v[0]
  }
  return ''
}

/**
 * Cleanly detect session expiry across HTTP 401, Clerk `signed-out` headers, 3xx login redirects,
 * 403 responses that explicitly indicate an expired/invalid session, GraphQL/tRPC `200` UNAUTHENTICATED
 * envelopes, and calibrated SPA soft-200 login shells (without false-triggering on normal RBAC 403 /
 * `FORBIDDEN` authorization denials).
 */
export function detectSessionExpiry(input: SessionExpiryResponseInput): SessionExpirySignal {
  const clerkStatus = headerFirstValue(input.headers, 'x-clerk-auth-status').trim().toLowerCase()
  if (clerkStatus === 'signed-out') {
    return { expired: true, reason: 'clerk_signed_out' }
  }

  if (input.status === 401) {
    return { expired: true, reason: 'http_401' }
  }

  if (input.status === 301 || input.status === 302 || input.status === 303 || input.status === 307 || input.status === 308) {
    const location = headerFirstValue(input.headers, 'location').trim()
    if (location) {
      let resolved: URL | null = null
      try {
        resolved = input.requestOrigin ? new URL(location, input.requestOrigin) : new URL(location)
      } catch {
        resolved = null
      }
      if (input.loginUrl && resolved) {
        try {
          const configured = new URL(input.loginUrl)
          if (
            resolved.origin === configured.origin &&
            (resolved.pathname === configured.pathname || resolved.pathname.startsWith(configured.pathname.replace(/\/+$/, '') + '/'))
          ) {
            return { expired: true, reason: 'login_redirect', redirectTarget: location }
          }
        } catch {
          // Ignore malformed loginUrl.
        }
      }
      const pathAndQuery = resolved ? `${resolved.pathname}${resolved.search}` : location
      if (LOGIN_REDIRECT_PATH_RE.test(pathAndQuery) || LOGIN_REDIRECT_QUERY_RE.test(pathAndQuery)) {
        return { expired: true, reason: 'login_redirect', redirectTarget: location }
      }
    }
  }

  if (input.status === 403) {
    const wwwAuth = headerFirstValue(input.headers, 'www-authenticate')
    if (wwwAuth && SESSION_EXPIRED_WWW_AUTH_RE.test(wwwAuth)) {
      return { expired: true, reason: 'http_403_session_expired' }
    }
    const sample = (input.body ?? '').slice(0, 4_096)
    if (sample && SESSION_EXPIRED_403_BODY_RE.test(sample)) {
      return { expired: true, reason: 'http_403_session_expired' }
    }
  }

  // C8-S2: 2xx semantic branch — GraphQL/tRPC UNAUTHENTICATED envelopes and calibrated SPA soft-200 login shells.
  return detectSoft200SessionExpiry(input, path => LOGIN_REDIRECT_PATH_RE.test(path)) ?? { expired: false, reason: null }
}

/** Arguments of an extracted login strategy after its injected `PersonaAuthStrategyDeps`. */
type StrategyArgs<F> = F extends (deps: PersonaAuthStrategyDeps, ...args: infer A) => unknown ? A : never

export class PersonaAuthManager {
  private readonly fetchImpl: typeof fetch | undefined
  private readonly fetchImplInjected: boolean
  private readonly resolveHostInjected: boolean
  private readonly launchBrowser: (pinnedHosts?: ReadonlyMap<string, readonly string[]>) => Promise<PlaywrightFormBrowserLike>
  private readonly launchBrowserSession?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>
  private readonly timeoutMs: number
  private readonly reauthMinIntervalMs: number
  private readonly resolveHost: (hostname: string) => Promise<string[]>
  private readonly killSwitch: GlobalKillSwitch
  private readonly hostSafety = new Map<string, { at: number; addresses: string[]; safe: boolean }>()
  private readonly runTimers = new Map<string, NodeJS.Timeout[]>()
  private readonly runControllers = new Map<string, RunRefresherControllerEntry>()
  private readonly reauthHandlers = new Map<string, { fn: () => Promise<void>; lastAt: number; inFlight?: Promise<ReauthOutcome>; tenantId?: string | null }>()
  private readonly sessionPool: PersonaSessionPool
  private readonly authAdapters: AuthAdapterRegistry
  private readonly egress: EgressBoundary
  private readonly custody: CustodyVault
  private readonly scope: ScopeEvaluator
  private readonly strategyDeps: PersonaAuthStrategyDeps
  private readonly refresherHost: PersonaRunRefresherHost

  constructor(options: PersonaAuthManagerOptions = {}) {
    this.fetchImplInjected = Boolean(options.fetchImpl)
    this.resolveHostInjected = Boolean(options.resolveHost)
    this.fetchImpl = options.fetchImpl
    this.launchBrowser = options.launchBrowser ?? launchDefaultChromium
    this.launchBrowserSession = options.launchBrowserSession
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    // Legacy pacing for raw registerReauth() handlers only. Session clones (the product path)
    // coordinate through PersonaSessionPool generations + per-entry pacing/circuit breaker.
    this.reauthMinIntervalMs = Math.max(1_000, options.reauthMinIntervalMs ?? 60_000)
    this.resolveHost = options.resolveHost ?? defaultResolveHost
    this.killSwitch = options.killSwitch ?? globalKillSwitch
    this.sessionPool = new PersonaSessionPool(options.sessionPoolOptions)
    this.authAdapters = options.authAdapters ?? defaultAuthAdapterRegistry
    this.egress = options.egressBoundary ?? defaultEgressBoundary
    this.custody = options.custodyVault ?? defaultCustodyVault
    this.scope = options.scopeEvaluator ?? defaultScopeEvaluator
    this.strategyDeps = Object.freeze<PersonaAuthStrategyDeps>({
      killSwitch: this.killSwitch,
      timeoutMs: this.timeoutMs,
      resolveHost: this.resolveHost,
      launchBrowser: this.launchBrowser,
      launchBrowserSession: this.launchBrowserSession,
      clerkRefreshSec: DEFAULT_CLERK_REFRESH_SEC,
      mfaAbortMessage,
      assertCredentialTarget: (...args) => this.assertCredentialTarget(...args),
      credentialFetch: (...args) => this.credentialFetch(...args),
      finishSession: (...args) => this.finishSession(...args),
      browserHostSafety: (...args) => this.browserHostSafety(...args),
      createFormLoopbackProxy: params => this.createFormLoopbackProxy(params),
      inspectTargetOrigin: (...args) => this.inspectTargetOrigin(...args),
      resolveBrowserRefresherHostInputs: (...args) => this.resolveBrowserRefresherHostInputs(...args),
    })
    this.refresherHost = Object.freeze<PersonaRunRefresherHost>({
      killSwitch: this.killSwitch,
      sessionPool: this.sessionPool,
      runControllers: this.runControllers,
      runTimers: this.runTimers,
      authenticatePersona: (...args) => this.authenticatePersona(...args),
      registerSession: (...args) => this.registerSession(...args),
      stopRunRefreshers: runId => this.stopRunRefreshers(runId),
    })
  }

  /** Active kill switch enforcing immediate halt on credential & refresher egress. */
  getKillSwitch(): GlobalKillSwitch {
    return this.killSwitch
  }

  /**
   * Credential transport routed exclusively through `EgressGateway.egressFetch`.
   * An injected `fetchImpl` (tests/embedders) keeps the existing mock-fetch contract.
   * Always gated by `killSwitch` (both pre-flight and live abort mid-request).
   */
  private async credentialFetch(
    url: string,
    init: RequestInit,
    target: ValidatedCredentialTarget,
    signal?: AbortSignal,
    timeoutMs = this.timeoutMs,
    tenantId?: string | null,
  ): Promise<Response> {
    this.killSwitch.assertAllowed(tenantId ?? null)
    if (signal?.aborted) {
      throw (signal.reason instanceof Error ? signal.reason : new PersonaAuthError('AUTH_FAILED', 'Authentication request aborted.'))
    }
    const baseSignal = signal ?? new AbortController().signal
    const ksBound = this.killSwitch.bindSignal(baseSignal, tenantId ?? null)
    try {
      warnIfEnvProxyEnabled()
      if (this.fetchImpl) {
        return await fetchWithInjectedTransport(this.fetchImpl, url, init, timeoutMs, ksBound.signal)
      }
      const hostname = normalizeHostname(target.url.hostname.replace(/^\[|\]$/g, ''))
      const allowLoopback = target.exactAllowlisted
      try {
        return await this.egress.fetch(
          url,
          { ...init, redirect: 'manual', signal: ksBound.signal },
          {
            pinnedAddresses: target.addresses,
            resolveHost: this.resolveHost,
            timeoutMs,
            maxResponseBytes: MAX_PINNED_RESPONSE_BYTES,
            followRedirects: false,
            allowHttp: allowLoopback && isLoopbackLiteral(hostname),
            ...(allowLoopback ? { allowedLoopbackOnlyHosts: [hostname] } : {}),
          },
        )
      } catch (err) {
        if (err instanceof KillSwitchTrippedError) throw err
        if (this.killSwitch.isActive(tenantId ?? null)) this.killSwitch.assertAllowed(tenantId ?? null)
        if (err instanceof EgressDeniedError) {
          throw new PersonaAuthError('AUTH_FAILED', err.message)
        }
        throw err
      }
    } finally {
      ksBound.release()
    }
  }

  private async inspectTargetOrigin(
    targetOrigin: string,
    allowlist: readonly string[],
    signal?: AbortSignal,
    operatorLoginUrl?: string,
    tenantId?: string | null,
  ): Promise<{
    html: string
    headers: Headers
    clerkFapiOrigin: string | null
    hasClerk: boolean
    supabaseOrigin: string | null
    supabaseAnonKey: string | null
    hasSupabase: boolean
  }> {
    const empty = {
      html: '',
      headers: new Headers(),
      clerkFapiOrigin: null,
      hasClerk: false,
      supabaseOrigin: null,
      supabaseAnonKey: null,
      hasSupabase: false,
    }
    this.killSwitch.assertAllowed(tenantId ?? null)
    try {
      const target = await this.assertCredentialTarget(targetOrigin, allowlist, 'Target origin')
      // No redirects while discovering provider configuration: a redirect target must never decide
      // which Clerk/IdP host receives credentials.
      const res = await this.credentialFetch(
        targetOrigin,
        { method: 'GET', headers: { Accept: 'text/html,application/xhtml+xml,*/*' }, redirect: 'manual' },
        target,
        signal,
        Math.min(this.timeoutMs, 8_000),
        tenantId,
      )
      if (res.status < 200 || res.status >= 300) {
        return { ...empty, headers: res.headers }
      }
      const html = (await res.text()).slice(0, 250_000)
      let clerkFapiOrigin: string | null = null
      const pkMatch = /\b(pk_(?:live|test)_[A-Za-z0-9+/=_-]{12,})\b/.exec(html)
      if (pkMatch) {
        const decoded = decodeClerkPublishableKey(pkMatch[1])
        // A target document can contain an attacker-controlled publishable key; only a Clerk host
        // bound to an allowlisted host may become the credential destination. Registrable-domain
        // siblings are NOT sufficient on shared suffixes (github.io, vercel.app, ...).
        if (decoded && isClerkCredentialHost(decoded, allowlist)) clerkFapiOrigin = decoded
      }
      if (!clerkFapiOrigin) {
        const fapiMatch = /https:\/\/(clerk\.[a-z0-9.-]+\.[a-z]{2,})/i.exec(html)
        if (fapiMatch && isClerkCredentialHost(`https://${fapiMatch[1]}`, allowlist)) {
          clerkFapiOrigin = `https://${fapiMatch[1].toLowerCase()}`
        }
      }
      const hasClerkHeader = Boolean(
        res.headers.get('x-clerk-auth-status') ||
        res.headers.get('x-clerk-auth-reason') ||
        res.headers.get('x-clerk-auth-signature'),
      )
      const hasClerk = Boolean(
        clerkFapiOrigin ||
        hasClerkHeader ||
        /data-clerk-publishable-key|@clerk\/|clerk-js|__clerk_db_jwt/i.test(html),
      )

      let { supabaseOrigin, supabaseAnonKey } = extractSupabaseConfigFromText(html, allowlist, operatorLoginUrl)

      // Scan up to 4 same-origin JS bundles when Supabase URL or public anon key is not inline in HTML.
      if (!supabaseOrigin || !supabaseAnonKey) {
        const targetOriginUrl = new URL(targetOrigin)
        const scriptUrls: string[] = []
        const seenScripts = new Set<string>()
        for (const match of html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi)) {
          const rawSrc = match[1]?.trim()
          if (!rawSrc || rawSrc.startsWith('data:') || rawSrc.startsWith('javascript:')) continue
          try {
            const resolved = new URL(rawSrc, targetOriginUrl)
            if (resolved.origin !== targetOriginUrl.origin) continue
            if (!/\.(?:m?js|cjs)(?:$|\?)/i.test(resolved.pathname)) continue
            const href = resolved.toString()
            if (seenScripts.has(href)) continue
            seenScripts.add(href)
            scriptUrls.push(href)
            if (scriptUrls.length >= 4) break
          } catch {
            // Ignore malformed script URL.
          }
        }
        for (const scriptUrl of scriptUrls) {
          if (supabaseOrigin && supabaseAnonKey) break
          try {
            const sRes = await this.credentialFetch(
              scriptUrl,
              { method: 'GET', headers: { Accept: 'application/javascript,text/javascript,*/*' }, redirect: 'manual' },
              target,
              signal,
              Math.min(this.timeoutMs, 4_000),
              tenantId,
            )
            if (sRes.status < 200 || sRes.status >= 300) continue
            const jsText = (await sRes.text()).slice(0, MAX_SUPABASE_SCAN_CHARS)
            const found = extractSupabaseConfigFromText(jsText, allowlist, operatorLoginUrl)
            if (!supabaseOrigin && found.supabaseOrigin) supabaseOrigin = found.supabaseOrigin
            if (!supabaseAnonKey && found.supabaseAnonKey) supabaseAnonKey = found.supabaseAnonKey
          } catch (err) {
            if (err instanceof KillSwitchTrippedError) throw err
            // Best-effort JS bundle discovery.
          }
        }
      }

      // R2-H-3: Do NOT switch auto-adapter to Supabase on unapproved third-party `supabase.co` URLs;
      // require either an authorized Supabase origin (allowlist or operator loginUrl) or a self-hosted
      // Supabase anon key paired with the Supabase JS client on the target origin.
      const hasSupabase = Boolean(
        supabaseOrigin ||
        (supabaseAnonKey && /@supabase\/supabase-js/i.test(html)),
      )
      return { html, headers: res.headers, clerkFapiOrigin, hasClerk, supabaseOrigin, supabaseAnonKey, hasSupabase }
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) throw err
      return empty
    }
  }

  /**
   * Validate a credential destination and return the addresses the connection must use.
   *
   * - hostname must be inside the persona allowlist scope;
   * - the host must be a registrable-domain host (or IP literal): shared/private suffixes
   *   (`github.io`, `vercel.app`, `s3.amazonaws.com`, `com.co`, …) and opaque single-label
   *   hosts can never anchor a credential scope;
   * - the scheme must be HTTPS (HTTP only for an explicitly allowlisted loopback lab);
   * - resolution must be non-empty and every address public (loopback only for the exact
   *   allowlisted origin). The returned list is the *only* address set the transport uses.
   *
   * `requireResolution: false` is used for the form browser, whose Chromium resolver rules
   * pin the validated hosts and fail closed (`MAP * ~NOTFOUND`) for everything else; an
   * unresolvable login host simply never connects.
   */
  private async assertCredentialTarget(
    rawUrl: string,
    allowlist: readonly string[],
    label: string,
    options: { requireResolution?: boolean } = {},
  ): Promise<ValidatedCredentialTarget> {
    let parsed: URL
    try {
      parsed = new URL(rawUrl)
    } catch {
      throw new PersonaAuthError('AUTH_FAILED', `${label} is not a valid URL.`)
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new PersonaAuthError('AUTH_FAILED', `${label} must use HTTPS.`)
    }
    if (parsed.username || parsed.password) {
      throw new PersonaAuthError('AUTH_FAILED', `${label} must not contain URL credentials.`)
    }
    const originAllowed = isOriginInScope(parsed.origin, allowlist)
      || allowlist.some(entry => {
        try { return new URL(entry).origin === parsed.origin } catch { return false }
      })
    if (!originAllowed) {
      throw new PersonaAuthError('AUTH_FAILED', `${label} host ${parsed.hostname} is outside the persona origin allowlist.`)
    }
    const loopback = isLoopbackLiteral(parsed.hostname)
    if (parsed.protocol === 'http:' && !loopback) {
      throw new PersonaAuthError('AUTH_FAILED', `${label} must use HTTPS; credentials are never sent over plaintext HTTP.`)
    }
    const exactAllowlisted = allowlist.some(entry => {
      try { return new URL(entry).origin === parsed.origin } catch { return false }
    })
    if (loopback && !exactAllowlisted) {
      throw new PersonaAuthError('AUTH_FAILED', `${label} points at loopback without an explicit allowlist entry.`)
    }
    // A shared platform/private suffix (or a bare single label) is not a security boundary:
    // every sibling tenant would otherwise be in scope.
    if (!loopback && !isCredentialScopeHost(parsed.hostname)) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `${label} host ${parsed.hostname} is a shared public/private suffix or an opaque single-label host and cannot anchor a credential scope.`,
      )
    }
    // An injected transport without an injected resolver is an embedding/test seam: Kovo
    // cannot observe or pin that transport's DNS, so resolution is the injector's contract.
    // Production (default EgressGateway) always resolves and pins.
    if (options.requireResolution === false || (this.fetchImplInjected && !this.resolveHostInjected)) {
      return { url: parsed, addresses: [], exactAllowlisted }
    }
    const addresses = await this.resolveHost(parsed.hostname)
    if (addresses.length === 0) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `${label} host ${parsed.hostname} did not resolve; refusing to connect (no re-resolution at connect time).`,
      )
    }
    for (const address of addresses) {
      const kind = classifyAddress(address)
      if (kind === 'blocked' || (kind === 'loopback' && !exactAllowlisted)) {
        throw new PersonaAuthError('AUTH_FAILED', `${label} host ${parsed.hostname} resolves to a private, loopback, or metadata address.`)
      }
    }
    return { url: parsed, addresses, exactAllowlisted }
  }

  /**
   * Re-check a browser request origin immediately before Chromium is allowed to connect.
   * Empty/unknown resolution is NOT safe (the old `unknown -> safe` branch allowed an
   * NXDOMAIN-then-rebind answer), and the verdict cache is short-lived (5 s) and stores the
   * resolved address set so a rebind between checks is visible.
   */
  private async browserHostSafety(
    origin: string,
    allowlist: readonly string[],
  ): Promise<{ safe: boolean; addresses: string[] }> {
    let host: string
    try {
      host = normalizeHostname(new URL(origin).hostname)
    } catch {
      return { safe: false, addresses: [] }
    }
    if (!host) return { safe: false, addresses: [] }
    const cached = this.hostSafety.get(host)
    if (cached && Date.now() - cached.at < 5_000) {
      return { safe: cached.safe, addresses: cached.addresses }
    }
    const addresses = (await this.resolveHost(host)).map(address => address.replace(/^\[|\]$/g, ''))
    const exactAllowlisted = allowlist.some(entry => {
      try { return normalizeHostname(new URL(entry).hostname) === host } catch { return false }
    })
    const kinds = addresses.map(address => classifyAddress(address))
    const safe = addresses.length > 0 && kinds.every(kind => kind === 'public' || (kind === 'loopback' && exactAllowlisted))
    this.hostSafety.set(host, { at: Date.now(), addresses, safe })
    return { safe, addresses }
  }

  /** Shared per-run/persona session clones. Seeded by startRunRefreshers()/registerSession(). */
  get sessions(): PersonaSessionPool { return this.sessionPool }

  /**
   * Register a raw 401 re-authentication callback for a persona handle.
   *
   * Kept for embedders/tests that do not use the session pool. These raw handlers retain the
   * legacy per-handle pacing; personas registered through `registerSession()` use coordinated
   * single-flight refresh with no global 60 s lockout.
   */
  registerReauth(handle: string, fn: () => Promise<void>, runId?: string): () => void {
    const key = personaPoolKey(handle, runId)
    this.reauthHandlers.set(key, { fn, lastAt: 0 })
    return () => {
      const current = this.reauthHandlers.get(key)
      if (current?.fn === fn) this.reauthHandlers.delete(key)
    }
  }

  /**
   * Register a persona's composite session for clone/refresh coordination.
   * `refresh` runs at most once for concurrent 401s across every clone of the handle.
   */
  registerSession(handle: string, registration: PersonaSessionRegistration, runId?: string): void {
    this.sessionPool.register(handle, registration, runId)
  }

  /** Create an independent per-worker session clone (credentials shared, cookie jar local). */
  cloneSession(handle: string, workerId?: string, runId?: string): PersonaSessionClone | null {
    return this.sessionPool.clone(handle, workerId, runId)
  }

  /** Log out one worker clone without invalidating siblings or the shared credential. */
  logoutSession(handle: string, cloneId: string, runId?: string): boolean {
    return this.sessionPool.logoutClone(handle, cloneId, runId)
  }

  /** Boolean adapter over {@link requestReauthOutcome} for legacy broker callers (true = retry with fresh credential). */
  async requestReauth(handle: string, observedGeneration?: number, runId?: string, signal?: AbortSignal): Promise<boolean> {
    return reauthSucceeded(await this.requestReauthOutcome(handle, observedGeneration, runId, signal))
  }

  /**
   * Invoked on a persona-bound expiry (401, session-expired 403, login redirect, GraphQL/tRPC UNAUTHENTICATED, SPA
   * login shell). Returns a typed {@link ReauthOutcome}: refresh failures, kill-switch trips, pacing, and handler
   * throws stay distinguishable instead of erasing into `false`. Pool-backed personas coordinate via generation
   * dedup + per-entry pacing/circuit breaker and are always gated by `killSwitch`.
   */
  async requestReauthOutcome(handle: string, observedGeneration?: number, runId?: string, signal?: AbortSignal): Promise<ReauthOutcome> {
    if (signal?.aborted) return { kind: 'skipped', reason: 'aborted' }
    const normalizedRunId = normalizePoolRunId(runId)
    if (this.sessionPool.has(handle, runId)) {
      if (this.killSwitch.isActive(this.sessionPool.tenantId(handle, runId))) return { kind: 'skipped', reason: 'kill_switch' }
      const runSignal = normalizedRunId ? this.runControllers.get(normalizedRunId)?.controller.signal : undefined
      const effectiveSignal = signal && runSignal ? AbortSignal.any([signal, runSignal]) : (signal ?? runSignal)
      if (effectiveSignal?.aborted) return { kind: 'skipped', reason: 'aborted' }
      try {
        return poolRefreshToReauthOutcome(await this.sessionPool.refresh(handle, observedGeneration, runId, { signal: effectiveSignal }))
      } catch (err) {
        return { kind: 'failed', reason: err instanceof KillSwitchTrippedError ? 'kill_switch_tripped' : 'refresh_failed', errorClass: reauthErrorClass(err) }
      }
    }
    const entry = normalizedRunId ? this.reauthHandlers.get(personaPoolKey(handle, normalizedRunId)) : this.reauthHandlers.get(handle)
    if (!entry) return { kind: 'skipped', reason: 'no_handler' }
    if (this.killSwitch.isActive(entry.tenantId ?? null)) return { kind: 'skipped', reason: 'kill_switch' }
    if (entry.inFlight) return entry.inFlight
    const now = Date.now()
    if (now - entry.lastAt < this.reauthMinIntervalMs) return { kind: 'skipped', reason: 'paced' }
    entry.lastAt = now
    const run = (async (): Promise<ReauthOutcome> => {
      try {
        await entry.fn()
        return { kind: 'refreshed' }
      } catch (err) {
        return { kind: 'failed', reason: err instanceof KillSwitchTrippedError ? 'kill_switch_tripped' : 'handler_threw', errorClass: reauthErrorClass(err) }
      } finally {
        entry.inFlight = undefined
      }
    })()
    entry.inFlight = run
    return run
  }

  /** Import operator-captured session state (Playwright storageState or HAR) for MFA-hardened apps. */
  async importSession(
    storage: Store,
    projectId: string,
    personaId: string,
    input: unknown,
    format: 'storage-state' | 'har' | 'auto' = 'auto',
  ): Promise<AuthenticateResult> {
    const resolved = resolveRunPersonas(storage, projectId, [personaId])
    const persona = [...resolved.values()][0]
    if (!persona) throw new PersonaAuthError('AUTH_FAILED', 'Persona not found.')
    if (persona.authKind !== 'login' || !persona.sessionPath) {
      throw new PersonaAuthError('UNSUPPORTED_ADAPTER', `Persona "${persona.handle}" is not a login persona.`)
    }
    const looksLikeHar = Boolean(input && typeof input === 'object' && 'log' in (input as Record<string, unknown>))
    const resolvedFormat = format === 'auto' ? (looksLikeHar ? 'har' : 'storage-state') : format
    const imported = resolvedFormat === 'har'
      ? importHar(input, persona.originAllowlist)
      : importStorageState(input, persona.originAllowlist)
    const session: MintedPersonaSession = {
      ...imported.session,
      adapterUsed: 'import',
      scrubTokens: [...new Set([...(imported.session.scrubTokens ?? []), ...(persona.secretHistory ?? [])])],
    }
    writePersonaSessionFile(persona.sessionPath, session)
    return {
      personaId: persona.id,
      handle: persona.handle,
      adapterUsed: 'import',
      headerType: session.headerType,
      ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
      session,
    }
  }

  private finishSession(sessionPath: string | undefined, session: MintedPersonaSession, persist: boolean): MintedPersonaSession {
    if (persist && sessionPath) writePersonaSessionFile(sessionPath, session)
    return session
  }

  /** Mint a fresh, isolated persona session without persisting or rotating `sessionPool`; returns `null` for non-login static personas. */
  async mintIsolatedPersonaSession(
    personaHandle: string,
    runId?: string,
    options: { storage?: Store; projectId?: string; personaId?: string; origin?: string; signal?: AbortSignal } = {},
  ): Promise<IsolatedPersonaSession | null> {
    const runKey = normalizePoolRunId(runId)
    const entry = runKey ? this.runControllers.get(runKey) : undefined
    const target = resolveIsolatedPersonaTarget(personaHandle, runKey, entry?.personas?.get(personaHandle), options)
    if (!target) return null
    const persona = [...resolveRunPersonas(target.storage, target.projectId, [target.personaId]).values()][0]
    if (!persona || persona.authKind !== 'login' || !persona.secretPath || !persona.loginConfig) return null
    const runSignal = entry?.controller.signal
    const effectiveSignal = options.signal && runSignal ? AbortSignal.any([options.signal, runSignal]) : (options.signal ?? runSignal)
    if (effectiveSignal?.aborted) return null
    const authRes = await this.authenticatePersona(target.storage, target.projectId, target.personaId, effectiveSignal, runKey, { persist: false })
    if (!authRes.session) return null
    const origin = options.origin && persona.originAllowlist.includes(options.origin) ? options.origin : persona.originAllowlist[0]
    return origin ? mintedSessionToIsolatedResult(authRes.session, persona.originAllowlist, origin, persona.headerName) : null
  }

  async authenticatePersona(
    storage: Store,
    projectId: string,
    personaId: string,
    signal?: AbortSignal,
    runId?: string,
    options?: { persist?: boolean },
  ): Promise<AuthenticateResult> {
    const persist = options?.persist !== false
    const project = storage.project(projectId)
    const tenantId = project.tenantId ?? null
    this.killSwitch.assertAllowed(tenantId)
    if (signal?.aborted) {
      throw (signal.reason instanceof Error ? signal.reason : new PersonaAuthError('AUTH_FAILED', 'Persona authentication aborted.'))
    }
    const resolved = this.custody.resolvePersonas(storage, projectId, [personaId])
    const persona = [...resolved.values()][0]
    if (!persona) throw new PersonaAuthError('AUTH_FAILED', 'Persona not found.')
    if (persona.authKind !== 'login') {
      throw new PersonaAuthError('UNSUPPORTED_ADAPTER', `Persona "${persona.handle}" uses static ${persona.authKind} auth, not email+password login.`)
    }
    if (!persona.secretPath || (persist && !persona.sessionPath) || !persona.loginConfig) {
      throw new PersonaAuthError('AUTH_FAILED', `Persona "${persona.handle}" is missing login configuration or credential file.`)
    }

    const config = persona.loginConfig
    const defaultTargetOrigin = persona.originAllowlist[0]
    if (!defaultTargetOrigin) {
      throw new PersonaAuthError('AUTH_FAILED', `Persona "${persona.handle}" has no allowlisted origin configured.`)
    }

    const adapterContext = this.authAdapterContext(storage, projectId, runId)
    if (isBrowserSessionConfig(config as { adapter?: string })) {
      const browserAdapter = this.authAdapters.get('browser_session')
      if (browserAdapter?.requestKind !== 'browser_session') throw new PersonaAuthError('UNSUPPORTED_ADAPTER', 'No browser_session auth adapter is registered.')
      const browserCfg = config as unknown as BrowserSessionLoginConfig
      return await browserAdapter.authenticate({ kind: 'browser_session', persona, config: browserCfg, defaultTargetOrigin, signal, tenantId, runId, persist }, adapterContext)
    }

    const targetOrigin = defaultTargetOrigin
    const { email, password } = this.custody.readLoginCredentials(persona.secretPath, { allowEmptyEmail: config.adapter === 'clerk_client' })

    let adapter: Exclude<PersonaLoginAdapter, 'auto'> | 'oidc'
    let detectedClerkFapiOrigin: string | null = null
    let detectedSupabase: { origin: string | null; apiKey: string | null } | undefined
    const crossOriginAuthUrl = (() => {
      if (!config.loginUrl) return false
      try {
        const loginOrigin = new URL(config.loginUrl).origin
        return loginOrigin !== targetOrigin && isOriginInScope(loginOrigin, persona.originAllowlist)
      } catch { return false }
    })()

    if ((config.adapter as string) === 'oidc') {
      adapter = 'oidc'
    } else if (config.adapter === 'auto') {
      const inspected = await this.inspectTargetOrigin(targetOrigin, persona.originAllowlist, signal, config.loginUrl, tenantId)
      if (config.loginUrl && (/\/auth\/v1\/token\b/i.test(config.loginUrl) || isHostedSupabaseHost(config.loginUrl))) {
        adapter = 'supabase'
        detectedSupabase = { origin: inspected.supabaseOrigin, apiKey: inspected.supabaseAnonKey }
      } else if (crossOriginAuthUrl) {
        adapter = 'oidc'
      } else if (inspected.hasClerk) {
        adapter = 'clerk'
        detectedClerkFapiOrigin = inspected.clerkFapiOrigin
      } else if (inspected.hasSupabase) {
        adapter = 'supabase'
        detectedSupabase = { origin: inspected.supabaseOrigin, apiKey: inspected.supabaseAnonKey }
      } else if (config.loginUrl && /\/api\//i.test(config.loginUrl)) {
        adapter = 'json'
      } else if (/data-kovo-sso|authorize\?client_id|\/oauth2\/|\/oidc\/|single sign-on/i.test(inspected.html)) {
        adapter = 'oidc'
      } else {
        adapter = 'form'
      }
    } else {
      adapter = config.adapter
    }

    const credentialAdapter = this.authAdapters.get(adapter)
    if (credentialAdapter?.requestKind !== 'credential') {
      throw new PersonaAuthError('UNSUPPORTED_ADAPTER', `No credential auth adapter is registered for "${adapter}".`)
    }
    const request: CredentialAuthRequest = { kind: 'credential', persona, config, email, password, targetOrigin, signal, tenantId, persist, detectedClerkFapiOrigin, detectedSupabase }
    return await credentialAdapter.authenticate(request, adapterContext)
  }

  /** Per-call adapter context: built-in strategy primitives bound to this manager + boundary SPIs. */
  private authAdapterContext(storage: Store, projectId: string, runId?: string): AuthAdapterContext {
    const host: AuthStrategyHost = {
      authenticateForm: r => this.authenticateForm(r.persona, r.config, r.email, r.password, r.targetOrigin, r.signal, r.tenantId, r.persist),
      authenticateJson: r => this.authenticateJson(r.persona, r.config, r.email, r.password, r.targetOrigin, r.signal, r.tenantId, r.persist, runId),
      authenticateOidc: r => this.authenticateOidc(r.persona, r.config, r.email, r.password, r.targetOrigin, r.signal, r.tenantId, r.persist),
      authenticateClerk: r => this.authenticateClerk(r.persona, r.config, r.email, r.password, r.targetOrigin, r.detectedClerkFapiOrigin, r.signal, r.tenantId, r.persist),
      authenticateClerkClientCookie: r => this.authenticateClerkClientCookie(r.persona, r.config, r.password, r.targetOrigin, r.signal, r.tenantId, r.persist),
      authenticateSupabase: r => this.authenticateSupabase(r.persona, r.config, r.email, r.password, r.targetOrigin, r.detectedSupabase, r.signal, r.tenantId, r.persist, runId),
      authenticateBrowserSession: (r, targetOrigin) => this.authenticateBrowserSession(storage, projectId, r.persona, r.config, targetOrigin, r.signal, r.tenantId, r.runId, r.persist),
    }
    return Object.freeze({ host: Object.freeze(host), egress: this.egress, custody: this.custody, scope: this.scope })
  }

  /**
   * R4-H-3: Derive mandatory host-side `ScopePolicy` and run-mutated paths (from `broker_exchanges`
   * write exchanges) for unattended `refreshBrowserSession` invocations.
   */
  private resolveBrowserRefresherHostInputs(
    storage: Store,
    projectId: string,
    persona: ResolvedPersona,
    approvedIdpOrigins?: readonly string[],
    explicitRunId?: string,
  ): { scopePolicy: ScopePolicy; modifiedPaths: string[] } {
    try {
      storage.flushNow()
    } catch {
      // Best-effort flush before reading broker write exchanges.
    }

    const project = storage.project(projectId)
    const terminalRunStatuses = ['complete', 'stopped', 'failed'] as const

    let scopedRunId: string | null = null
    if (explicitRunId) {
      const match = storage.db
        .select({ id: runs.id })
        .from(runs)
        .where(and(
          eq(runs.id, explicitRunId),
          eq(runs.projectId, project.id),
          eq(runs.workspaceId, storage.workspace.id),
        ))
        .limit(1)
        .get()
      if (match) scopedRunId = match.id
    }

    const activeRunRows = storage.db
      .select({ id: runs.id })
      .from(runs)
      .where(and(
        eq(runs.projectId, project.id),
        eq(runs.workspaceId, storage.workspace.id),
        notInArray(runs.status, [...terminalRunStatuses]),
      ))
      .orderBy(desc(runs.createdAt))
      .all()

    if (!scopedRunId && activeRunRows.length > 0) {
      scopedRunId = activeRunRows[0]!.id
    }

    const collectProjectTargetOrigins = (): string[] => {
      const targetOriginSet = new Set<string>()
      const addTarget = (raw: string | undefined) => {
        if (!raw) return
        const norm = normalizeScopeOrigin(raw)
        if (norm) targetOriginSet.add(norm)
      }
      for (const seed of project.seeds ?? []) addTarget(seed)
      for (const def of project.defaultScope ?? []) addTarget(def)
      const assets = storage.db
        .select({ origin: projectAssets.origin, thirdParty: projectAssets.thirdParty })
        .from(projectAssets)
        .where(eq(projectAssets.projectId, project.id))
        .all()
      for (const asset of assets) {
        if (!asset.thirdParty) addTarget(asset.origin)
      }
      for (const allowed of persona.originAllowlist) addTarget(allowed)
      return [...targetOriginSet]
    }

    let scopePolicy: ScopePolicy
    if (scopedRunId) {
      const runPolicy = storage.scopePolicy(scopedRunId)
      scopePolicy = runPolicy.targetOrigins.length > 0
        ? runPolicy
        : { ...runPolicy, targetOrigins: collectProjectTargetOrigins() }
    } else {
      scopePolicy = {
        mode: project.environment === 'local-lab' ? 'ephemeral_lab' : 'prod_readonly',
        targetOrigins: collectProjectTargetOrigins(),
        authOrigins: [...(approvedIdpOrigins ?? [])],
        routeDenylist: [],
      }
    }

    const runIdsForWrites = scopedRunId
      ? [scopedRunId]
      : activeRunRows.map(r => r.id)
    // C7-B: origin-scoped, 2xx/3xx-only write set (see collectRunModifiedPaths).
    const writeRows = runIdsForWrites.length === 0 ? [] : storage.db
      .select({
        origin: brokerExchanges.origin,
        method: brokerExchanges.method,
        pathAndQuery: brokerExchanges.pathAndQuery,
        status: brokerExchanges.status,
        mediaType: brokerExchanges.mediaType,
        reqHeaders: brokerExchanges.reqHeaders,
      })
      .from(brokerExchanges)
      .where(and(
        inArray(brokerExchanges.runId, runIdsForWrites),
        notInArray(brokerExchanges.method, ['GET', 'HEAD', 'OPTIONS', 'TRACE', 'get', 'head', 'options', 'trace']),
      ))
      .all()

    return { scopePolicy, modifiedPaths: collectRunModifiedPaths(writeRows) }
  }

  private async authenticateBrowserSession(...args: StrategyArgs<typeof browserSessionLoginStrategy>): Promise<AuthenticateResult> {
    return await browserSessionLoginStrategy(this.strategyDeps, ...args)
  }

  private async authenticateClerkClientCookie(
    persona: ResolvedPersona,
    config: PersonaLoginConfig,
    rawClientCookie: string,
    targetOrigin: string,
    signal?: AbortSignal,
    tenantId?: string | null,
    persist = true,
  ): Promise<AuthenticateResult> {
    const initialClientCookie = normalizeClerkClientCookie(rawClientCookie)
    if (!initialClientCookie) {
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        'Clerk __client cookie is empty or invalid. Copy the __client cookie value from DevTools → Application → Cookies on clerk.<yourdomain> or *.clerk.accounts.dev.',
      )
    }

    const fapiOrigin = await resolveClerkFapiOrigin(this.strategyDeps, persona, config, targetOrigin, null, signal, tenantId)
    if (!isClerkCredentialHost(fapiOrigin, persona.originAllowlist, config.loginUrl)) {
      throw new PersonaAuthError('AUTH_FAILED', `Clerk Frontend API host ${fapiOrigin} is outside the persona origin allowlist.`)
    }
    const clerkAllowlist = clerkFapiAllowlist(persona, config, fapiOrigin)
    const clientUrl = `${fapiOrigin}/v1/client`
    const clientTarget = await this.assertCredentialTarget(clientUrl, clerkAllowlist, 'Clerk client URL')

    const res = await this.credentialFetch(
      clientUrl,
      {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          Origin: targetOrigin,
          Cookie: `__client=${initialClientCookie}`,
        },
      },
      clientTarget,
      signal,
      this.timeoutMs,
      tenantId,
    )

    const rawText = await res.text()
    rejectUnexpectedRedirect(res, 'Clerk client lookup')
    let body: Record<string, unknown> = {}
    let parsedJson = false
    try {
      body = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {}
      parsedJson = true
    } catch {
      // Non-JSON response handled below
    }

    const actorLabel = config.email || persona.handle
    if (!parsedJson) {
      checkResponseForCaptchaOrMfa(rawText, fapiOrigin, actorLabel, mfaAbortMessage)
    }
    const errors = Array.isArray(body.errors) ? (body.errors as Array<Record<string, unknown>>) : []
    for (const errObj of errors) {
      const joined = `${String(errObj.code ?? '')} ${String(errObj.message ?? '')} ${String(errObj.long_message ?? '')}`
      checkResponseForCaptchaOrMfa(joined, fapiOrigin, actorLabel, mfaAbortMessage)
    }

    if (!res.ok || errors.length > 0) {
      const firstErr = errors[0]
      const errMsg = String(firstErr?.long_message || firstErr?.message || firstErr?.code || `HTTP ${res.status}`)
      const isInvalid = res.status === 401 || res.status === 403 || res.status === 422 || /client|session|cookie|unauthorized|expired/i.test(errMsg)
      throw new PersonaAuthError(
        isInvalid ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED',
        `Clerk __client cookie lookup failed (${res.status}): ${sanitizeErrorText(errMsg, [rawClientCookie, initialClientCookie])}`,
      )
    }

    const respObj = (body.response && typeof body.response === 'object')
      ? (body.response as Record<string, unknown>)
      : (body.client && typeof body.client === 'object')
        ? (body.client as Record<string, unknown>)
        : body
    const sessions = Array.isArray(respObj.sessions)
      ? (respObj.sessions as Array<Record<string, unknown>>)
      : []
    const usableSessions = sessions.filter(s => {
      if (typeof s.id !== 'string' || !s.id) return false
      if (typeof s.status === 'string' && /^(?:ended|expired|revoked|removed|abandoned)$/i.test(s.status)) return false
      return true
    })
    const lastActiveId = typeof respObj.last_active_session_id === 'string' && respObj.last_active_session_id
      ? respObj.last_active_session_id
      : ''
    const matchedLastActive = lastActiveId ? usableSessions.find(s => s.id === lastActiveId) : undefined
    const sessionId =
      (matchedLastActive && typeof matchedLastActive.id === 'string' ? matchedLastActive.id : '') ||
      (lastActiveId && sessions.length === 0 ? lastActiveId : '') ||
      (typeof usableSessions[0]?.id === 'string' ? (usableSessions[0].id as string) : '')

    if (!sessionId) {
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        'Clerk __client cookie has no active session (cookie may be expired or signed out). Sign in again in your browser and copy a fresh __client cookie from DevTools.',
      )
    }

    const rotatedCookies = extractSetCookies(res.headers)
    const effectiveClientCookie = rotatedCookies.get('__client') || initialClientCookie
    const { mintFreshToken } = createClerkTokenMinter(this.strategyDeps, {
      persona,
      fapiOrigin,
      targetOrigin,
      clerkAllowlist,
      sessionId,
      initialClientCookie: effectiveClientCookie,
      email: actorLabel,
      extraSecrets: [rawClientCookie, initialClientCookie, effectiveClientCookie],
      tenantId,
      persist,
    })

    const { expiresAt, session } = await mintFreshToken(signal)
    const refreshIntervalSec = config.refreshIntervalSec ?? DEFAULT_CLERK_REFRESH_SEC
    return {
      personaId: persona.id, handle: persona.handle, adapterUsed: 'clerk', headerType: 'cookie', expiresAt, session,
      ...(persist ? { refreshIntervalSec, refresh: async (refreshSignal?: AbortSignal) => { await mintFreshToken(refreshSignal) } } : {}),
    }
  }

  private async authenticateClerk(...args: StrategyArgs<typeof clerkLoginStrategy>): Promise<AuthenticateResult> {
    return await clerkLoginStrategy(this.strategyDeps, ...args)
  }

  private supabaseAuthAllowlist(
    persona: ResolvedPersona,
    config: PersonaLoginConfig,
    loginUrl: string,
  ): readonly string[] {
    try {
      const parsed = new URL(loginUrl)
      if (
        isHostedSupabaseHost(parsed.origin) &&
        isSupabaseCredentialHost(parsed.origin, persona.originAllowlist, config.loginUrl)
      ) {
        return [...persona.originAllowlist, parsed.origin]
      }
    } catch {
      // Malformed loginUrl will be rejected by assertCredentialTarget.
    }
    return persona.originAllowlist
  }

  private async authenticateSupabase(
    persona: ResolvedPersona,
    config: PersonaLoginConfig,
    email: string,
    password: string,
    targetOrigin: string,
    detectedSupabase?: { origin: string | null; apiKey: string | null },
    signal?: AbortSignal,
    tenantId?: string | null,
    persist = true, runId?: string,
  ): Promise<AuthenticateResult> {
    const ext = config as PersonaLoginConfig & {
      apikey?: string
      apiKey?: string
      headers?: Record<string, string>
    }
    const safeCustomHeaders: Record<string, string> = {}
    let explicitApiKey = ext.apiKey?.trim() || ext.apikey?.trim() || ''
    if (ext.headers && typeof ext.headers === 'object') {
      for (const [k, v] of Object.entries(ext.headers)) {
        const name = k.trim()
        const value = typeof v === 'string' ? v.trim() : ''
        if (!name || !value || !/^[A-Za-z0-9-]{1,64}$/.test(name)) continue
        const lower = name.toLowerCase()
        if (lower === 'host' || lower === 'content-length' || lower === 'cookie' || lower === 'connection' || lower === 'transfer-encoding' || lower === 'upgrade') {
          continue
        }
        if (lower === 'apikey') {
          if (!explicitApiKey) explicitApiKey = value
          continue
        }
        safeCustomHeaders[name] = value
      }
    }

    let discoveredOrigin = detectedSupabase?.origin ?? null
    let discoveredApiKey = detectedSupabase?.apiKey ?? null
    if (!detectedSupabase && (!explicitApiKey || !config.loginUrl)) {
      const inspected = await this.inspectTargetOrigin(targetOrigin, persona.originAllowlist, signal, config.loginUrl, tenantId)
      discoveredOrigin = inspected.supabaseOrigin
      discoveredApiKey = inspected.supabaseAnonKey
    }

    const apiKey = explicitApiKey || discoveredApiKey || ''

    let loginUrl: string
    if (config.loginUrl) {
      const parsed = new URL(config.loginUrl)
      if (!parsed.pathname.includes('/auth/v1/token')) {
        const basePath = parsed.pathname.replace(/\/+$/, '')
        parsed.pathname = basePath.endsWith('/auth/v1') ? `${basePath}/token` : `${basePath}/auth/v1/token`
      }
      if (!parsed.searchParams.has('grant_type')) {
        parsed.searchParams.set('grant_type', 'password')
      }
      loginUrl = parsed.toString()
    } else if (
      discoveredOrigin &&
      isSupabaseCredentialHost(discoveredOrigin, persona.originAllowlist, config.loginUrl)
    ) {
      loginUrl = `${discoveredOrigin}/auth/v1/token?grant_type=password`
    } else {
      loginUrl = `${targetOrigin}/auth/v1/token?grant_type=password`
    }

    const supabaseAllowlist = this.supabaseAuthAllowlist(persona, config, loginUrl)
    const loginTarget = await this.assertCredentialTarget(loginUrl, supabaseAllowlist, 'Supabase login URL')
    const baseHeaders: Record<string, string> = {
      ...safeCustomHeaders,
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...(apiKey ? { apikey: apiKey } : {}),
    }

    const res = await this.credentialFetch(
      loginUrl,
      {
        method: 'POST',
        headers: baseHeaders,
        body: JSON.stringify({ email, password }),
      },
      loginTarget,
      signal,
      this.timeoutMs,
      tenantId,
    )

    const rawText = await res.text()
    rejectUnexpectedRedirect(res, 'Supabase login')
    checkResponseForCaptchaOrMfa(rawText, loginUrl, email, mfaAbortMessage)

    let body: Record<string, unknown> = {}
    try {
      body = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {}
    } catch {
      // handled below
    }

    if (!res.ok) {
      const msg = String(body.error_description || body.msg || body.error || `HTTP ${res.status}`)
      const missingKeyHint = !apiKey && /api\s*key|apikey|no api key/i.test(msg)
        ? ' (configure loginConfig.apikey or ensure the Supabase public anon key is discoverable on the target origin)'
        : ''
      throw new PersonaAuthError(
        res.status === 400 || res.status === 401 ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED',
        `Supabase login failed (${res.status}): ${sanitizeErrorText(msg, [password])}${missingKeyHint}`,
      )
    }

    const accessToken = typeof body.access_token === 'string' ? body.access_token : ''
    if (!accessToken) {
      throw new PersonaAuthError('AUTH_FAILED', 'Supabase login response did not include access_token.')
    }
    let refreshToken = typeof body.refresh_token === 'string' ? body.refresh_token : ''
    const expiresInSec = typeof body.expires_in === 'number' && body.expires_in > 0 ? body.expires_in : 3600
    const expiresAt = typeof body.expires_at === 'number'
      ? body.expires_at * 1000
      : Date.now() + expiresInSec * 1000

    const session = this.finishSession(persona.sessionPath, {
      headerType: 'bearer', value: accessToken, expiresAt, adapterUsed: 'supabase', scrubTokens: [accessToken, refreshToken].filter(Boolean),
    }, persist)

    const refreshUrlObj = new URL(loginUrl)
    refreshUrlObj.searchParams.set('grant_type', 'refresh_token')
    const refreshUrl = refreshUrlObj.toString()

    const refreshIntervalSec = config.refreshIntervalSec ?? Math.max(15, Math.min(1800, Math.floor(expiresInSec * 0.75)))
    const flightKey = personaRefreshFlightKey('supabase', persona)
    if (persist) recordPersonaRefreshToken(flightKey, refreshToken, runId)
    const doRefresh = (refreshSignal?: AbortSignal): Promise<void> => {
      this.killSwitch.assertAllowed(tenantId ?? null)
      if (refreshSignal?.aborted) {
        return Promise.reject(
          refreshSignal.reason instanceof Error
            ? refreshSignal.reason
            : new PersonaAuthError('AUTH_FAILED', 'Supabase token refresh aborted.'),
        )
      }
      if (!refreshToken) return Promise.resolve()
      return runPersonaRefreshFlight(flightKey, async () => {
        refreshToken = latestPersonaRefreshToken(flightKey, refreshToken) ?? refreshToken
        const refreshTarget = await this.assertCredentialTarget(refreshUrl, supabaseAllowlist, 'Supabase refresh URL')
        const rRes = await this.credentialFetch(
          refreshUrl,
          {
            method: 'POST',
            headers: baseHeaders,
            body: JSON.stringify({ refresh_token: refreshToken }),
          },
          refreshTarget,
          refreshSignal,
          this.timeoutMs,
          tenantId,
        )
        const rText = await rRes.text()
        rejectUnexpectedRedirect(rRes, 'Supabase token refresh')
        checkResponseForCaptchaOrMfa(rText, refreshUrl, email, mfaAbortMessage)
        if (!rRes.ok) {
          throw new PersonaAuthError('AUTH_FAILED', `Supabase token refresh failed (${rRes.status}): ${sanitizeErrorText(rText, [password, refreshToken])}`)
        }
        const rBody = JSON.parse(rText) as Record<string, unknown>
        const nextAccess = typeof rBody.access_token === 'string' ? rBody.access_token : ''
        if (!nextAccess) throw new PersonaAuthError('AUTH_FAILED', 'Supabase refresh response missing access_token.')
        const nextRefresh = typeof rBody.refresh_token === 'string' && rBody.refresh_token ? rBody.refresh_token : refreshToken
        const nextExpIn = typeof rBody.expires_in === 'number' && rBody.expires_in > 0 ? rBody.expires_in : expiresInSec
        const nextExpiresAt = typeof rBody.expires_at === 'number'
          ? rBody.expires_at * 1000
          : Date.now() + nextExpIn * 1000
        refreshToken = nextRefresh
        recordPersonaRefreshToken(flightKey, nextRefresh, runId)
        writePersonaSessionFile(persona.sessionPath!, {
          headerType: 'bearer',
          value: nextAccess,
          expiresAt: nextExpiresAt,
          adapterUsed: 'supabase',
          scrubTokens: [nextAccess, nextRefresh].filter(Boolean),
        })
      }, { runId })
    }

    return {
      personaId: persona.id, handle: persona.handle, adapterUsed: 'supabase', headerType: 'bearer', expiresAt, session,
      refreshIntervalSec: persist && refreshToken ? refreshIntervalSec : undefined,
      refresh: persist && refreshToken ? doRefresh : undefined,
    }
  }

  private async authenticateJson(
    persona: ResolvedPersona,
    config: PersonaLoginConfig,
    email: string,
    password: string,
    targetOrigin: string,
    signal?: AbortSignal,
    tenantId?: string | null,
    persist = true, runId?: string,
  ): Promise<AuthenticateResult> {
    // Optional v5 session-hardening knobs (accepted structurally so older persisted configs stay valid).
    const ext = config as PersonaLoginConfig & {
      csrfPrefetchUrl?: string
      refreshUrl?: string
      refreshTokenJsonPath?: string
    }
    const loginUrl = config.loginUrl || `${targetOrigin}/api/auth/login`
    const emailField = config.emailField || 'email'
    const passwordField = config.passwordField || 'password'
    const loginHeaders: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...credentialOriginHeaders(loginUrl, config.headers),
    }
    let csrfCookies = new Map<string, string>()

    // Optional CSRF pre-fetch: cookie + token seeding for JSON logins behind CSRF middleware.
    if (ext.csrfPrefetchUrl) {
      try {
        const csrfTarget = await this.assertCredentialTarget(ext.csrfPrefetchUrl, persona.originAllowlist, 'CSRF pre-fetch URL')
        const csrfRes = await this.credentialFetch(
          ext.csrfPrefetchUrl,
          { method: 'GET', headers: { Accept: 'application/json,text/html;q=0.9,*/*;q=0.8' }, redirect: 'manual' },
          csrfTarget,
          signal,
          Math.min(this.timeoutMs, 8_000),
          tenantId,
        )
        const csrfText = (await csrfRes.text()).slice(0, 100_000)
        checkResponseForCaptchaOrMfa(csrfText, ext.csrfPrefetchUrl, email, mfaAbortMessage)
        csrfCookies = extractSetCookies(csrfRes.headers)
        if (csrfCookies.size > 0) loginHeaders.Cookie = cookiesToHeader(csrfCookies)
        let token = csrfRes.headers.get('x-csrf-token') || csrfRes.headers.get('x-xsrf-token') || ''
        if (!token) {
          try {
            const parsed = JSON.parse(csrfText) as unknown
            for (const path of ['csrfToken', 'csrf_token', 'xsrfToken', 'token', 'data.csrfToken']) {
              const candidate = getJsonPath(parsed, path)
              if (candidate) { token = candidate; break }
            }
          } catch {
            const meta = /<meta[^>]+(?:name|property)=["'](?:csrf-token|xsrf-token|_csrf)["'][^>]*content=["']([^"']+)["']/i.exec(csrfText)
            if (meta?.[1]) token = meta[1]
          }
        }
        if (token) loginHeaders['X-CSRF-Token'] = token
      } catch (err) {
        if (err instanceof KillSwitchTrippedError) throw err
        if (err instanceof PersonaAuthError) throw err
        // Pre-fetch is best-effort; the login itself remains authoritative.
      }
    }

    const loginTarget = await this.assertCredentialTarget(loginUrl, persona.originAllowlist, 'JSON login URL')
    const res = await this.credentialFetch(
      loginUrl,
      {
        method: 'POST',
        headers: loginHeaders,
        body: JSON.stringify({ ...(config.extraBodyFields ?? {}), [emailField]: email, [passwordField]: password }),
      },
      loginTarget,
      signal,
      this.timeoutMs,
      tenantId,
    )

    const rawText = await res.text()
    rejectUnexpectedRedirect(res, 'JSON login')
    checkResponseForCaptchaOrMfa(rawText, loginUrl, email, mfaAbortMessage)

    let body: unknown = null
    try {
      body = rawText ? JSON.parse(rawText) : null
    } catch {
      body = null
    }

    if (!res.ok) {
      const rec = (body && typeof body === 'object') ? (body as Record<string, unknown>) : {}
      const detail = String(rec.error || rec.message || rawText.slice(0, 160) || `HTTP ${res.status}`)
      throw new PersonaAuthError(
        res.status === 401 || res.status === 403 ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED',
        `JSON login failed (${res.status}): ${sanitizeErrorText(detail, [password])}`,
      )
    }

    const refreshTokenPath = ext.refreshTokenJsonPath || 'refresh_token'
    const refreshToken = (body && typeof body === 'object') ? getJsonPath(body, refreshTokenPath) : null
    const refreshUrl = ext.refreshUrl ?? null
    const tokenPath = config.tokenJsonPath || 'access_token'
    const refreshIntervalSec = config.refreshIntervalSec ??
      Math.max(60, Math.min(900, Math.floor(((decodeJwtPayload(getJsonPath(body ?? {}, tokenPath) ?? '')?.exp ?? 0) * 1000 - Date.now()) / 2000) || 300))

    const persistBearer = (token: string, scrub: string[]): AuthenticateResult => {
      const claims = decodeJwtPayload(token)
      const expiresAt = claims?.exp ? claims.exp * 1000 : undefined
      const flightKey = personaRefreshFlightKey('json', persona)
      if (persist) recordPersonaRefreshToken(flightKey, refreshToken, runId)
      let currentRefreshToken = refreshToken
      const doRefresh = refreshUrl && refreshToken
        ? (refreshSignal?: AbortSignal): Promise<void> => {
            this.killSwitch.assertAllowed(tenantId ?? null)
            if (refreshSignal?.aborted) {
              return Promise.reject(
                refreshSignal.reason instanceof Error
                  ? refreshSignal.reason
                  : new PersonaAuthError('AUTH_FAILED', 'JSON token refresh aborted.'),
              )
            }
            return runPersonaRefreshFlight(flightKey, async () => {
              currentRefreshToken = latestPersonaRefreshToken(flightKey, currentRefreshToken)
              const refreshTarget = await this.assertCredentialTarget(refreshUrl, persona.originAllowlist, 'JSON refresh URL')
              const rr = await this.credentialFetch(
                refreshUrl,
                {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...credentialOriginHeaders(refreshUrl, config.headers) },
                  body: JSON.stringify({ refresh_token: currentRefreshToken }),
                },
                refreshTarget,
                refreshSignal,
                this.timeoutMs,
                tenantId,
              )
              const rt = await rr.text()
              rejectUnexpectedRedirect(rr, 'JSON refresh')
              if (!rr.ok) {
                throw new PersonaAuthError('AUTH_FAILED', `JSON refresh failed (${rr.status}): ${sanitizeErrorText(rt.slice(0, 160), [currentRefreshToken ?? '', password])}`)
              }
              let rb: unknown = null
              try { rb = rt ? JSON.parse(rt) : null } catch { rb = null }
              const nextToken = rb ? getJsonPath(rb, tokenPath) : null
              if (!nextToken) throw new PersonaAuthError('AUTH_FAILED', 'JSON refresh response missing access token.')
              const nextRefresh = rb ? getJsonPath(rb, refreshTokenPath) : null
              currentRefreshToken = nextRefresh ?? currentRefreshToken
              recordPersonaRefreshToken(flightKey, currentRefreshToken, runId)
              writePersonaSessionFile(persona.sessionPath!, {
                headerType: 'bearer',
                value: nextToken,
                expiresAt: decodeJwtPayload(nextToken)?.exp ? decodeJwtPayload(nextToken)!.exp! * 1000 : undefined,
                adapterUsed: 'json',
                scrubTokens: [nextToken, currentRefreshToken ?? '', ...scrub],
              })
            }, { runId })
          }
        : undefined
      const session = this.finishSession(persona.sessionPath, {
        headerType: 'bearer', value: token, expiresAt, adapterUsed: 'json',
        scrubTokens: [token, ...(currentRefreshToken ? [currentRefreshToken] : []), ...scrub],
      }, persist)
      return {
        personaId: persona.id, handle: persona.handle, adapterUsed: 'json', headerType: 'bearer', expiresAt, session,
        ...(persist && doRefresh ? { refresh: doRefresh, refreshIntervalSec } : {}),
      }
    }

    // 1. Explicit Authorization response header (IdP / gateway style).
    const authResponseToken = extractBearerToken(res.headers.get('authorization') ?? undefined)
    if (authResponseToken) return persistBearer(authResponseToken, [])

    // 2. Explicit tokenJsonPath.
    if (config.tokenJsonPath && body) {
      const token = getJsonPath(body, config.tokenJsonPath)
      if (!token) {
        throw new PersonaAuthError('AUTH_FAILED', `JSON login succeeded (${res.status}) but tokenJsonPath "${config.tokenJsonPath}" was not found in response.`)
      }
      return persistBearer(token, [])
    }

    // 3. Set-Cookie session (R4-H-17: apply auth-relevant cookie-name quality rule per pair).
    // CSRF pre-fetch cookies stay in the jar unless the login response overwrites them by name.
    const loginCookies = extractSetCookies(res.headers)
    const cookies = loginCookies.size > 0 ? new Map([...csrfCookies, ...loginCookies]) : loginCookies
    if (cookies.size > 0) {
      const cookieHeader = cookiesToHeader(cookies)
      const scrubTokens = extractScrubbableCookieMapNeedles(cookies)
      const session = this.finishSession(persona.sessionPath, {
        headerType: 'cookie', value: cookieHeader, adapterUsed: 'json', scrubTokens,
      }, persist)
      return { personaId: persona.id, handle: persona.handle, adapterUsed: 'json', headerType: 'cookie', session }
    }

    // 4. Standard JSON token fields.
    const candidatePaths = [
      'access_token',
      'token',
      'accessToken',
      'session.token',
      'session.access_token',
      'session.accessToken',
      'data.token',
      'data.access_token',
      'data.accessToken',
    ]
    if (body) {
      for (const path of candidatePaths) {
        const token = getJsonPath(body, path)
        if (token) return persistBearer(token, [])
      }
    }

    throw new PersonaAuthError(
      'AUTH_FAILED',
      `JSON login returned HTTP ${res.status} without Set-Cookie headers or a recognizable token field. Specify tokenJsonPath or verify the login endpoint.`,
    )
  }

  private async authenticateOidc(...args: StrategyArgs<typeof oidcLoginStrategy>): Promise<AuthenticateResult> {
    return await oidcLoginStrategy(this.strategyDeps, ...args)
  }

  private async createFormLoopbackProxy(params: {
    allowedOrigins: ReadonlySet<string>
    scopeForSubresources: readonly string[]
    pinnedHosts: ReadonlyMap<string, readonly string[]>
  }): Promise<EgressLoopbackProxy> {
    const { allowedOrigins, scopeForSubresources, pinnedHosts } = params
    const allowedLoopbackHosts = new Set<string>()
    const allowedPorts = new Set<number>([443])
    for (const origin of allowedOrigins) {
      try {
        const parsed = new URL(origin)
        const norm = normalizeHostname(parsed.hostname)
        if (norm && isLoopbackLiteral(norm)) allowedLoopbackHosts.add(norm)
        const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80)
        if (Number.isInteger(port) && port >= 1 && port <= 65_535) allowedPorts.add(port)
      } catch {
        // Ignore malformed entries.
      }
    }
    return await this.egress.createLoopbackProxy({
      allowLocalLab: false,
      allowHttp: false,
      ...(allowedLoopbackHosts.size > 0 ? { allowedLoopbackOnlyHosts: [...allowedLoopbackHosts] } : {}),
      allowConnectPort: port => allowedPorts.has(port),
      allowOrigin: (origin, method, url) => {
        const exactAllowed = allowedOrigins.has(origin)
        if (method === 'CONNECT') {
          if (exactAllowed || isOriginInScope(origin, scopeForSubresources)) return true
          if (allowedLoopbackHosts.size > 0 && origin.startsWith('https://')) {
            const httpAlt = origin.replace(/^https:/i, 'http:')
            if (allowedOrigins.has(httpAlt)) return true
          }
          return { allowed: false, reason: `Form-login proxy denied CONNECT origin "${origin}".` }
        }
        if (url.protocol === 'http:' && !exactAllowed) {
          return { allowed: false, reason: `Form-login proxy denied non-allowlisted HTTP origin "${origin}".` }
        }
        const isReadOnly = method === 'GET' || method === 'HEAD'
        if (exactAllowed || (isReadOnly && isOriginInScope(origin, scopeForSubresources))) return true
        return { allowed: false, reason: `Form-login proxy denied out-of-scope origin "${origin}".` }
      },
      resolveHost: async hostname => {
        const norm = normalizeHostname(hostname)
        const pinned = pinnedHosts.get(norm)
        if (pinned && pinned.length > 0) return [...pinned]
        return await this.resolveHost(hostname)
      },
      timeoutMs: this.timeoutMs,
      maxResponseBytes: MAX_PINNED_RESPONSE_BYTES,
    })
  }

  private async authenticateForm(...args: StrategyArgs<typeof formLoginStrategy>): Promise<AuthenticateResult> {
    return await formLoginStrategy(this.strategyDeps, ...args)
  }

  async startRunRefreshers(
    storage: Store,
    runId: string,
    projectId: string,
    approvedPersonaIds: readonly string[],
    signal?: AbortSignal,
  ): Promise<AuthenticateResult[]> {
    return await startPersonaRunRefreshers(this.refresherHost, storage, runId, projectId, approvedPersonaIds, signal)
  }

  /**
   * H-23: Bootstrap ephemeral, short-lived persona sessions for post-completion retests; returns an
   * `inconclusive` handle (never a stale session) when any required login persona cannot be refreshed.
   */
  async bootstrapEphemeralRunSessions(
    storage: Store,
    opts: EphemeralSessionBootstrapOptions,
  ): Promise<EphemeralPersonaSessionHandle> {
    return await bootstrapEphemeralPersonaSessions(this.refresherHost, storage, opts)
  }

  /** Run a post-completion retest callback inside an auto-disposed ephemeral session scope. */
  async withEphemeralRunSessions<T>(
    storage: Store,
    opts: EphemeralSessionBootstrapOptions,
    fn: (handle: EphemeralPersonaSessionHandle) => Promise<T>,
  ): Promise<T> {
    const handle = await this.bootstrapEphemeralRunSessions(storage, opts)
    try {
      return await fn(handle)
    } finally {
      handle.dispose()
    }
  }

  stopRunRefreshers(runId: string): void {
    const timers = this.runTimers.get(runId)
    if (timers) {
      for (const timer of timers) clearInterval(timer)
      this.runTimers.delete(runId)
    }
    const ctrl = this.runControllers.get(runId)
    if (ctrl) {
      this.runControllers.delete(runId)
      ctrl.releaseOuterSignal?.()
      ctrl.releaseKillSwitch()
      if (!ctrl.controller.signal.aborted) {
        ctrl.controller.abort(new Error(`Persona refreshers stopped for run ${runId}.`))
      }
    }
    this.sessionPool.unregisterRun(runId)
    const prefix = `${runId}:`
    for (const key of [...this.reauthHandlers.keys()]) {
      if (key.startsWith(prefix)) this.reauthHandlers.delete(key)
    }
  }

  stopAll(): void {
    const allRunIds = new Set<string>([
      ...this.runTimers.keys(),
      ...this.runControllers.keys(),
    ])
    for (const runId of allRunIds) {
      this.stopRunRefreshers(runId)
    }
    this.runTimers.clear()
    this.runControllers.clear()
    this.reauthHandlers.clear()
  }
}

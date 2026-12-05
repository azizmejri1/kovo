/**
 * Persona authentication facade: `PersonaAuthManager` (adapter resolution + dispatch, operator session import,
 * drizzle-backed refresher scope inputs) over `PersonaAuthManagerBase` (credential transport, target validation,
 * session pool + run refresher lifecycle), plus the provider-specific pieces that stay beside it.
 * Strategy and helper bodies live in the `persona-auth-*.ts` sub-modules; every historical export of this
 * module is re-exported here unchanged.
 */

import type { AuthAdapterContext, AuthAdapterRegistry, AuthStrategyHost, CredentialAuthRequest } from './spi.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { AuthenticateResult, PersonaAuthStrategyDeps, PersonaSessionPoolOptions, PlaywrightFormBrowserLike } from './persona-auth-types.ts'
import type { BrowserSessionChromiumLaunchOptions, PlaywrightBrowserLike } from './browser-session-auth.ts'
import { isBrowserSessionConfig, resolveRunPersonas, writePersonaSessionFile } from '../custody/vault.ts'
import type { BrowserSessionLoginConfig, MintedPersonaSession, PersonaCookieRecord, PersonaStorageSnapshot, ResolvedPersona } from '../custody/vault.ts'
import type { CustodyVault } from '../custody/spi.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type { PersonaLoginAdapter } from '../../../domain.ts'
import { detectSoft200SessionExpiry, reauthSucceeded } from './session-expiry.ts'
import type { SessionExpiryResponseInput, SessionExpirySignal } from './session-expiry.ts'
import type { ScopeEvaluator } from '../../core/scope/spi.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { and, desc, eq, inArray, notInArray } from 'drizzle-orm'
import { brokerExchanges, projectAssets, runs } from '../../storage/schema.ts'
import { buildImportedBundle, isOriginInScope, storageStateCookieToRecord } from './persona-auth-cookies.ts'
import { decodeJwtPayloadObject, isJwtTokenCharCode } from './persona-auth-tokens.ts'
import { clerkLoginStrategy, oidcLoginStrategy } from './persona-auth-login.ts'
import { collectRunModifiedPaths } from './run-modified-paths.ts'
import { browserSessionLoginStrategy, formLoginStrategy } from './persona-auth-browser.ts'
import { PersonaAuthManagerBase } from './persona-auth-manager-base.ts'
import { jsonLoginStrategy } from './persona-auth-json.ts'
import { clerkClientCookieLoginStrategy } from './persona-auth-clerk-client.ts'
import { inspectProviderTargetOrigin, isHostedSupabaseHost, isSupabaseCredentialHost, supabaseLoginStrategy } from './persona-auth-supabase.ts'
import type { ProviderDiscoveryHost } from './persona-auth-supabase.ts'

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
export { decodeClerkPublishableKey, generateTotp, normalizeTotpSeed } from './persona-auth-tokens.ts'
export { isHostInScope, isOriginInScope } from './persona-auth-cookies.ts'
export { PersonaSessionCloneImpl, PersonaSessionPool, personaPoolKey } from './persona-auth-pool.ts'
export { isClerkCredentialHost } from './persona-auth-login.ts'
export { buildFormChromiumLaunchOptions, formChromiumLaunchArgs, launchDefaultChromium } from './persona-auth-browser.ts'
export { isHostedSupabaseHost, isSupabaseCredentialHost }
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
/** Arguments of an extracted strategy after its deps and a facade-owned host input. */
type HostedStrategyArgs<F> = F extends (deps: PersonaAuthStrategyDeps, host: never, ...args: infer A) => unknown ? A : never

/** Clerk `__client` lookup failure text that marks the captured cookie itself as invalid. */
const CLERK_CLIENT_REJECTION_RE = /client|session|cookie|unauthorized|expired/i
const PROVIDER_DISCOVERY: ProviderDiscoveryHost = Object.freeze({ extractSupabaseConfigFromText, maxScanChars: MAX_SUPABASE_SCAN_CHARS })

export class PersonaAuthManager extends PersonaAuthManagerBase {
  constructor(options: PersonaAuthManagerOptions = {}) {
    super(options, DEFAULT_CLERK_REFRESH_SEC, mfaAbortMessage)
  }

  protected async inspectTargetOrigin(...args: HostedStrategyArgs<typeof inspectProviderTargetOrigin>) {
    return await inspectProviderTargetOrigin(this.strategyDeps, PROVIDER_DISCOVERY, ...args)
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
  protected resolveBrowserRefresherHostInputs(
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
    ...args: HostedStrategyArgs<typeof clerkClientCookieLoginStrategy>
  ): Promise<AuthenticateResult> {
    return await clerkClientCookieLoginStrategy(this.strategyDeps, CLERK_CLIENT_REJECTION_RE, ...args)
  }

  private async authenticateClerk(...args: StrategyArgs<typeof clerkLoginStrategy>): Promise<AuthenticateResult> {
    return await clerkLoginStrategy(this.strategyDeps, ...args)
  }

  private async authenticateSupabase(...args: HostedStrategyArgs<typeof supabaseLoginStrategy>): Promise<AuthenticateResult> {
    return await supabaseLoginStrategy(this.strategyDeps, PROVIDER_DISCOVERY, ...args)
  }

  private async authenticateJson(...args: StrategyArgs<typeof jsonLoginStrategy>): Promise<AuthenticateResult> {
    return await jsonLoginStrategy(this.strategyDeps, ...args)
  }

  private async authenticateOidc(...args: StrategyArgs<typeof oidcLoginStrategy>): Promise<AuthenticateResult> {
    return await oidcLoginStrategy(this.strategyDeps, ...args)
  }

  private async authenticateForm(...args: StrategyArgs<typeof formLoginStrategy>): Promise<AuthenticateResult> {
    return await formLoginStrategy(this.strategyDeps, ...args)
  }
}

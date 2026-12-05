/**
 * Universal, IdP-agnostic Browser Session Authentication (`BrowserSessionAuth`).
 *
 * Works for every modern web app (Clerk, Auth0, Supabase, Firebase, NextAuth, Google/GitHub SSO,
 * Passkeys, MFA, CAPTCHAs) with ZERO IdP-specific code:
 *
 * 1. Interactive Login Capture via Embedded CDP Screencast (`startInteractiveLoginCapture`):
 *    - Launches an isolated Playwright Chromium context routed exclusively through
 *      `EgressGateway.createLoopbackProxy` (enforcing SSRF/metadata/scope policy).
 *    - Streams live JPEG frames + current URL over CDP `Page.startScreencast` (1280x800, quality ~75)
 *      and forwards mouse/keyboard/navigation events so operators can sign in directly inside Kovo's
 *      UI (including over Tailscale or inside Docker!).
 *    - On completion, snapshots full `context.storageState()` (cookies across app + IdP domains +
 *      `localStorage`) plus any observed `Authorization`/auth headers sent to `targetOrigin`, closes
 *      Chromium cleanly, and returns a storable `BrowserStorageBundle`.
 *    - Enforces strict TTL (default & max 5 min), single-use session IDs, and guaranteed cleanup.
 *
 * 2. Generic Headless `storageState` Auto-Refresh (`refreshBrowserSession`):
 *    - Loads the persisted `storageState` into a fresh headless Playwright context routed through
 *      `EgressGateway.createLoopbackProxy`.
 *    - Navigates to `targetOrigin + (verifyPath || '/')` and waits briefly (`networkidle` / ~2–4s)
 *      so the app's own client-side JS SDK automatically refreshes short-lived JWTs/cookies.
 *    - Captures updated cookies + `localStorage` + observed `Authorization` headers, atomically
 *      persists the updated `BrowserStorageBundle` back to disk (`0600`), and returns fresh
 *      `MintedPersonaSession` material.
 *
 * Module layout: this file is the backward-compatible facade and keeps the scope/egress guards, refresh,
 * escrow, and persona persistence. Split-out siblings: `browser-session-auth-types.ts` (shared types),
 * `-origins.ts` (host/origin admission, launch options, refresh storage scoping), `-interactive.ts`
 * (capture request observation + origin classification), `-capture.ts` (capture session runner), and
 * `-capture-input.ts` (CDP mouse/keyboard forwarding).
 */
import { randomBytes } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import { assetOriginForEnvironment } from '../../../domain.ts'
import type { PersonaLoginConfig, PersonaPrivilege } from '../../../domain.ts'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import {
  formatChromiumSandboxError,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
  newHardenedBrowserContext,
} from '../browser/launch.ts'
export { formatChromiumSandboxError as formatChromiumSandboxLaunchError }
import {
  createTargetRequestObserver,
  mergeRefreshObservedHeaders,
} from './browser-session-headers.ts'
import { defaultEgressBoundary as egressBoundary } from '../egress/spi.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import {
  buildSessionFromBrowserBundle,
  createBrowserSessionPersona,
  normalizeBrowserStorageBundle,
  normalizePlaywrightStorageState,
  updateBrowserSessionPersona,
  writeBrowserSessionCredentialFile,
} from '../custody/vault.ts'
import type {
  BrowserSessionLoginConfig,
  BrowserStorageBundle,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
} from '../custody/vault.ts'
import { personas } from '../../storage/schema.ts'
import { createOrderedRefreshTeardown, normalizeRefreshAbortError, throwIfRefreshAborted } from './refresh-abort.ts'
import { assertBrowserSessionLive, normalizeVerifyPath, wireTruthStorageBearer } from './session-liveness.ts'
import type { Store } from '../../store.ts'

export type {
  BrowserStorageBundle,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
}
import { normalizeHostname } from '../../public-suffix.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { defaultScopeEvaluator as scopeEvaluator } from '../../core/scope/spi.ts'
import { defaultCustodyVault as custodyVault } from '../custody/spi.ts'
import { runInteractiveLoginCapture } from './browser-session-auth-capture.ts'
import {
  classifyCapturedOriginsWithIdpHosts,
  summarizeBrowserStorageBundle,
} from './browser-session-auth-interactive.ts'
import {
  assertAllowedBrowserHost,
  buildBrowserSessionChromiumLaunchOptions,
  filterStorageStateForRefresh,
  isVerifyPathModifiedByRun,
  normalizeTargetOrigin,
  validateAndNormalizeOriginEntry,
  wwwSiblingOrigin,
} from './browser-session-auth-origins.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  CaptureSessionState,
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightBrowserLike,
  PlaywrightContextLike,
  PlaywrightPageLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
} from './browser-session-auth-types.ts'
import { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'
export type {
  CaptureKeyInput,
  CaptureMouseInput,
  PlaywrightCdpSessionLike,
} from './browser-session-auth-capture-input.ts'
export {
  formatInteractiveNavigationError,
  summarizeBrowserStorageBundle,
} from './browser-session-auth-interactive.ts'
export {
  browserSessionChromiumArgs,
  buildBrowserSessionChromiumLaunchOptions,
  cookieMatchesAllowedOrigins,
  filterStorageStateForRefresh,
  isVerifyPathModifiedByRun,
  wwwSiblingOrigin,
} from './browser-session-auth-origins.ts'
export type {
  BrowserSessionChromiumLaunchOptions,
  BrowserSessionRefreshBlockedCode,
  CaptureSessionState,
  CaptureStreamEvent,
  CaptureSummary,
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightBrowserLike,
  PlaywrightContextLike,
  PlaywrightPageLike,
  PlaywrightRouteLike,
  PlaywrightWebSocketRouteLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
  ScreencastFrame,
} from './browser-session-auth-types.ts'
export { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'

// ---------------------------------------------------------------------------
// Constants & Types
// ---------------------------------------------------------------------------

export const DEFAULT_CAPTURE_TTL_MS = 5 * 60 * 1000 // 5 minutes
export const MAX_CAPTURE_TTL_MS = 5 * 60 * 1000
export const DEFAULT_CAPTURE_ESCROW_TTL_MS = 5 * 60 * 1000 // 5 minutes
export const MAX_CAPTURE_ESCROW_TTL_MS = 5 * 60 * 1000
export const MAX_CAPTURE_ESCROW_ENTRIES = 64
export const CAPTURE_TOKEN_PREFIX = 'cap_tok_'
export const DEFAULT_CAPTURE_VIEWPORT = { width: 1280, height: 800 } as const
export const DEFAULT_SCREENCAST_QUALITY = 75
export const DEFAULT_REFRESH_SETTLE_MS = 2_500
export const DEFAULT_REFRESH_TIMEOUT_MS = 20_000
export const MAX_CONCURRENT_CAPTURES = 4

export interface StartInteractiveCaptureOptions {
  projectId: string
  targetOrigin: string
  allowLocalLab?: boolean
  /** Optional additional allowlisted origins for observing target auth headers. */
  allowedOrigins?: readonly string[]
  /** Explicit, operator-approved IdP origins permitted during login capture. */
  idpOrigins?: readonly string[]
  /** Optional project ScopePolicy enforced on capture egress. */
  scopePolicy?: ScopePolicy
  /** Max capture session lifetime in ms (default & hard cap: 5 minutes). */
  ttlMs?: number
  viewport?: { width: number; height: number }
  jpegQuality?: number
  /** Optional callback invoked when the capture transitions to expired/canceled/completed. */
  onClosed?: (id: string, state: CaptureSessionState) => void
  /** Injectable browser launcher / DNS resolver for deterministic testing. */
  launchBrowser?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>
  resolveHost?: (hostname: string) => Promise<string[]>
}

async function launchDefaultBrowserSessionChromium(
  opts: BrowserSessionChromiumLaunchOptions,
): Promise<PlaywrightBrowserLike> {
  return await launchPlaywrightChromium<PlaywrightBrowserLike>({
    headless: true,
    chromiumSandbox: opts.chromiumSandbox,
    args: opts.args,
  })
}

export interface BrowserSessionEgressPolicy {
  readonly targetOrigin: string
  /** Target + persona.originAllowlist origins (intersected with ScopePolicy when provided). */
  readonly personaOrigins: ReadonlySet<string>
  /** Explicit, operator-approved IdP origins (from explicit IdP config and/or ScopePolicy.authOrigins). */
  readonly idpOrigins: ReadonlySet<string>
  /** Union of `personaOrigins` and `idpOrigins` — the ONLY origins permitted by the proxy. */
  readonly allowedOrigins: ReadonlySet<string>
  readonly allowLocalLab: boolean
  /** Effective ScopePolicy (with approved `idpOrigins` merged into `authOrigins`) when provided. */
  readonly scopePolicy?: ScopePolicy
}

/**
 * R3-H-3: Resolve the strict egress policy for unattended browser-session refresh.
 * Egress is strictly scoped to:
 *   1. `persona.originAllowlist` (plus `targetOrigin` and automatic `apex <-> www.` sibling alias,
 *      intersected with `scopePolicy` when provided), AND
 *   2. Explicit, operator-approved IdP origins (`idpOrigins` + `scopePolicy.authOrigins`).
 * Arbitrary public HTTPS origins are NEVER permitted.
 */
export function resolveBrowserSessionEgressPolicy(params: {
  targetUrl: URL
  allowLocalLab: boolean
  allowedOrigins?: readonly string[]
  idpOrigins?: readonly string[]
  scopePolicy?: ScopePolicy
}): BrowserSessionEgressPolicy {
  const { targetUrl, allowLocalLab, allowedOrigins, idpOrigins, scopePolicy } = params
  const targetOrigin = normalizeScopeOrigin(targetUrl.origin)
  if (!targetOrigin) {
    throw new Error('targetOrigin must be a valid HTTP(S) origin.')
  }

  const approvedIdpSet = new Set<string>()
  for (const entry of idpOrigins ?? []) {
    const normalized = validateAndNormalizeOriginEntry(entry, allowLocalLab, 'idpOrigins', true)
    if (normalized) approvedIdpSet.add(normalized)
  }
  for (const entry of scopePolicy?.authOrigins ?? []) {
    const normalized = validateAndNormalizeOriginEntry(entry, allowLocalLab, 'scopePolicy.authOrigins', false)
    if (normalized) approvedIdpSet.add(normalized)
  }

  let effectiveScopePolicy: ScopePolicy | undefined = scopePolicy
    ? {
        ...scopePolicy,
        authOrigins: [...new Set([...(scopePolicy.authOrigins ?? []), ...approvedIdpSet])],
      }
    : undefined

  if (effectiveScopePolicy && scopeEvaluator.originRole(effectiveScopePolicy, targetOrigin) === null) {
    throw new Error(`targetOrigin "${targetOrigin}" is outside the project ScopePolicy.`)
  }

  const personaSet = new Set<string>([targetOrigin])
  for (const entry of allowedOrigins ?? []) {
    const normalized = validateAndNormalizeOriginEntry(entry, allowLocalLab, 'originAllowlist', false)
    if (!normalized) continue
    if (effectiveScopePolicy && scopeEvaluator.originRole(effectiveScopePolicy, normalized) === null) continue
    personaSet.add(normalized)
  }

  // Automatically permit the exact `apex <-> www.` sibling alias for first-party persona origins
  // so apex -> www. redirects (e.g. 308 https://dyad.sh/ -> https://www.dyad.sh/) never fail
  // with ERR_TUNNEL_CONNECTION_FAILED. Never expands arbitrary subdomains or multi-tenant suffixes.
  const addedWwwSiblings: string[] = []
  for (const origin of [...personaSet]) {
    const sibling = wwwSiblingOrigin(origin)
    if (!sibling || personaSet.has(sibling)) continue
    const validatedSibling = validateAndNormalizeOriginEntry(sibling, allowLocalLab, 'originAllowlist', false)
    if (!validatedSibling || personaSet.has(validatedSibling)) continue
    personaSet.add(validatedSibling)
    addedWwwSiblings.push(validatedSibling)
  }

  if (effectiveScopePolicy && addedWwwSiblings.length > 0) {
    effectiveScopePolicy = {
      ...effectiveScopePolicy,
      targetOrigins: [...new Set([...effectiveScopePolicy.targetOrigins, ...addedWwwSiblings])],
    }
  }

  const unionSet = new Set<string>([...personaSet, ...approvedIdpSet])
  return {
    targetOrigin,
    personaOrigins: personaSet,
    idpOrigins: approvedIdpSet,
    allowedOrigins: unionSet,
    allowLocalLab,
    ...(effectiveScopePolicy ? { scopePolicy: effectiveScopePolicy } : {}),
  }
}

/**
 * Narrow first-party token/session refresh path matcher (R4-H-3).
 * Unattended browser session refresh blocks non-GET/HEAD mutations to target origins unless
 * targeting an approved IdP origin or an explicit first-party token-refresh endpoint via POST.
 */
const FIRST_PARTY_TOKEN_REFRESH_PATH_RE =
  /(?:^|\/)(?:(?:oauth2?|oidc|auth|session|jwt|sso|clerk|supabase)\/(?:v\d+\/)?(?:token|refresh|session)|(?:api\/)?(?:v\d+\/)?(?:auth\/)?(?:refresh|token)(?:-?refresh)?)\/?$/i

/**
 * R3-H-3 / R4-H-3: Fail-closed origin and method predicate for the browser-session loopback proxy
 * and browser routes.
 * Permits ONLY origins in `policy.allowedOrigins` (persona allowlist + explicit approved IdP origins),
 * enforcing scheme, `allowLocalLab`, `ScopePolicy` (`routeDenylist`), and blocking non-GET/HEAD
 * mutations to target origins unless targeting an approved IdP/token-refresh endpoint.
 */
export function evaluateBrowserSessionProxyOrigin(
  policy: BrowserSessionEgressPolicy,
  origin: string,
  method: string,
  url: URL,
): { allowed: true } | { allowed: false; reason: string } {
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { allowed: false, reason: `Browser session proxy refused unsupported scheme "${url.protocol}" for "${origin}".` }
  }
  if (url.protocol === 'http:' && !policy.allowLocalLab) {
    return { allowed: false, reason: `Browser session proxy refused plaintext HTTP origin "${origin}".` }
  }
  const normalized = normalizeScopeOrigin(origin) ?? normalizeScopeOrigin(url.origin)
  if (!normalized || !policy.allowedOrigins.has(normalized)) {
    return {
      allowed: false,
      reason: `Browser session proxy refused out-of-scope origin "${normalized ?? origin}" (not in persona allowlist or approved IdP origins).`,
    }
  }
  const upperMethod = (method || 'GET').toUpperCase()
  const isApprovedIdpOrigin = policy.idpOrigins.has(normalized)
  if (policy.scopePolicy) {
    const role = scopeEvaluator.originRole(policy.scopePolicy, normalized)
    if (!role) {
      return {
        allowed: false,
        reason: `Browser session proxy refused origin "${normalized}" outside project ScopePolicy.`,
      }
    }
    if (upperMethod !== 'CONNECT' && role === 'target') {
      const pathAndQuery = `${url.pathname}${url.search}`
      if (scopeEvaluator.isRouteDenylisted(policy.scopePolicy, pathAndQuery)) {
        return {
          allowed: false,
          reason: `Browser session proxy refused denylisted route "${pathAndQuery}" on "${normalized}".`,
        }
      }
    }
  }
  // R4-H-3: Block non-GET/HEAD requests to target origins inside the unattended refresher
  // unless targeting an approved IdP token endpoint (or narrow first-party token refresh POST).
  if (
    upperMethod !== 'GET' &&
    upperMethod !== 'HEAD' &&
    upperMethod !== 'OPTIONS' &&
    upperMethod !== 'CONNECT'
  ) {
    const allowedTokenPost =
      upperMethod === 'POST' &&
      (isApprovedIdpOrigin || FIRST_PARTY_TOKEN_REFRESH_PATH_RE.test(url.pathname))
    if (!allowedTokenPost) {
      return {
        allowed: false,
        reason: `Browser session refresher blocked non-GET/HEAD method "${upperMethod}" to "${normalized}${url.pathname}" (only approved IdP token endpoints may accept POST).`,
      }
    }
  }
  return { allowed: true }
}

/**
 * Create an SSRF- and scope-enforcing `EgressGateway.createLoopbackProxy` for browser sessions.
 *
 * R3-H-3: Strictly limits egress to `persona.originAllowlist` (intersected with `scopePolicy` when
 * provided) plus explicit, operator-approved `idpOrigins`. Denies every other origin fail-closed.
 */
export async function createBrowserSessionProxy(params: {
  targetUrl: URL
  allowLocalLab: boolean
  allowedOrigins?: readonly string[]
  idpOrigins?: readonly string[]
  scopePolicy?: ScopePolicy
  egressPolicy?: BrowserSessionEgressPolicy
  resolveHost?: (hostname: string) => Promise<string[]>
  timeoutMs?: number
}): Promise<EgressLoopbackProxy> {
  const { resolveHost, timeoutMs } = params
  const egressPolicy = params.egressPolicy ?? resolveBrowserSessionEgressPolicy(params)
  const { allowLocalLab } = egressPolicy

  const allowedConnectTargets = new Set<string>()
  for (const origin of egressPolicy.allowedOrigins) {
    try {
      const parsed = new URL(origin)
      const normHost = normalizeHostname(parsed.hostname)
      const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80)
      if (normHost && Number.isInteger(port) && port >= 1 && port <= 65_535) {
        allowedConnectTargets.add(`${normHost}:${port}`)
      }
    } catch {
      // Ignore malformed origin entries.
    }
  }

  return await egressBoundary.createLoopbackProxy({
    allowLocalLab,
    allowHttp: allowLocalLab ? true : undefined,
    allowedOrigins: [...egressPolicy.allowedOrigins],
    allowConnectPort: (port, hostname) => {
      if (!Number.isInteger(port) || port < 1 || port > 65_535) return false
      const normHost = normalizeHostname(hostname)
      if (!normHost) return false
      return allowedConnectTargets.has(`${normHost}:${port}`)
    },
    allowOrigin: (origin, method, url) => evaluateBrowserSessionProxyOrigin(egressPolicy, origin, method, url),
    ...(resolveHost ? { resolveHost } : {}),
    timeoutMs: timeoutMs ?? DEFAULT_REFRESH_TIMEOUT_MS,
    maxResponseBytes: 8 * 1024 * 1024,
  })
}

const KNOWN_HOSTED_IDP_SUFFIXES: readonly string[] = [
  'clerk.accounts.dev',
  'clerk.com',
  'auth0.com',
  'okta.com',
  'oktapreview.com',
  'accounts.google.com',
  'login.microsoftonline.com',
  'login.live.com',
  'github.com',
  'appleid.apple.com',
  'supabase.co',
  'firebaseapp.com',
  'identitytoolkit.googleapis.com',
  'securetoken.googleapis.com',
  'amazoncognito.com',
  'stytch.com',
  'workos.com',
  'authkit.app',
  'descope.com',
  'kinde.com',
  'frontegg.com',
  'onelogin.com',
  'pingidentity.com',
  'fusionauth.io',
  'b2clogin.com',
]

function isKnownHostedIdpHost(hostname: string): boolean {
  const host = normalizeHostname(hostname)
  if (!host) return false
  return KNOWN_HOSTED_IDP_SUFFIXES.some(suffix => host === suffix || host.endsWith(`.${suffix}`))
}

/**
 * Classify origins visited/observed during interactive sign-in into:
 * - `verifyOrigin` + `verifyPath`: exact signed-in origin & path (e.g. `https://academy.dyad.sh` + `/dashboard`)
 * - `capturedAppOrigins`: visited first-party app origins (same apex or initial allowlist)
 * - `capturedIdpOrigins`: visited auth/IdP origins approved by the human operator during sign-in
 */
export function classifyInteractiveCapturedOrigins(
  params: Parameters<typeof classifyCapturedOriginsWithIdpHosts>[1],
): InteractiveCaptureMetadata {
  return classifyCapturedOriginsWithIdpHosts(isKnownHostedIdpHost, params)
}

/**
 * Egress predicate used ONLY for human-driven `startInteractiveLoginCapture`.
 * Permits public HTTPS navigation & subresources (SSO providers, Clerk JS, Turnstile, CDNs,
 * `www.` redirects) while enforcing `EgressGateway` SSRF/private-IP/metadata/loopback protection
 * (and `allowLocalLab` gating for loopback/plaintext HTTP) plus optional `ScopePolicy` routeDenylist.
 *
 * Unattended `refreshBrowserSession` NEVER calls this — it uses strict `evaluateBrowserSessionProxyOrigin`.
 */
export function evaluateInteractiveCaptureOrigin(
  policy: { allowLocalLab: boolean; scopePolicy?: ScopePolicy },
  origin: string,
  method: string,
  url: URL,
): { allowed: true } | { allowed: false; reason: string } {
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { allowed: false, reason: `Interactive sign-in browser refused unsupported scheme "${url.protocol}" for "${origin}".` }
  }
  if (url.protocol === 'http:' && !policy.allowLocalLab) {
    return { allowed: false, reason: `Interactive sign-in browser refused plaintext HTTP origin "${origin}".` }
  }
  try {
    assertAllowedBrowserHost(url.hostname, policy.allowLocalLab, 'Interactive sign-in browser')
  } catch (err) {
    return {
      allowed: false,
      reason: err instanceof Error ? err.message : `Interactive sign-in browser refused host "${url.hostname}".`,
    }
  }
  const normalized = normalizeScopeOrigin(origin) ?? normalizeScopeOrigin(url.origin)
  if (!normalized) {
    return { allowed: false, reason: `Interactive sign-in browser refused malformed origin "${origin}".` }
  }
  if (policy.scopePolicy) {
    const role = scopeEvaluator.originRole(policy.scopePolicy, normalized)
    const upperMethod = (method || 'GET').toUpperCase()
    if (upperMethod !== 'CONNECT' && role === 'target') {
      const pathAndQuery = `${url.pathname}${url.search}`
      if (scopeEvaluator.isRouteDenylisted(policy.scopePolicy, pathAndQuery)) {
        return {
          allowed: false,
          reason: `Interactive sign-in browser refused denylisted route "${pathAndQuery}" on "${normalized}".`,
        }
      }
    }
  }
  return { allowed: true }
}

async function createInteractiveCaptureProxy(params: {
  allowLocalLab: boolean
  scopePolicy?: ScopePolicy
  resolveHost?: (hostname: string) => Promise<string[]>
  timeoutMs?: number
}): Promise<EgressLoopbackProxy> {
  const { allowLocalLab, scopePolicy, resolveHost, timeoutMs } = params
  return await egressBoundary.createLoopbackProxy({
    allowLocalLab,
    allowHttp: allowLocalLab ? true : undefined,
    allowConnectPort: (port, hostname) => {
      if (!Number.isInteger(port) || port < 1 || port > 65_535) return false
      try {
        assertAllowedBrowserHost(hostname, allowLocalLab, 'Interactive sign-in browser')
      } catch {
        return false
      }
      return allowLocalLab ? true : port === 443
    },
    allowOrigin: (origin, method, url) => evaluateInteractiveCaptureOrigin({ allowLocalLab, scopePolicy }, origin, method, url),
    ...(resolveHost ? { resolveHost } : {}),
    timeoutMs: timeoutMs ?? DEFAULT_REFRESH_TIMEOUT_MS,
    maxResponseBytes: 12 * 1024 * 1024,
  })
}

async function installInteractiveCaptureContextGuards(
  context: PlaywrightContextLike,
  policy: { allowLocalLab: boolean; scopePolicy?: ScopePolicy },
): Promise<void> {
  await installBrowserContextEgressGuards(context, {
    blockedReason: 'Blocked by Kovo browser session policy.',
    allowPlaintextWebSocket: () => policy.allowLocalLab,
    allowWebSocket: url => evaluateInteractiveCaptureOrigin(policy, url.origin, 'GET', url).allowed,
    requestGate: {
      passthroughPrefixes: ['about:', 'data:', 'blob:'],
      allow: (parsed, method) => evaluateInteractiveCaptureOrigin(policy, parsed.origin, method, parsed).allowed,
    },
  })
}

async function installBrowserSessionContextGuards(
  context: PlaywrightContextLike,
  egressPolicy: BrowserSessionEgressPolicy,
): Promise<void> {
  await installBrowserContextEgressGuards(context, {
    blockedReason: 'Blocked by Kovo browser session scope.',
    allowPlaintextWebSocket: () => egressPolicy.allowLocalLab,
    allowWebSocket: url => evaluateBrowserSessionProxyOrigin(egressPolicy, url.origin, 'GET', url).allowed,
    requestGate: {
      passthroughPrefixes: ['about:'],
      allow: (parsed, method) => evaluateBrowserSessionProxyOrigin(egressPolicy, parsed.origin, method, parsed).allowed,
    },
  })
}

// ---------------------------------------------------------------------------
// 1. Interactive Login Capture via Embedded CDP Screencast
// ---------------------------------------------------------------------------

/** Facade-owned egress/scope guards the interactive capture runner routes every proxy/route/navigation through. */
export interface InteractiveCaptureHost {
  readonly launchDefaultBrowserSessionChromium: typeof launchDefaultBrowserSessionChromium
  readonly classifyInteractiveCapturedOrigins: typeof classifyInteractiveCapturedOrigins
  readonly createInteractiveCaptureProxy: typeof createInteractiveCaptureProxy
  readonly installInteractiveCaptureContextGuards: typeof installInteractiveCaptureContextGuards
  readonly evaluateInteractiveCaptureOrigin: typeof evaluateInteractiveCaptureOrigin
}

const INTERACTIVE_CAPTURE_HOST: InteractiveCaptureHost = Object.freeze({
  launchDefaultBrowserSessionChromium,
  classifyInteractiveCapturedOrigins,
  createInteractiveCaptureProxy,
  installInteractiveCaptureContextGuards,
  evaluateInteractiveCaptureOrigin,
})

/**
 * Start a single-use, TTL-bounded interactive Chromium login capture session.
 * Human-driven interactive sign-in allows public HTTPS navigation & subresources (SSO providers,
 * Clerk JS, Turnstile, CDNs, `www.` redirects) while STILL routing 100% through
 * `EgressGateway.createLoopbackProxy` to enforce SSRF/private-IP/metadata/loopback protection
 * (`allowLocalLab` required for loopback) and keeping `chromiumSandbox: true` + `serviceWorkers: 'block'`.
 */
export async function startInteractiveLoginCapture(
  options: StartInteractiveCaptureOptions,
): Promise<InteractiveLoginCaptureSession> {
  const allowLocalLab = Boolean(options.allowLocalLab)
  const targetUrl = normalizeTargetOrigin(options.targetOrigin, allowLocalLab)
  const viewport = {
    width: Math.max(320, Math.min(1920, Math.floor(options.viewport?.width ?? DEFAULT_CAPTURE_VIEWPORT.width))),
    height: Math.max(240, Math.min(1200, Math.floor(options.viewport?.height ?? DEFAULT_CAPTURE_VIEWPORT.height))),
  }
  const jpegQuality = Math.max(25, Math.min(95, Math.floor(options.jpegQuality ?? DEFAULT_SCREENCAST_QUALITY)))
  const ttlMs = Math.max(1_000, Math.min(MAX_CAPTURE_TTL_MS, Math.floor(options.ttlMs ?? DEFAULT_CAPTURE_TTL_MS)))
  const geometry = { allowLocalLab, targetUrl, viewport, jpegQuality, ttlMs }
  return await runInteractiveLoginCapture(INTERACTIVE_CAPTURE_HOST, options, geometry)
}

interface CaptureEscrowRecord {
  readonly projectId: string
  readonly bundle: BrowserStorageBundle
  readonly metadata: InteractiveCaptureMetadata
  readonly createdAt: number
  readonly expiresAt: number
  readonly timer: ReturnType<typeof setTimeout>
}

/**
 * Process-local server-side escrow holding completed `BrowserStorageBundle` secrets so raw
 * cookies, localStorage values, and Authorization headers NEVER leave the server during
 * interactive login capture.
 */
export class CaptureEscrowStore {
  private readonly entries = new Map<string, CaptureEscrowRecord>()
  private readonly defaultTtlMs: number
  private readonly maxEntries: number
  private readonly now: () => number

  constructor(options: { ttlMs?: number; maxEntries?: number; now?: () => number } = {}) {
    this.defaultTtlMs = Math.max(1_000, Math.min(MAX_CAPTURE_ESCROW_TTL_MS, Math.floor(options.ttlMs ?? DEFAULT_CAPTURE_ESCROW_TTL_MS)))
    this.maxEntries = Math.max(1, Math.floor(options.maxEntries ?? MAX_CAPTURE_ESCROW_ENTRIES))
    this.now = options.now ?? Date.now
  }

  private deleteKey(token: string): void {
    const existing = this.entries.get(token)
    if (!existing) return
    clearTimeout(existing.timer)
    this.entries.delete(token)
  }

  pruneExpired(): number {
    const currentMs = this.now()
    let removed = 0
    for (const [token, record] of this.entries) {
      if (record.expiresAt <= currentMs) {
        this.deleteKey(token)
        removed += 1
      }
    }
    return removed
  }

  get size(): number {
    this.pruneExpired()
    return this.entries.size
  }

  has(captureToken: string): boolean {
    this.pruneExpired()
    const entry = this.entries.get(captureToken)
    return Boolean(entry && entry.expiresAt > this.now())
  }

  store(params: {
    projectId: string
    bundle: BrowserStorageBundle
    metadata?: Partial<InteractiveCaptureMetadata>
    ttlMs?: number
  }): EscrowedCapture {
    const projectId = params.projectId.trim()
    if (!projectId) {
      throw new Error('projectId is required to escrow a captured browser session.')
    }
    this.pruneExpired()
    while (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value
      if (oldest === undefined) break
      this.deleteKey(oldest)
    }

    const ttlMs = Math.max(
      1_000,
      Math.min(MAX_CAPTURE_ESCROW_TTL_MS, Math.floor(params.ttlMs ?? this.defaultTtlMs)),
    )
    const createdAt = this.now()
    const expiresAt = createdAt + ttlMs
    const captureToken = `${CAPTURE_TOKEN_PREFIX}${randomBytes(32).toString('hex')}`
    const timer = setTimeout(() => {
      this.deleteKey(captureToken)
    }, ttlMs)
    timer.unref?.()

    const summary = summarizeBrowserStorageBundle(params.bundle, params.metadata)
    const metadata: InteractiveCaptureMetadata = {
      verifyOrigin: summary.verifyOrigin,
      verifyPath: summary.verifyPath,
      capturedAppOrigins: summary.capturedAppOrigins,
      capturedIdpOrigins: summary.capturedIdpOrigins,
    }

    this.entries.set(captureToken, {
      projectId,
      bundle: params.bundle,
      metadata,
      createdAt,
      expiresAt,
      timer,
    })

    return {
      captureToken,
      projectId,
      expiresAt,
      summary,
    }
  }

  redeemWithMetadata(
    captureToken: string,
    projectId: string,
  ): { bundle: BrowserStorageBundle; metadata: InteractiveCaptureMetadata } {
    this.pruneExpired()
    const token = captureToken.trim()
    const requestedProjectId = projectId.trim()
    if (!/^cap_tok_[a-f0-9]{64}$/.test(token)) {
      throw new Error('Captured browser session token is invalid, already used, or expired. Sign in again.')
    }
    const entry = this.entries.get(token)
    if (!entry || entry.expiresAt <= this.now()) {
      this.deleteKey(token)
      throw new Error('Captured browser session token is invalid, already used, or expired. Sign in again.')
    }
    if (!requestedProjectId || !constantTimeStringEqual(entry.projectId, requestedProjectId)) {
      throw new Error('Captured browser session token does not belong to this project.')
    }
    // Single-use: delete immediately before returning the bundle.
    this.deleteKey(token)
    return { bundle: entry.bundle, metadata: entry.metadata }
  }

  redeem(captureToken: string, projectId: string): BrowserStorageBundle {
    return this.redeemWithMetadata(captureToken, projectId).bundle
  }

  clear(): void {
    for (const token of [...this.entries.keys()]) {
      this.deleteKey(token)
    }
  }
}

const CAPTURE_ESCROW_SYMBOL = Symbol.for('kovo.authCaptureEscrowStore')

/**
 * Process-wide shared escrow singleton (bridging `scripts/serve.ts` and `build/server/server.js`).
 */
export function getCaptureEscrowStore(): CaptureEscrowStore {
  const g = globalThis as Record<symbol, CaptureEscrowStore | undefined>
  let store = g[CAPTURE_ESCROW_SYMBOL]
  if (!store) {
    store = new CaptureEscrowStore()
    g[CAPTURE_ESCROW_SYMBOL] = store
  }
  return store
}

export function redeemCapturedBrowserSession(
  captureToken: string,
  projectId: string,
): BrowserStorageBundle {
  return getCaptureEscrowStore().redeem(captureToken, projectId)
}

function validateBrowserPersonaOrigins(
  environment: 'public' | 'local-lab',
  origins: readonly string[],
): string[] {
  const validator = assetOriginForEnvironment(environment)
  return origins.map(origin => {
    const parsed = validator.safeParse(origin)
    if (!parsed.success) {
      throw new Error(parsed.error.issues[0]?.message ?? `Origin "${origin}" is not allowed for this ${environment} project.`)
    }
    return parsed.data
  })
}

function readExistingBrowserSessionMeta(
  db: Store,
  projectId: string,
  personaId: string,
): { verifyOrigin?: string; idpOrigins?: string[] } {
  const row = db.db.select({ loginConfig: personas.loginConfig })
    .from(personas)
    .where(and(
      eq(personas.id, personaId),
      eq(personas.projectId, projectId),
      eq(personas.workspaceId, db.workspace.id),
    ))
    .get()
  const cfg = row?.loginConfig as BrowserSessionLoginConfig | null | undefined
  if (!cfg || cfg.adapter !== 'browser_session') return {}
  return {
    ...(typeof cfg.verifyOrigin === 'string' && cfg.verifyOrigin.trim() ? { verifyOrigin: cfg.verifyOrigin.trim() } : {}),
    ...(Array.isArray(cfg.idpOrigins) && cfg.idpOrigins.length > 0 ? { idpOrigins: [...cfg.idpOrigins] } : {}),
  }
}

function persistBrowserSessionLoginMeta(
  db: Store,
  projectId: string,
  personaId: string,
  meta: {
    verifyOrigin?: string | null
    verifyPath?: string | null
    idpOrigins?: readonly string[] | null
  },
): void {
  const project = db.project(projectId)
  const row = db.db.select({
    id: personas.id,
    originAllowlist: personas.originAllowlist,
    loginConfig: personas.loginConfig,
  })
    .from(personas)
    .where(and(
      eq(personas.id, personaId),
      eq(personas.projectId, projectId),
      eq(personas.workspaceId, db.workspace.id),
    ))
    .get()
  if (!row) throw new Error('Persona not found.')
  const currentCfg = (row.loginConfig ?? {}) as BrowserSessionLoginConfig
  if (currentCfg.adapter !== 'browser_session') return

  const validator = assetOriginForEnvironment(project.environment)
  const nextCfg: Record<string, unknown> = {
    ...currentCfg,
    adapter: 'browser_session',
  }

  if (meta.verifyOrigin !== undefined) {
    if (meta.verifyOrigin === null || !meta.verifyOrigin.trim()) {
      delete nextCfg.verifyOrigin
    } else {
      const parsed = validator.safeParse(meta.verifyOrigin.trim())
      if (!parsed.success) {
        throw new Error(parsed.error.issues[0]?.message ?? `verifyOrigin "${meta.verifyOrigin}" is not allowed for this ${project.environment} project.`)
      }
      nextCfg.verifyOrigin = parsed.data
    }
  }

  if (meta.verifyPath !== undefined) {
    if (meta.verifyPath === null || !meta.verifyPath.trim()) {
      delete nextCfg.verifyPath
    } else {
      nextCfg.verifyPath = normalizeVerifyPath(meta.verifyPath)
    }
  }

  if (meta.idpOrigins !== undefined) {
    if (meta.idpOrigins === null) {
      delete nextCfg.idpOrigins
    } else {
      const validated = [...new Set(
        validateBrowserPersonaOrigins(
          project.environment,
          meta.idpOrigins.filter(o => typeof o === 'string' && o.trim().length > 0).slice(0, 32),
        ),
      )]
      if (validated.length > 0) {
        nextCfg.idpOrigins = validated
      } else {
        delete nextCfg.idpOrigins
      }
    }
  }

  db.db.update(personas)
    .set({ loginConfig: nextCfg as unknown as PersonaLoginConfig })
    .where(and(
      eq(personas.id, personaId),
      eq(personas.projectId, projectId),
      eq(personas.workspaceId, db.workspace.id),
    ))
    .run()
}

export function updateBrowserSessionPersonaMeta(
  db: Store,
  input: {
    projectId: string
    personaId: string
    verifyOrigin?: string | null
    verifyPath?: string | null
    idpOrigins?: readonly string[] | null
  },
): { ok: true } {
  persistBrowserSessionLoginMeta(db, input.projectId, input.personaId, input)
  return { ok: true }
}

export function registerBrowserSessionPersonaFromAction(
  db: Store,
  data: {
    requestId: string
    projectId: string
    handle: string
    roleLabel: string
    tenantRef?: string | null
    privilege?: PersonaPrivilege | null
    originAllowlist: string[]
    captureToken?: string
    storageState?: unknown
    observedHeaders?: Record<string, string>
    verifyOrigin?: string
    verifyPath?: string
    idpOrigins?: string[]
    refreshIntervalSec?: number
    canaryMarkers?: string[]
  },
  escrow: CaptureEscrowStore = getCaptureEscrowStore(),
): { id: string; handle: string } {
  const project = db.project(data.projectId)
  const originAllowlist = custodyVault.assertOriginsWithinProjectScope(
    db,
    data.projectId,
    validateBrowserPersonaOrigins(project.environment, data.originAllowlist),
  )
  const redeemed = data.captureToken
    ? escrow.redeemWithMetadata(data.captureToken, data.projectId)
    : null
  const resolvedStorageState = redeemed ? redeemed.bundle : data.storageState
  if (resolvedStorageState === undefined) {
    throw new Error('Provide either a captured session token or a storageState.json payload.')
  }
  const effectiveVerifyPath = data.verifyPath ?? redeemed?.metadata.verifyPath
  const created = createBrowserSessionPersona(db, {
    requestId: data.requestId,
    projectId: data.projectId,
    handle: data.handle,
    roleLabel: data.roleLabel,
    ...(data.tenantRef !== undefined ? { tenantRef: data.tenantRef } : {}),
    ...(data.privilege !== undefined ? { privilege: data.privilege } : {}),
    originAllowlist,
    storageState: resolvedStorageState,
    observedHeaders: data.observedHeaders,
    verifyPath: effectiveVerifyPath,
    refreshIntervalSec: data.refreshIntervalSec,
    canaryMarkers: data.canaryMarkers,
  })
  const effectiveVerifyOrigin = data.verifyOrigin
    ?? (redeemed?.metadata.verifyOrigin && originAllowlist.includes(redeemed.metadata.verifyOrigin)
      ? redeemed.metadata.verifyOrigin
      : undefined)
  const effectiveIdpOrigins = data.idpOrigins ?? redeemed?.metadata.capturedIdpOrigins
  if (effectiveVerifyOrigin || (effectiveIdpOrigins && effectiveIdpOrigins.length > 0)) {
    persistBrowserSessionLoginMeta(db, data.projectId, created.id, {
      ...(effectiveVerifyOrigin ? { verifyOrigin: effectiveVerifyOrigin } : {}),
      ...(effectiveIdpOrigins && effectiveIdpOrigins.length > 0 ? { idpOrigins: effectiveIdpOrigins } : {}),
    })
  }
  return created
}

export function updateBrowserSessionPersonaFromAction(
  db: Store,
  data: {
    requestId: string
    projectId: string
    personaId: string
    roleLabel: string
    tenantRef?: string | null
    privilege?: PersonaPrivilege | null
    originAllowlist: string[]
    captureToken?: string
    storageState?: unknown
    observedHeaders?: Record<string, string>
    verifyOrigin?: string | null
    verifyPath?: string
    idpOrigins?: string[] | null
    refreshIntervalSec?: number
    canaryMarkers?: string[]
  },
  escrow: CaptureEscrowStore = getCaptureEscrowStore(),
): { id: string; handle: string } {
  const project = db.project(data.projectId)
  const originAllowlist = custodyVault.assertOriginsWithinProjectScope(
    db,
    data.projectId,
    validateBrowserPersonaOrigins(project.environment, data.originAllowlist),
  )
  const priorMeta = readExistingBrowserSessionMeta(db, data.projectId, data.personaId)
  const redeemed = data.captureToken
    ? escrow.redeemWithMetadata(data.captureToken, data.projectId)
    : null
  const resolvedStorageState = redeemed ? redeemed.bundle : data.storageState
  const effectiveVerifyPath = data.verifyPath ?? redeemed?.metadata.verifyPath
  const updated = updateBrowserSessionPersona(db, {
    requestId: data.requestId,
    projectId: data.projectId,
    personaId: data.personaId,
    roleLabel: data.roleLabel,
    ...(data.tenantRef !== undefined ? { tenantRef: data.tenantRef } : {}),
    ...(data.privilege !== undefined ? { privilege: data.privilege } : {}),
    originAllowlist,
    ...(resolvedStorageState !== undefined ? { storageState: resolvedStorageState } : {}),
    observedHeaders: data.observedHeaders,
    verifyPath: effectiveVerifyPath,
    refreshIntervalSec: data.refreshIntervalSec,
    canaryMarkers: data.canaryMarkers,
  })
  const effectiveVerifyOrigin = data.verifyOrigin !== undefined
    ? data.verifyOrigin
    : (redeemed?.metadata.verifyOrigin && originAllowlist.includes(redeemed.metadata.verifyOrigin)
        ? redeemed.metadata.verifyOrigin
        : priorMeta.verifyOrigin)
  const effectiveIdpOrigins = data.idpOrigins !== undefined
    ? data.idpOrigins
    : (redeemed ? redeemed.metadata.capturedIdpOrigins : priorMeta.idpOrigins)
  if (effectiveVerifyOrigin !== undefined || effectiveIdpOrigins !== undefined) {
    persistBrowserSessionLoginMeta(db, data.projectId, updated.id, {
      ...(effectiveVerifyOrigin !== undefined ? { verifyOrigin: effectiveVerifyOrigin } : {}),
      ...(effectiveIdpOrigins !== undefined ? { idpOrigins: effectiveIdpOrigins } : {}),
    })
  }
  return updated
}

// ---------------------------------------------------------------------------
// Capture Registry (Single-Use IDs, Bounded Concurrency, Guaranteed Cleanup)
// ---------------------------------------------------------------------------

export class BrowserCaptureManager {
  private readonly sessions = new Map<string, InteractiveLoginCaptureSession>()
  private readonly maxConcurrent: number
  readonly escrow: CaptureEscrowStore

  constructor(options: { maxConcurrent?: number; escrow?: CaptureEscrowStore } = {}) {
    this.maxConcurrent = Math.max(1, options.maxConcurrent ?? MAX_CONCURRENT_CAPTURES)
    this.escrow = options.escrow ?? getCaptureEscrowStore()
  }

  get activeCount(): number {
    this.pruneInactive()
    return this.sessions.size
  }

  private pruneInactive(): void {
    for (const [id, session] of this.sessions) {
      if (session.state !== 'active') this.sessions.delete(id)
    }
  }

  async startCapture(options: Omit<StartInteractiveCaptureOptions, 'onClosed'>): Promise<InteractiveLoginCaptureSession> {
    this.pruneInactive()
    if (this.sessions.size >= this.maxConcurrent) {
      throw new Error(`Maximum concurrent browser sign-in sessions (${this.maxConcurrent}) reached. Close an existing capture first.`)
    }
    const session = await startInteractiveLoginCapture({
      ...options,
      onClosed: id => {
        this.sessions.delete(id)
      },
    })
    this.sessions.set(session.id, session)
    return session
  }

  get(id: string): InteractiveLoginCaptureSession | null {
    this.pruneInactive()
    const session = this.sessions.get(id)
    if (!session || session.state !== 'active') {
      this.sessions.delete(id)
      return null
    }
    return session
  }

  async complete(id: string): Promise<BrowserStorageBundle> {
    const session = this.get(id)
    if (!session) throw new Error('Capture session not found or already closed.')
    // Remove immediately to guarantee single-use semantics even under concurrent calls.
    this.sessions.delete(id)
    return await session.completeCapture()
  }

  async completeToEscrow(id: string, options?: { ttlMs?: number }): Promise<EscrowedCapture> {
    const session = this.get(id)
    if (!session) throw new Error('Capture session not found or already closed.')
    const projectId = session.projectId
    // Remove immediately to guarantee single-use semantics even under concurrent calls.
    this.sessions.delete(id)
    const bundle = await session.completeCapture()
    const metadata = session.captureMetadata()
    return this.escrow.store({
      projectId,
      bundle,
      metadata,
      ...(options?.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    })
  }

  async cancel(id: string): Promise<boolean> {
    const session = this.sessions.get(id)
    if (!session) return false
    this.sessions.delete(id)
    await session.cancelCapture()
    return true
  }

  async disposeAll(): Promise<void> {
    const active = [...this.sessions.values()]
    this.sessions.clear()
    await Promise.all(active.map(s => s.dispose().catch(() => undefined)))
  }
}

let defaultCaptureManager: BrowserCaptureManager | undefined

export function getBrowserCaptureManager(): BrowserCaptureManager {
  defaultCaptureManager ??= new BrowserCaptureManager()
  return defaultCaptureManager
}

// ---------------------------------------------------------------------------
// 2. Generic Headless `storageState` Auto-Refresh (ZERO IdP-specific code!)
// ---------------------------------------------------------------------------

/**
 * Load a persisted Playwright `storageState` into a fresh headless Chromium context routed
 * through `EgressGateway.createLoopbackProxy`, navigate to `targetOrigin + verifyPath`, wait
 * briefly so the app's own JS SDK rotates any short-lived JWT/session cookies, persist the
 * refreshed `storageState` back to disk (`0600`), and return fresh `MintedPersonaSession` material.
 */
export async function refreshBrowserSession(
  options: RefreshBrowserSessionOptions,
): Promise<RefreshedBrowserSession> {
  const { signal } = options
  throwIfRefreshAborted(signal, 'before start')
  const allowLocalLab = Boolean(options.allowLocalLab)
  const targetUrl = normalizeTargetOrigin(options.targetOrigin, allowLocalLab)
  const verifyPath = normalizeVerifyPath(options.verifyPath)
  // R3-08 / R4-H-3: ScopePolicy is ALWAYS required unconditionally (zero test-only bypass flags).
  const effectiveScopePolicy = options.scopePolicy
  if (
    options.requireScopePolicy !== true
    || !effectiveScopePolicy
    || typeof effectiveScopePolicy !== 'object'
  ) {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing unattended browser session refresh without a host-derived ScopePolicy.',
      'SCOPE_POLICY_REQUIRED',
    )
  }
  // R3-08: Fail closed unconditionally when required run-modification guard inputs are absent.
  if (options.modifiedPaths == null || typeof options.verifyPathModifiedByRun !== 'boolean') {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing automated browser session refresh: modifiedPaths and verifyPathModifiedByRun are required.',
      'VERIFY_PATH_MODIFIED',
    )
  }
  if (options.verifyPathModifiedByRun || isVerifyPathModifiedByRun(verifyPath, targetUrl.origin, options.modifiedPaths)) {
    throw new BrowserSessionRefreshBlockedError(
      `Refusing automated browser session refresh on "${verifyPath}": path was modified by the active run.`,
    )
  }

  const visitUrl = `${targetUrl.origin}${verifyPath}`
  const settleMs = Math.max(200, Math.min(10_000, Math.floor(options.settleMs ?? DEFAULT_REFRESH_SETTLE_MS)))
  const timeoutMs = Math.max(2_000, Math.min(60_000, Math.floor(options.timeoutMs ?? DEFAULT_REFRESH_TIMEOUT_MS)))
  const originAllowlist = options.originAllowlist && options.originAllowlist.length > 0
    ? [...new Set(options.originAllowlist)]
    : [targetUrl.origin]

  const egressPolicy = resolveBrowserSessionEgressPolicy({
    targetUrl,
    allowLocalLab,
    allowedOrigins: originAllowlist,
    idpOrigins: options.idpOrigins,
    scopePolicy: effectiveScopePolicy,
  })
  const inputStorageState = normalizePlaywrightStorageState(options.storageState)
  const { storageState: filteredInputStorageState } = filterStorageStateForRefresh(inputStorageState, {
    allowedOrigins: egressPolicy.allowedOrigins,
    allowThirdPartyCookies: options.allowThirdPartyCookies,
  })
  // H-8 credential isolation: observe and extract target auth headers strictly on persona origins
  // (never on external IdP origins).
  const observedOrigins = new Set<string>(egressPolicy.personaOrigins)
  const { observedHeaders, observedHeadersByOrigin, onRequest } = createTargetRequestObserver(observedOrigins, targetUrl.origin)

  let proxy: EgressLoopbackProxy | undefined
  let browser: PlaywrightBrowserLike | undefined
  let context: PlaywrightContextLike | undefined
  let page: PlaywrightPageLike | undefined

  const launch = options.launchBrowser ?? launchDefaultBrowserSessionChromium
  const teardown = createOrderedRefreshTeardown(() => ({ chromium: [page, context, browser], proxy }))
  const onAbort = () => void teardown.close({ includeProxy: false }) // Chromium only; proxy closes in `finally`
  signal?.addEventListener('abort', onAbort, { once: true })

  try {
    proxy = await createBrowserSessionProxy({
      targetUrl,
      allowLocalLab,
      egressPolicy,
      resolveHost: options.resolveHost,
      timeoutMs,
    })
    throwIfRefreshAborted(signal, 'during proxy setup')
    browser = await launch(buildBrowserSessionChromiumLaunchOptions())
    throwIfRefreshAborted(signal, 'during browser launch')
    context = await newHardenedBrowserContext(browser, {
      storageState: filteredInputStorageState,
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      bypassCSP: false,
      serviceWorkers: 'block',
      proxy: proxy.proxyConfig,
    })
    throwIfRefreshAborted(signal, 'during context setup')
    await installBrowserSessionContextGuards(context, egressPolicy)
    page = await context.newPage()
    throwIfRefreshAborted(signal, 'during page setup')
    page.on?.('request', onRequest)

    const navResponse = await page.goto(visitUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs })
    throwIfRefreshAborted(signal, 'during navigation')

    // Wait briefly for networkidle + client-side JS SDK background token refresh (e.g. Clerk/Auth0/Supabase/NextAuth).
    if (typeof page.waitForLoadState === 'function') {
      await page.waitForLoadState('networkidle', { timeout: Math.min(settleMs, 4_000) }).catch(() => undefined)
    }
    await page.waitForTimeout(Math.min(settleMs, 1_500))
    throwIfRefreshAborted(signal, 'while settling')
    // Behavioral liveness: login redirect / login shell / 401 / GraphQL UNAUTHENTICATED / MFA never yield `refreshed`.
    await assertBrowserSessionLive({ page, navResponse, verifyPath, isRevoked: options.isRevoked })

    const rawFreshState = await context.storageState()
    throwIfRefreshAborted(signal, 'while reading storage state')
    const normalizedFreshState = normalizePlaywrightStorageState(rawFreshState)
    const { storageState: freshStorageState } = filterStorageStateForRefresh(normalizedFreshState, {
      allowedOrigins: egressPolicy.allowedOrigins,
      allowThirdPartyCookies: options.allowThirdPartyCookies,
    })

    // Merge newly observed headers over prior headers (fresh wins), per origin and flat.
    const { observedHeaders: mergedHeaders, observedHeadersByOrigin: mergedByOrigin } = mergeRefreshObservedHeaders({
      targetOrigin: targetUrl.origin,
      priorObservedHeaders: options.priorObservedHeaders,
      priorObservedHeadersByOrigin: options.priorObservedHeadersByOrigin,
      freshObservedHeaders: observedHeaders,
      freshObservedHeadersByOrigin: observedHeadersByOrigin,
      storageJwt: () => wireTruthStorageBearer({ targetOrigin: targetUrl.origin, origins: observedOrigins, freshStorage: freshStorageState,
        priorStorage: filteredInputStorageState, freshHeaders: observedHeadersByOrigin[targetUrl.origin] ?? {},
        priorHeaders: options.priorObservedHeadersByOrigin?.[targetUrl.origin] ?? options.priorObservedHeaders }),
    })

    const updatedBundle = normalizeBrowserStorageBundle(
      {
        v: 1,
        kind: 'browser_session',
        targetOrigin: targetUrl.origin,
        capturedAt: Date.now(),
        storageState: freshStorageState,
        ...(Object.keys(mergedHeaders).length ? { observedHeaders: mergedHeaders } : {}),
        ...(mergedByOrigin ? { observedHeadersByOrigin: mergedByOrigin } : {}),
      },
      targetUrl.origin,
    )

    // Collect old + new cookie values for scrubbing after rotation.
    const priorSecrets = inputStorageState.cookies.map(c => c.value).filter(v => v.length >= 4)
    const session = buildSessionFromBrowserBundle(updatedBundle, [...egressPolicy.personaOrigins], priorSecrets)

    if (options.persistBundlePath) {
      writeBrowserSessionCredentialFile(options.persistBundlePath, updatedBundle)
    }

    return {
      session,
      bundle: updatedBundle,
      cookiesCount: updatedBundle.storageState.cookies.length,
      observedHeaders: mergedHeaders,
      ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
    }
  } catch (err) {
    throw normalizeRefreshAbortError(err, signal) // abort-racing teardown noise -> typed cancellation
  } finally {
    signal?.removeEventListener('abort', onAbort)
    await teardown.close({ includeProxy: true })
  }
}

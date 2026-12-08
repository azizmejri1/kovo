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
 * Module layout: this file is the backward-compatible facade and keeps the scope/egress guards, the
 * loopback proxies, and the exported tunables; split-out siblings reach them only through host ports bound
 * here. Siblings: `browser-session-auth-types.ts` (shared types), `-origins.ts` (host/origin admission,
 * launch options, refresh storage scoping), `-interactive.ts` (capture request observation + origin
 * classification), `-capture.ts` (capture session runner), `-capture-input.ts` (CDP mouse/keyboard
 * forwarding), `-escrow.ts` (capture escrow + capture registry), `-persona.ts` (persona persistence), and
 * `-refresh.ts` (unattended `storageState` refresh).
 */
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import {
  formatChromiumSandboxError,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
  newHardenedBrowserContext,
} from '../browser/launch.ts'
export { formatChromiumSandboxError as formatChromiumSandboxLaunchError }
import { defaultEgressBoundary as egressBoundary } from '../egress/spi.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type {
  BrowserStorageBundle,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
} from '../custody/vault.ts'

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
import { runInteractiveLoginCapture } from './browser-session-auth-capture.ts'
import {
  BrowserCaptureManager,
  bindCaptureEscrowHost,
  getCaptureEscrowStore,
} from './browser-session-auth-escrow.ts'
import { bindBrowserSessionPersonaHost } from './browser-session-auth-persona.ts'
import { refreshBrowserSessionWith } from './browser-session-auth-refresh.ts'
import type { BrowserSessionRefreshHost } from './browser-session-auth-refresh.ts'
import { classifyCapturedOriginsWithIdpHosts } from './browser-session-auth-interactive.ts'
import {
  assertAllowedBrowserHost,
  normalizeTargetOrigin,
  validateAndNormalizeOriginEntry,
  wwwSiblingOrigin,
} from './browser-session-auth-origins.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  CaptureSessionState,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightBrowserLike,
  PlaywrightContextLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
} from './browser-session-auth-types.ts'
export type {
  CaptureKeyInput,
  CaptureMouseInput,
  PlaywrightCdpSessionLike,
} from './browser-session-auth-capture-input.ts'
export {
  BrowserCaptureManager,
  CaptureEscrowStore,
  getCaptureEscrowStore,
} from './browser-session-auth-escrow.ts'
export {
  registerBrowserSessionPersonaFromAction,
  updateBrowserSessionPersonaFromAction,
  updateBrowserSessionPersonaMeta,
} from './browser-session-auth-persona.ts'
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

/** At most 32 non-empty operator-approved IdP origin entries are considered per persona metadata update. */
function boundIdpOriginEntries(origins: readonly string[]): string[] {
  return origins.slice(0, 32)
}

bindCaptureEscrowHost(
  Object.freeze({
    DEFAULT_CAPTURE_ESCROW_TTL_MS,
    MAX_CAPTURE_ESCROW_TTL_MS,
    MAX_CAPTURE_ESCROW_ENTRIES,
    CAPTURE_TOKEN_PREFIX,
    MAX_CONCURRENT_CAPTURES,
    constantTimeStringEqual,
    startInteractiveLoginCapture,
  }),
)
bindBrowserSessionPersonaHost(Object.freeze({ boundIdpOriginEntries }))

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
  allowedOrigins?: readonly string[] | undefined
  idpOrigins?: readonly string[] | undefined
  scopePolicy?: ScopePolicy | undefined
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
  allowedOrigins?: readonly string[] | undefined
  idpOrigins?: readonly string[] | undefined
  scopePolicy?: ScopePolicy | undefined
  egressPolicy?: BrowserSessionEgressPolicy
  resolveHost?: ((hostname: string) => Promise<string[]>) | undefined
  timeoutMs?: number | undefined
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
    ...(allowLocalLab ? { allowHttp: true } : {}),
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
  policy: { allowLocalLab: boolean; scopePolicy?: ScopePolicy | undefined },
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
  scopePolicy?: ScopePolicy | undefined
  resolveHost?: ((hostname: string) => Promise<string[]>) | undefined
  timeoutMs?: number | undefined
}): Promise<EgressLoopbackProxy> {
  const { allowLocalLab, scopePolicy, resolveHost, timeoutMs } = params
  return await egressBoundary.createLoopbackProxy({
    allowLocalLab,
    ...(allowLocalLab ? { allowHttp: true } : {}),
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
  policy: { allowLocalLab: boolean; scopePolicy?: ScopePolicy | undefined },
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

export function redeemCapturedBrowserSession(
  captureToken: string,
  projectId: string,
): BrowserStorageBundle {
  return getCaptureEscrowStore().redeem(captureToken, projectId)
}

let defaultCaptureManager: BrowserCaptureManager | undefined

export function getBrowserCaptureManager(): BrowserCaptureManager {
  defaultCaptureManager ??= new BrowserCaptureManager()
  return defaultCaptureManager
}

// ---------------------------------------------------------------------------
// 2. Generic Headless `storageState` Auto-Refresh (ZERO IdP-specific code!)
// ---------------------------------------------------------------------------

/** R3-H-6: the unattended refresher context blocks service workers and never bypasses CSP/TLS or the proxy. */
async function newRefreshBrowserContext(
  browser: PlaywrightBrowserLike,
  storageState: PlaywrightStorageState,
  proxy: EgressLoopbackProxy,
): Promise<PlaywrightContextLike> {
  return await newHardenedBrowserContext(browser, {
    storageState,
    ignoreHTTPSErrors: false,
    javaScriptEnabled: true,
    bypassCSP: false,
    serviceWorkers: 'block',
    proxy: proxy.proxyConfig,
  })
}

/**
 * Load a persisted Playwright `storageState` into a fresh headless Chromium context routed
 * through `EgressGateway.createLoopbackProxy`, navigate to `targetOrigin + verifyPath`, wait
 * briefly so the app's own JS SDK rotates any short-lived JWT/session cookies, persist the
 * refreshed `storageState` back to disk (`0600`), and return fresh `MintedPersonaSession` material.
 * Runs `browser-session-auth-refresh.ts` through the facade-owned strict egress/scope guards.
 */
export async function refreshBrowserSession(
  options: RefreshBrowserSessionOptions,
): Promise<RefreshedBrowserSession> {
  // R3-08: the host is built here (not a module const) so the strict egress/scope guards stay directly
  // AST-reachable from this production entry (`evaluateBrowserSessionProxyOrigin` via `createBrowserSessionProxy`).
  const host: BrowserSessionRefreshHost = Object.freeze({
    resolveBrowserSessionEgressPolicy,
    createBrowserSessionProxy,
    installBrowserSessionContextGuards,
    launchDefaultBrowserSessionChromium,
    newRefreshBrowserContext,
    DEFAULT_REFRESH_SETTLE_MS,
    DEFAULT_REFRESH_TIMEOUT_MS,
  })
  return await refreshBrowserSessionWith(host, options)
}

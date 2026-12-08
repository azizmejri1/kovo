/**
 * Persona-auth shared types: the error taxonomy, authentication results, the minimal Playwright surfaces the
 * form/OIDC login strategies drive, session-pool contracts, and the manager primitives
 * (`PersonaAuthStrategyDeps`) that the strategy modules call back into. Re-exported unchanged by the
 * `persona-auth.ts` facade.
 */

import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightBrowserLike,
} from './browser-session-auth.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type { IsolatedPersonaTarget } from '../../broker-session-isolation.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaStorageSnapshot,
  ResolvedPersona,
} from '../custody/vault.ts'
import type { PersonaLoginAdapter } from '../../../domain.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'

export type PersonaAuthErrorCode =
  | 'CAPTCHA_DETECTED'
  | 'MFA_REQUIRED'
  | 'INVALID_CREDENTIALS'
  | 'UNSUPPORTED_ADAPTER'
  | 'AUTH_FAILED'

export class PersonaAuthError extends Error {
  readonly code: PersonaAuthErrorCode

  constructor(code: PersonaAuthErrorCode, message: string) {
    super(message)
    this.name = 'PersonaAuthError'
    this.code = code
  }
}

export interface AuthenticateResult {
  personaId: string
  handle: string
  adapterUsed: Exclude<PersonaLoginAdapter, 'auto'> | 'oidc' | 'import' | 'browser_session'
  headerType: 'cookie' | 'bearer' | 'header'
  /** Adapters compute these conditionally; `undefined` means "not applicable" (no expiry / no refresh loop). */
  expiresAt?: number | undefined
  refreshIntervalSec?: number | undefined
  refresh?: ((signal?: AbortSignal) => Promise<void>) | undefined
  /** Composite v6 session (cookies/headers/storage bundle) for per-worker clone seeding. */
  session?: MintedPersonaSession
}

export interface PlaywrightFormCookie {
  name: string
  value: string
  domain: string
  path?: string
  httpOnly?: boolean
  secure?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None'
  /** Playwright expresses cookie expiry in seconds. */
  expires?: number
}

interface PlaywrightFormLocator {
  count(): Promise<number>
  first(): PlaywrightFormLocator
  isVisible?(options?: { timeout?: number }): Promise<boolean>
  fill(value: string, options?: { timeout?: number }): Promise<void>
  click(options?: { timeout?: number }): Promise<void>
  press?(key: string, options?: { timeout?: number }): Promise<void>
}

export interface PlaywrightFormPage {
  goto(
    url: string,
    options?: { waitUntil?: 'load' | 'domcontentloaded' | 'networkidle'; timeout?: number },
  ): Promise<unknown>
  waitForTimeout(ms: number): Promise<void>
  waitForLoadState?(
    state: 'load' | 'domcontentloaded' | 'networkidle',
    options?: { timeout?: number },
  ): Promise<void>
  url(): string
  locator(selector: string): PlaywrightFormLocator
  frames?(): Array<{ url(): string }>
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>
  close(): Promise<void>
}

interface PlaywrightFormRoute {
  request(): {
    url(): string
    method?(): string
    resourceType?(): string
    headers?(): Record<string, string>
  }
  abort(errorCode?: string): Promise<void>
  continue(): Promise<void>
  fulfill?(options: { status?: number; contentType?: string; body?: string }): Promise<void>
}

export interface PlaywrightFormContext {
  route(url: string, handler: (route: PlaywrightFormRoute) => Promise<void> | void): Promise<void>
  addInitScript?(script: string | (() => void)): Promise<void>
  routeWebSocket?(
    url: string,
    handler: (ws: {
      url(): string
      close(options?: { code?: number; reason?: string }): Promise<void> | void
      connectToServer?(): Promise<void> | void
    }) => Promise<void> | void,
  ): Promise<void>
  newPage(): Promise<PlaywrightFormPage>
  cookies(urls?: string | string[]): Promise<PlaywrightFormCookie[]>
  close(): Promise<void>
}

export interface PlaywrightFormBrowserLike {
  newContext(options?: Record<string, unknown>): Promise<PlaywrightFormContext>
  close(): Promise<void>
}

/** Chromium sandboxing defaults. `--no-sandbox` is an explicit, warned-about insecure opt-in. */
export interface FormChromiumLaunchOptions {
  insecureNoSandbox?: boolean | undefined
  /**
   * hostname -> validated addresses, resolved once before launch. Chromium is pinned to the
   * first validated address with `--host-resolver-rules`; every other name is `~NOTFOUND`.
   */
  pinnedHosts?: ReadonlyMap<string, readonly string[]> | undefined
}

export interface ValidatedCredentialTarget {
  url: URL
  addresses: string[]
  exactAllowlisted: boolean
}

/** Outcome of one coordinated `PersonaSessionPool` refresh request. */
export type PersonaSessionRefreshOutcome =
  | 'refreshed'
  | 'already-fresh'
  | 'paced'
  | 'circuit-open'
  | 'failed'
  | 'logged-out'
  | 'unknown'

export interface PersonaSessionRefreshOptions {
  /** Bypass the post-success pacing window (used by scheduled periodic timers). */
  force?: boolean
  /** AbortSignal threaded into the upstream refresh closure. */
  signal?: AbortSignal | undefined
}

export interface PersonaSessionPoolOptions {
  /** Minimum interval between successful upstream refreshes for the same entry (default 5_000 ms). */
  minRefreshIntervalMs?: number
  /** Base exponential backoff after a failed refresh (default 2_000 ms). */
  failureBackoffBaseMs?: number
  /** Maximum exponential backoff cap after repeated failures (default 60_000 ms). */
  failureBackoffMaxMs?: number
  /** Consecutive failures before opening the circuit breaker (default 3). */
  circuitBreakerThreshold?: number
  /** How long the circuit breaker stays open before a half-open probe (default 60_000 ms). */
  circuitBreakerOpenMs?: number
  /** Injectable clock for deterministic tests. */
  now?: () => number
  /** When true, omitting `runId` never falls back to a run-scoped entry. */
  strictRunScope?: boolean
}

export interface PersonaSessionRegistration {
  session: MintedPersonaSession
  allowlist: readonly string[]
  /** Upstream renewer (adapter refresh closure or full re-authentication). */
  refresh?: (signal?: AbortSignal) => Promise<MintedPersonaSession | null>
  /** Optional run namespace so concurrent runs sharing a handle never overwrite each other. */
  runId?: string
  /** Optional tenant scope for kill-switch enforcement on background/on-demand refreshes. */
  tenantId?: string | null
  /** Optional callback invoked when an upstream refresh fails. */
  onRefreshError?: (error: unknown) => void
}

export interface PersonaSessionClone {
  readonly id: string
  readonly handle: string
  readonly runId?: string
  /** Shared credential generation this clone has observed for 401 dedup. */
  readonly generation: number
  /** Credential generation most recently served by this clone's header/cookie/storage accessors. */
  readonly servedGeneration: number
  /** Live generation currently active in the owning pool entry. */
  readonly poolGeneration: number
  /** Synchronize `servedGeneration` to the owning pool entry's current generation. */
  syncServedGeneration(): number
  isLoggedOut(): boolean
  /** Headers (incl. scoped `Cookie`) for one origin, or null when outside the allowlist. */
  headersFor(origin: string): Record<string, string> | null
  storageFor(origin: string): PersonaStorageSnapshot | null
  cookiesFor(origin: string): PersonaCookieRecord[]
  /** Rotate this clone's cookie jar only (a logout/token-swap probe never touches siblings). */
  applySetCookie(origin: string, setCookieLines: readonly string[]): void
  /** Report a 401/403/login-redirect expiry from this clone; deduped across siblings into one upstream refresh. */
  reportUnauthorized(
    observedGeneration?: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome>
  /** Drop this clone's credentials without invalidating the shared session. */
  logout(): void
  dispose(): void
}

export interface EphemeralPersonaSessionHandle {
  readonly scopeId: string
  readonly ready: boolean
  /** Login persona handles authenticated and registered under `scopeId`. */
  readonly authenticatedHandles: string[]
  /** Login personas that could not be bootstrapped/refreshed (redacted reasons). */
  readonly unavailable: Array<{
    personaId: string
    handle: string
    reason: string
    code?: PersonaAuthErrorCode
  }>
  /** True when any required login persona failed to bootstrap — retest callers MUST report inconclusive, never fixed. */
  readonly inconclusive: boolean
  /** Human-readable explanation when `inconclusive` is true. */
  readonly reason?: string
  /** Tear down ephemeral pool entries and abort any in-flight refresh for this retest scope. */
  dispose: () => void
}

export interface EphemeralSessionBootstrapOptions {
  scopeId: string
  projectId: string
  approvedPersonaIds: readonly string[]
  /** Optional subset of persona handles required by the retest (defaults to all login personas in `approvedPersonaIds`). */
  requiredHandles?: readonly string[]
  signal?: AbortSignal
}

export interface RunRefresherControllerEntry {
  controller: AbortController
  releaseKillSwitch: () => void
  releaseOuterSignal?: (() => void) | undefined
  personas?: Map<string, IsolatedPersonaTarget>
}

/** Storage handle a run-scoped persona target carries (`IsolatedPersonaTarget.storage`). */
export type PersonaAuthStore = IsolatedPersonaTarget['storage']

/**
 * Manager-owned primitives the extracted login strategies call back into. `PersonaAuthManager` builds one
 * frozen instance whose methods are late-bound to the manager, so every strategy keeps the exact transport,
 * kill-switch, and egress behaviour of the manager that dispatched it.
 */
export interface PersonaAuthStrategyDeps {
  readonly killSwitch: GlobalKillSwitch
  readonly timeoutMs: number
  readonly resolveHost: (hostname: string) => Promise<string[]>
  readonly launchBrowser: (
    pinnedHosts?: ReadonlyMap<string, readonly string[]>,
  ) => Promise<PlaywrightFormBrowserLike>
  readonly launchBrowserSession:
    | ((opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>)
    | undefined
  /** Default Clerk session refresh cadence (seconds) when the persona config does not set one. */
  readonly clerkRefreshSec: number
  /** Operator-facing MFA abort copy (owned by the facade beside its remediation guidance). */
  readonly mfaAbortMessage: (email: string) => string
  assertCredentialTarget(
    rawUrl: string,
    allowlist: readonly string[],
    label: string,
    options?: { requireResolution?: boolean },
  ): Promise<ValidatedCredentialTarget>
  credentialFetch(
    url: string,
    init: RequestInit,
    target: ValidatedCredentialTarget,
    signal?: AbortSignal,
    timeoutMs?: number,
    tenantId?: string | null,
  ): Promise<Response>
  finishSession(
    sessionPath: string | undefined,
    session: MintedPersonaSession,
    persist: boolean,
  ): MintedPersonaSession
  browserHostSafety(
    origin: string,
    allowlist: readonly string[],
  ): Promise<{ safe: boolean; addresses: string[] }>
  createFormLoopbackProxy(params: {
    allowedOrigins: ReadonlySet<string>
    scopeForSubresources: readonly string[]
    pinnedHosts: ReadonlyMap<string, readonly string[]>
  }): Promise<EgressLoopbackProxy>
  inspectTargetOrigin(
    targetOrigin: string,
    allowlist: readonly string[],
    signal?: AbortSignal,
    operatorLoginUrl?: string,
    tenantId?: string | null,
  ): Promise<{ clerkFapiOrigin: string | null }>
  resolveBrowserRefresherHostInputs(
    storage: PersonaAuthStore,
    projectId: string,
    persona: ResolvedPersona,
    approvedIdpOrigins?: readonly string[],
    explicitRunId?: string,
  ): { scopePolicy: ScopePolicy; modifiedPaths: string[] }
}

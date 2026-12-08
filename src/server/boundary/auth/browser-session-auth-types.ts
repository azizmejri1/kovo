/**
 * Shared browser-session auth types: CDP screencast stream, capture session surface, Playwright
 * structural shims, and refresh options/results (split from `browser-session-auth.ts`).
 */
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { PlaywrightChromiumLaunchOptions } from '../browser/launch.ts'
import type {
  BrowserStorageBundle,
  MintedPersonaSession,
  PlaywrightStorageState,
} from '../custody/vault.ts'
import type {
  CaptureKeyInput,
  CaptureMouseInput,
  PlaywrightCdpSessionLike,
} from './browser-session-auth-capture-input.ts'

export type BrowserSessionChromiumLaunchOptions = Readonly<PlaywrightChromiumLaunchOptions>

export type BrowserSessionRefreshBlockedCode = 'VERIFY_PATH_MODIFIED' | 'SCOPE_POLICY_REQUIRED'

export class BrowserSessionRefreshBlockedError extends Error {
  readonly code: BrowserSessionRefreshBlockedCode

  constructor(message: string, code: BrowserSessionRefreshBlockedCode = 'VERIFY_PATH_MODIFIED') {
    super(message)
    this.name = 'BrowserSessionRefreshBlockedError'
    this.code = code
  }
}

export interface ScreencastFrame {
  /** Base64-encoded JPEG image frame. */
  data: string
  width: number
  height: number
  timestamp: number
  url: string
  title?: string
}

export type CaptureStreamEvent =
  | { type: 'frame'; frame: ScreencastFrame }
  | { type: 'url'; url: string }
  | { type: 'error'; message: string; url?: string }
  | { type: 'status'; state: CaptureSessionState; reason?: string }

export interface InteractiveCaptureMetadata {
  verifyOrigin: string
  verifyPath: string
  capturedAppOrigins: string[]
  capturedIdpOrigins: string[]
}

export type CaptureSessionState = 'active' | 'completed' | 'canceled' | 'expired'

export interface PlaywrightPageLike {
  goto(
    url: string,
    options?: { waitUntil?: 'load' | 'domcontentloaded' | 'networkidle'; timeout?: number },
  ): Promise<unknown>
  waitForLoadState?(
    state: 'load' | 'domcontentloaded' | 'networkidle',
    options?: { timeout?: number },
  ): Promise<void>
  waitForTimeout(ms: number): Promise<void>
  url(): string
  mainFrame?(): unknown
  title?(): Promise<string>
  on?(event: string, listener: (...args: unknown[]) => void): void
  evaluate?<T>(fn: () => T | Promise<T>): Promise<T>
  close(): Promise<void>
}

export interface PlaywrightRouteLike {
  request(): { url(): string; method(): string; headers(): Record<string, string> }
  continue(overrides?: { headers?: Record<string, string> }): Promise<void>
  abort(errorCode?: string): Promise<void>
}

export interface PlaywrightWebSocketRouteLike {
  url(): string
  close(options?: { code?: number; reason?: string }): Promise<void> | void
  connectToServer?(): Promise<void> | void
}

export interface PlaywrightContextLike {
  newPage(): Promise<PlaywrightPageLike>
  newCDPSession?(page: PlaywrightPageLike): Promise<PlaywrightCdpSessionLike>
  addInitScript?(script: string): Promise<void>
  route?(
    pattern: string,
    handler: (route: PlaywrightRouteLike) => Promise<void> | void,
  ): Promise<void>
  routeWebSocket?(
    pattern: string,
    handler: (ws: PlaywrightWebSocketRouteLike) => Promise<void> | void,
  ): Promise<void>
  storageState(): Promise<PlaywrightStorageState>
  close(): Promise<void>
}

export interface PlaywrightBrowserLike {
  newContext(options?: Record<string, unknown>): Promise<PlaywrightContextLike>
  close(): Promise<void>
}

export interface InteractiveLoginCaptureSession {
  readonly id: string
  readonly projectId: string
  readonly targetOrigin: string
  readonly createdAt: number
  readonly expiresAt: number
  readonly viewport: { width: number; height: number }
  readonly state: CaptureSessionState
  currentUrl(): string
  lastError(): string | null
  latestFrame(): ScreencastFrame | null
  captureMetadata(): InteractiveCaptureMetadata
  subscribe(listener: (event: CaptureStreamEvent) => void): () => void
  dispatchMouse(input: CaptureMouseInput): Promise<void>
  dispatchKey(input: CaptureKeyInput): Promise<void>
  navigate(url: string): Promise<{ url: string }>
  completeCapture(): Promise<BrowserStorageBundle>
  cancelCapture(): Promise<void>
  dispose(): Promise<void>
}

export interface RefreshBrowserSessionOptions {
  storageState: PlaywrightStorageState
  targetOrigin: string
  /** Allowlisted origins for scoping extracted cookies/headers/storage (defaults to [targetOrigin]). */
  originAllowlist?: readonly string[]
  /** Explicit, operator-approved IdP origins (from login/IdP config — NEVER "any public HTTPS"). */
  idpOrigins?: readonly string[]
  /** Host-derived project/run ScopePolicy enforced on refresher proxy & browser routes (REQUIRED). */
  scopePolicy: ScopePolicy
  /** Required attestation (`true`) confirming host-derived `ScopePolicy`; enforced unconditionally (R3-08 / R4-H-3). */
  requireScopePolicy: true
  /**
   * Opt-in to preserve third-party cookies outside allowed persona + IdP origins when seeding
   * the refresher context (default `false`: third-party cookies are stripped fail-closed).
   */
  allowThirdPartyCookies?: boolean
  /** Paths or URLs known to have been modified by the active run; refresh refuses if `verifyPath` matches (REQUIRED). */
  modifiedPaths: readonly string[] | ReadonlySet<string>
  /** Explicit flag indicating `verifyPath` was modified by the active run; refuses automated refresh (REQUIRED). */
  verifyPathModifiedByRun: boolean
  /** Optional path on targetOrigin to visit so client JS SDK refreshes tokens (default '/'). */
  verifyPath?: string
  allowLocalLab?: boolean
  /** Brief wait after page load for client-side JS SDK token rotation (default 2500ms). */
  settleMs?: number
  /** Navigation timeout in ms (default 20_000). */
  timeoutMs?: number
  /** Previously observed auth headers from capture/prior refresh. */
  priorObservedHeaders?: Record<string, string> | undefined
  /** Previously observed per-origin auth headers (preserved across refreshes). */
  priorObservedHeadersByOrigin?: Record<string, Record<string, string>> | undefined
  /** Optional path to persist updated BrowserStorageBundle back to disk (mode 0600). */
  persistBundlePath?: string
  /** Vault revocation-epoch check: a revoked persona is a `dead` liveness verdict, never `refreshed`. */
  isRevoked?: () => boolean
  signal?: AbortSignal | undefined
  /** Injectable browser launcher / DNS resolver for deterministic testing. */
  launchBrowser?: (opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>
  resolveHost?: ((hostname: string) => Promise<string[]>) | undefined
}

export interface RefreshedBrowserSession {
  session: MintedPersonaSession
  bundle: BrowserStorageBundle
  cookiesCount: number
  observedHeaders: Record<string, string>
  expiresAt?: number
}

// ---------------------------------------------------------------------------
// Server-Side Capture Escrow (Single-Use captureToken, Project-Bound, 5m TTL)
// ---------------------------------------------------------------------------

export interface CaptureSummary {
  targetOrigin: string
  capturedAt: number
  cookieCount: number
  originCount: number
  /** Safe non-secret list of origins present in storageState (never localStorage values). */
  origins: string[]
  /** Safe non-secret list of observed auth header names (never header values). */
  headerNames: string[]
  hasAuthorizationHeader: boolean
  /** Exact signed-in origin captured when the operator completed login. */
  verifyOrigin: string
  /** Exact signed-in pathname (+ query) captured when the operator completed login. */
  verifyPath: string
  /** First-party app origins visited during interactive sign-in. */
  capturedAppOrigins: string[]
  /** Auth/IdP origins visited or used during interactive sign-in (operator-approved). */
  capturedIdpOrigins: string[]
}

export interface EscrowedCapture {
  readonly captureToken: string
  readonly projectId: string
  readonly expiresAt: number
  readonly summary: CaptureSummary
}

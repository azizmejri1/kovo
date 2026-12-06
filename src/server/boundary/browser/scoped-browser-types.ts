import type { BrowserBuiltinCheck, CsrfBind } from '../../../replay-spec.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import type { BrowserWebSocketRecord } from './scoped-browser-context-capture.ts'
import type { WireTapCapturedFrame, WireTapJsChunk } from './wire-tap.ts'

/** Structural wire frame forwarded by the WireTap capture sink (redacted, bounded). */
export type BrowserCapturedFrame = WireTapCapturedFrame
/** Same-grant script chunk forwarded by the WireTap chunk sink (redacted, bounded). */
export type BrowserJsChunk = WireTapJsChunk

/**
 * Browser harvest mode. `read_only` (default) never submits forms and only sends read operations below Tier 2;
 * `safe_interactive` (Tier >= 2) additionally exercises navigation/modals plus bounded benign form submits and
 * permits same-origin framework RPC / create POST/PUT/PATCH, while hard-aborting every DELETE and any
 * session-destructive operation (logout, account teardown, credential reset, ...).
 */
export type BrowserHarvestMode = 'read_only' | 'safe_interactive'

export interface BrowserSameSiteFetchRequest {
  origin: string
  pathAndQuery: string
  method?: 'GET' | 'HEAD' | 'OPTIONS'
  credentials?: 'include' | 'same-origin' | 'omit'
}

/**
 * Session material for a single persona. The vault is owned by another stream, so this bundle is
 * resolved through an optional hook / structural fields and never requires a schema change here.
 */
export interface BrowserSessionBundle {
  cookies?: BrowserSeedCookie[]
  localStorage?: Record<string, string>
  sessionStorage?: Record<string, string>
  /** Pre-built storage hydration script (v6-auth `storageHydrationScript()`). */
  initScript?: string | null
  /** Per-origin request headers attached to the persona (broker still injects on the wire). */
  headers?: Record<string, string>
}

/** Passive CDN/static hydration scope. Active probing never uses this allowance. */
export interface AssetOriginScope {
  origins?: readonly string[]
  allowlist?: (origin: string) => boolean
}

export interface BrowserInteractiveTraversalSummary {
  candidates: number
  clicked: number
  skipped: number
  visitedUrls: string[]
  /** Non-destructive interactions only; forms/submits are never exercised in read-only mode. */
  readOnlyMode: boolean
  /** Benign deterministic form submits performed (only in `safe_interactive` mode). */
  formsSubmitted?: number
  /** Effective harvest mode of this traversal. */
  harvestMode?: BrowserHarvestMode
}

export type BrowserInteractiveAction =
  | { type: 'fill'; selector: string; value: string }
  | { type: 'click'; selector: string }
  | { type: 'select_option'; selector: string; value: string }
  | { type: 'wait_for_selector'; selector: string; timeoutMs?: number }
  | { type: 'wait_for_xhr'; urlPattern?: string; timeoutMs?: number }
  | { type: 'evaluate_builtin'; builtinCheck: BrowserBuiltinCheck }
  | { type: 'dom_xss_sink_hook' }

export interface BrowserDomSinkTrace {
  sink:
    | 'innerHTML'
    | 'outerHTML'
    | 'document.write'
    | 'eval'
    | 'Function'
    | 'location.href'
    | 'postMessage'
  preview: string
  containsCanary: boolean
  timestamp: number
}

export interface BrowserActionOutcome {
  type: BrowserInteractiveAction['type']
  ok: boolean
  detail?: string
  data?: Record<string, unknown>
}

export interface BrowserVisitRequest {
  origin: string
  pathAndQuery: string
  persona?: string
  session?: string
  sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup'
  csrfBind?: CsrfBind
  runId?: string
  assignmentId?: string
  traceId?: string
  checkKind?: 'dom_xss' | 'postmessage' | 'client_storage' | 'xhr_leak'
  canaryToken?: string
  /** Optional host-minted per-probe nonce for isolated `exposeBinding` execution attestation (C-8). */
  attestationNonce?: string
  selector?: string
  postMessageOrigin?: string
  postMessagePayload?: unknown
  sameSiteFetch?: BrowserSameSiteFetchRequest
  actions?: BrowserInteractiveAction[]
  enableSinkHook?: boolean
  timeoutMs?: number
  waitAfterLoadMs?: number
  secrets?: readonly NamedSecret[]
  /** Session material (HttpOnly cookies + web storage) for pooled per-persona contexts. */
  sessionBundle?: BrowserSessionBundle
  /** Per-visit passive asset hydration origins (merged with ScopedBrowserOptions.assetOrigins). */
  assetOrigins?: readonly string[]
  /** Interactive non-destructive traversal after load (tabs, drawers, pagination, filters, modals). */
  interactiveTraversal?: boolean | { maxClicks?: number; maxFormSubmits?: number }
  /** Defaults to true: never click form submits or destructive controls. */
  readOnlyMode?: boolean
  /** Defaults to `read_only`; `safe_interactive` is honored at Tier >= 2 only (pooled visits). */
  harvestMode?: BrowserHarvestMode
  /** Structural sink for captured operation-bearing wire frames (request body/headers + response body). */
  onCapturedFrame?: (frame: BrowserCapturedFrame) => void
  /** Structural sink for same-grant script chunks (route/action discovery). */
  onJsChunk?: (chunk: BrowserJsChunk) => void
  /** Replace fixed settle sleeps with network-idle + DOM-stability waits. Defaults to true when pooled. */
  waitForNetworkIdle?: boolean
  onExchange?: (exchange: BrokerExchangeResult) => string | void
}

export interface BrowserSessionStep {
  id: string
  role: 'setup' | 'control' | 'probe' | 'cleanup'
  description?: string
  origin: string
  pathAndQuery?: string
  persona?: string
  session?: string
  csrfBind?: CsrfBind
  runId?: string
  assignmentId?: string
  traceId?: string
  action?: string
  checkKind?: 'dom_xss' | 'postmessage' | 'client_storage' | 'xhr_leak'
  canaryToken?: string
  /** Optional host-minted per-probe nonce for isolated `exposeBinding` execution attestation (C-8). */
  attestationNonce?: string
  selector?: string
  value?: string
  builtinCheck?: BrowserBuiltinCheck
  urlPattern?: string
  enableSinkHook?: boolean
  reusePage?: boolean
  resetContext?: boolean
  actions?: BrowserInteractiveAction[]
  fetchTarget?: BrowserSameSiteFetchRequest
  postMessageOrigin?: string
  postMessagePayload?: unknown
  waitAfterLoadMs?: number
  secrets?: readonly NamedSecret[]
  onExchange?: (exchange: BrokerExchangeResult) => string | void
}

export interface BrowserFormSummary {
  action: string
  method: string
  inputNames: string[]
}

export interface BrowserXhrRecord {
  method: string
  url: string
  origin: string
  resourceType: string
  status: number | null
  /**
   * Response media type for same-origin XHR/fetch calls whose body was captured for discovery.
   * Headers are never copied into the record.
   */
  mediaType?: string
  /** Bounded, redacted JSON-ish response preview for same-origin XHR/fetch (no headers, no secrets). */
  bodyPreview?: string
}

export interface BrowserPostMessageSummary {
  count: number
  hasOnMessage: boolean
  handlers: Array<{ preview: string; checksOrigin: boolean }>
  observedEvents: number
  canaryHandledWithoutOriginCheck: boolean
}

export interface BrowserSelectorResult {
  selector: string
  matched: boolean
  count: number
  textPreview: string
}

export interface BrowserFetchResult {
  url: string
  origin: string
  method: string
  credentials: string
  ok: boolean
  status: number | null
  contentType: string | null
  bodyPreview: string
  bodyBytes: number
  error: string | null
}

export interface BrowserRedirectSummary {
  initialUrl: string
  finalUrl: string
  redirected: boolean
  finalOrigin: string
  redirectOrigins: string[]
  blockedRedirectAttempt: boolean
}

export interface BrowserExecutionAttestation {
  /** Cryptographically random per-probe nonce minted on the host (never deterministic). */
  nonce: string
  /** Playwright `exposeBinding` callback name registered on the page. */
  bindingName: string
  /** True ONLY when the host-side `exposeBinding` callback received an exact matching nonce. */
  verified: boolean
  /** Number of valid host-attested callback invocations received with the matching nonce. */
  callbackCount: number
  /** Rejected/forged callback attempts (wrong nonce, missing nonce, cross-origin frame, etc.). */
  rejectedAttempts: number
  /** Verified sink/execution tags reported through the host-attested binding callback. */
  attestedSinks: string[]
  /** Origin of the frame that invoked the binding, when available. */
  frameOrigin: string | null
  /** Host timestamp (ms) when the first valid attestation arrived. */
  attestedAt: number | null
}

export interface BrowserVisitResult {
  origin: string
  finalUrl: string
  title: string
  status: number | null
  domSnippet: string
  links: string[]
  forms: BrowserFormSummary[]
  xhrRequests: BrowserXhrRecord[]
  allRequests?: BrowserXhrRecord[]
  blockedOrigins: string[]
  consoleMessages: Array<{ type: 'error' | 'warning'; text: string }>
  postMessageListeners: BrowserPostMessageSummary
  cookieNames: string[]
  localStorageKeys: string[]
  sessionStorageKeys: string[]
  canaryCheck: {
    token: string | null
    triggered: boolean
    detail: string | null
    attested?: boolean
    nonce?: string | null
  }
  /** Host-minted isolated-world `exposeBinding` execution attestation (C-8). */
  attestation?: BrowserExecutionAttestation
  /** Verified trace sinks backed strictly by host-attested binding callbacks (never unverified sentinels). */
  attestedSinks?: string[]
  domSinkTraces: BrowserDomSinkTrace[]
  actionResults?: BrowserActionOutcome[]
  builtinResults?: Record<string, Record<string, unknown>>
  selectorResult?: BrowserSelectorResult | null
  fetchResult?: BrowserFetchResult | null
  redirectSummary?: BrowserRedirectSummary
  /** WebSocket traffic observed through CDP `Network.webSocket*` events (bounded previews). */
  webSockets?: BrowserWebSocketRecord[]
  /** Non-destructive interactive traversal summary (only present when traversal ran). */
  interactiveTraversal?: BrowserInteractiveTraversalSummary
  exchangeIds: string[]
  exchanges: BrokerExchangeResult[]
  durationMs: number
}

interface PlaywrightRoute {
  request(): {
    url(): string
    method(): string
    headers(): Record<string, string>
    postData(): string | null
    resourceType(): string
  }
  abort(errorCode?: string): Promise<void>
  fulfill(response: {
    status?: number
    headers?: Record<string, string>
    contentType?: string
    body?: string | Buffer
  }): Promise<void>
}

export interface PlaywrightBindingSource {
  context?: unknown
  page?: unknown
  frame?: { url?(): string }
}

export interface PlaywrightPage {
  on(event: 'console', listener: (msg: { type(): string; text(): string }) => void): void
  on(event: 'pageerror', listener: (err: Error) => void): void
  exposeBinding?(
    name: string,
    callback: (source: PlaywrightBindingSource, ...args: unknown[]) => unknown,
    options?: { handle?: boolean },
  ): Promise<void>
  goto(
    url: string,
    options?: { waitUntil?: 'load' | 'domcontentloaded' | 'networkidle'; timeout?: number },
  ): Promise<{ status(): number } | null>
  waitForTimeout(ms: number): Promise<void>
  waitForLoadState?(
    state?: 'load' | 'domcontentloaded' | 'networkidle',
    options?: { timeout?: number },
  ): Promise<void>
  fill?(selector: string, value: string, options?: { timeout?: number }): Promise<void>
  click?(selector: string, options?: { timeout?: number }): Promise<void>
  selectOption?(selector: string, values: string, options?: { timeout?: number }): Promise<string[]>
  waitForSelector?(selector: string, options?: { timeout?: number }): Promise<unknown>
  url(): string
  title(): Promise<string>
  evaluate<T, A = undefined>(fn: (arg: A) => T | Promise<T>, arg?: A): Promise<T>
  close(): Promise<void>
}

/** Minimal CDP surface used for WebSocket observation (`Network.webSocket*`). */
export interface PlaywrightCdpSession {
  send(method: string, params?: Record<string, unknown>): Promise<unknown>
  on(event: string, listener: (payload: Record<string, unknown>) => void): void
  detach?(): Promise<void>
}

export interface PlaywrightContext {
  addInitScript(script: string | (() => void)): Promise<void>
  exposeBinding?(
    name: string,
    callback: (source: PlaywrightBindingSource, ...args: unknown[]) => unknown,
    options?: { handle?: boolean },
  ): Promise<void>
  addCookies?(
    cookies: Array<{
      name: string
      value: string
      domain: string
      path: string
      secure?: boolean
      httpOnly?: boolean
      sameSite?: 'Strict' | 'Lax' | 'None'
      expires?: number
    }>,
  ): Promise<void>
  setExtraHTTPHeaders?(headers: Record<string, string>): Promise<void>
  route(url: string, handler: (route: PlaywrightRoute) => Promise<void> | void): Promise<void>
  routeWebSocket?(
    url: string,
    handler: (ws: PlaywrightWebSocketRoute) => Promise<void> | void,
  ): Promise<void>
  newPage(): Promise<PlaywrightPage>
  newCDPSession?(page: PlaywrightPage): Promise<PlaywrightCdpSession>
  close(): Promise<void>
}

export interface PlaywrightBrowserLike {
  newContext(options?: Record<string, unknown>): Promise<PlaywrightContext>
  close(): Promise<void>
  isConnected?(): boolean
  on?(event: 'disconnected', listener: () => void): unknown
  off?(event: 'disconnected', listener: () => void): unknown
}

export interface ScopedBrowserOptions {
  launchBrowser?: () => Promise<PlaywrightBrowserLike>
  storage?: SecondOrderStore
  /** Passive CDN/static GET hydration allowlist (active probing stays on target origins). */
  assetOrigins?: readonly string[]
  assetOriginAllowlist?: (origin: string) => boolean
  /** Resolve HttpOnly cookie + web-storage material for a persona before pooled context seeding. */
  resolveSessionBundle?: (
    persona: string,
    origin: string,
  ) => BrowserSessionBundle | null | Promise<BrowserSessionBundle | null>
  /** Capture WebSocket traffic through CDP. Defaults to true. */
  captureWebSockets?: boolean
  /** Upper bound on simultaneously pooled idle/active contexts before LRU eviction. Defaults to 8. */
  maxPooledContexts?: number
  /**
   * Hard upper bound on simultaneous active + creating pooled contexts before backpressure kicks in.
   * Defaults to a small bounded burst above `maxPooledContexts` (`min(20, max + clamp(floor(max/2), 1, 4))`).
   */
  maxActiveContexts?: number
  /** Maximum time (ms) a caller waits on pool backpressure when all slots are active. Defaults to 15_000. */
  poolAcquireTimeoutMs?: number
  /** Optional injectable DNS resolver for deterministic EgressGateway loopback proxy tests. */
  proxyResolveHost?: (hostname: string) => Promise<string[]>
}

/** Chromium launch hardening shared by every ScopedBrowser context. */
export interface ChromiumLaunchOptions {
  /** Explicit insecure opt-in (KOVO_INSECURE_NO_SANDBOX=1). */
  insecureNoSandbox?: boolean
}

export interface PlaywrightWebSocketRoute {
  url(): string
  close(options?: { code?: number; reason?: string }): Promise<void> | void
  connectToServer?(): Promise<void> | void
}

export interface HostExecutionAttestor {
  readonly nonce: string
  readonly bindingName: string
  /** Process a host-side binding callback invocation from Playwright `page.exposeBinding`. */
  handleBindingCall(
    source: PlaywrightBindingSource | undefined,
    rawNonce: unknown,
    rawSink?: unknown,
  ): { attested: boolean }
  /** Attach the isolated binding to a Playwright page. Returns false (fail-closed) when unsupported. */
  attachToPage(page: PlaywrightPage): Promise<boolean>
  /** Immutable host-owned attestation state snapshot. */
  snapshot(): BrowserExecutionAttestation
  /** Compute verified `trace.sinks` backed strictly by a matching host-minted callback nonce. */
  verifySinks(input?: {
    executedSentinels?: readonly string[]
    title?: string | null
    domSinkTraces?: readonly BrowserDomSinkTrace[]
  }): string[]
}

export interface BrowserRequestClassification {
  allowed: boolean
  assetHydration: boolean
  readOnlyGraphql: boolean
  reason: string | null
}

// ---------------------------------------------------------------------------------------------
// Pooled per-persona contexts, session hydration, WS capture, interactive traversal
// ---------------------------------------------------------------------------------------------

export interface BrowserPoolStats {
  launches: number
  contextsCreated: number
  contextsClosed: number
  pagesCreated: number
  activeContexts: number
}

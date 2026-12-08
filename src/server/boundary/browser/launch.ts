/**
 * Single authoritative Chromium launch-argument builder and Playwright dynamic loader (R2-22).
 *
 * Shared by `boundary/auth/persona-auth.ts`, `boundary/auth/browser-session-auth.ts`, and `scoped-browser.ts` so
 * sandboxing, DNS pinning, WebRTC/QUIC hardening, and Playwright resolution error handling
 * never drift across browser entrypoints.
 */

/** Playwright launch options produced by Kovo's authoritative Chromium launch builders. */
export interface PlaywrightChromiumLaunchOptions {
  headless: true
  /**
   * Explicitly passed to Playwright (`chromiumSandbox: true` by default).
   * Playwright silently appends `--no-sandbox` whenever `chromiumSandbox !== true`,
   * so omitting this option disables the Chromium sandbox even when `--no-sandbox`
   * is absent from `args`.
   */
  chromiumSandbox: boolean
  args: string[]
}

export interface ChromiumPlaywrightLauncher<TBrowser> {
  launch: (options: PlaywrightChromiumLaunchOptions) => Promise<TBrowser>
}

export interface ChromiumLaunchArgOptions {
  /** Explicit insecure opt-in (`KOVO_INSECURE_NO_SANDBOX=1`). */
  insecureNoSandbox?: boolean | undefined
  /** Optional environment override (used when `insecureNoSandbox` is omitted). */
  env?: NodeJS.ProcessEnv | undefined
  /**
   * Optional hostname -> validated addresses map resolved once before launch.
   * Chromium is pinned to the first validated address with `--host-resolver-rules`;
   * every other name fails closed to `~NOTFOUND` while allowing the host loopback proxy (`127.0.0.1`).
   */
  pinnedHosts?: ReadonlyMap<string, readonly string[]> | undefined
}

const CHROMIUM_SANDBOX_FAILURE_RE =
  /no usable sandbox|suid sandbox|setuid sandbox|chromium sandboxing failed|crbug\.com\/(?:638180|357670)|failed to move to new namespace|clone_newuser|unprivileged_userns|running as root without --no-sandbox/i

/** Whether `KOVO_INSECURE_NO_SANDBOX=1` explicitly disables Chromium's sandbox. */
export function isInsecureNoSandboxEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.KOVO_INSECURE_NO_SANDBOX === '1'
}

function chromiumResolverTarget(address: string): string {
  const bare = address.replace(/^\[|\]$/g, '')
  return bare.includes(':') ? `[${bare}]` : bare
}

/**
 * Build `--host-resolver-rules` pinning validated hosts (when provided), failing closed
 * for unknown names (`MAP * ~NOTFOUND`), and allowing only the local loopback proxy (`EXCLUDE 127.0.0.1`).
 */
export function buildChromiumResolverRules(
  pinnedHosts?: ReadonlyMap<string, readonly string[]>,
): string {
  const rules: string[] = []
  for (const [host, addresses] of pinnedHosts ?? []) {
    const address = addresses[0]
    if (!host || !address) continue
    rules.push(`MAP ${host} ${chromiumResolverTarget(address)}`)
  }
  rules.push('MAP * ~NOTFOUND')
  rules.push('EXCLUDE 127.0.0.1')
  return rules.join(', ')
}

/**
 * Single authoritative Chromium CLI argument builder.
 * Sandboxing is on by default; `--no-sandbox` is appended ONLY when explicitly opted in.
 */
export function buildChromiumLaunchArgs(options: ChromiumLaunchArgOptions = {}): string[] {
  const insecureNoSandbox =
    options.insecureNoSandbox ?? (options.env !== undefined ? isInsecureNoSandboxEnabled(options.env) : false)
  const args = [
    '--disable-dev-shm-usage',
    '--disable-background-networking',
    `--host-resolver-rules=${buildChromiumResolverRules(options.pinnedHosts)}`,
    // Force even loopback targets through the authenticated host loopback proxy (zero direct bypass).
    '--proxy-bypass-list=<-loopback>',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--webrtc-ip-handling-policy=disable_non_proxied_udp',
    // WebTransport is HTTP/3 over UDP and bypasses HTTP interception and WebRTC flags.
    '--disable-quic',
    '--disable-features=WebTransport',
  ]
  if (insecureNoSandbox) {
    args.push('--no-sandbox')
  }
  return args
}

/**
 * Build the authoritative Playwright `chromium.launch(...)` options.
 * Explicitly sets `chromiumSandbox: true` by default because Playwright silently appends
 * `--no-sandbox` whenever `chromiumSandbox !== true`.
 */
export function buildPlaywrightChromiumLaunchOptions(
  options: ChromiumLaunchArgOptions = {},
): PlaywrightChromiumLaunchOptions {
  const insecureNoSandbox = options.insecureNoSandbox ?? isInsecureNoSandboxEnabled(options.env)
  return {
    headless: true,
    chromiumSandbox: !insecureNoSandbox,
    args: buildChromiumLaunchArgs({
      insecureNoSandbox,
      pinnedHosts: options.pinnedHosts,
    }),
  }
}

/** Detect Chromium/Playwright launch failures caused by missing kernel/userns sandbox support. */
export function isChromiumSandboxFailure(error: unknown): boolean {
  if (!error) return false
  const parts: string[] = []
  if (error instanceof Error) {
    parts.push(error.message)
    const cause = (error as { cause?: unknown }).cause
    if (cause instanceof Error) parts.push(cause.message)
    else if (cause != null) parts.push(String(cause))
  } else {
    parts.push(String(error))
  }
  return CHROMIUM_SANDBOX_FAILURE_RE.test(parts.join('\n'))
}

/** Wrap a Chromium sandbox launch failure into a fail-closed, actionable error. */
export function formatChromiumSandboxError(error: unknown): Error {
  const detail = error instanceof Error ? error.message : String(error ?? 'unknown error')
  return new Error(
    `Chromium sandbox failed to start (chromiumSandbox: true; refusing to fall back to --no-sandbox / refusing to silently retry without sandbox). ` +
      `Enable unprivileged user namespaces (e.g. sysctl kernel.unprivileged_userns_clone=1; on Ubuntu 23.10+/24.04 hosts sysctl kernel.apparmor_restrict_unprivileged_userns=0 or a scoped AppArmor userns profile per docs/DOCKER.md; or a seccomp container profile permitting userns such as docker/chromium-seccomp.json), ` +
      `or for local development only set KOVO_INSECURE_NO_SANDBOX=1. Underlying error: ${detail}`,
    { cause: error instanceof Error ? error : undefined },
  )
}

/**
 * Dynamically load Playwright's `chromium` launcher, preferring `playwright-core` and falling back
 * to `@playwright/test` ONLY when `playwright-core` itself cannot be resolved (`MODULE_NOT_FOUND` /
 * `ERR_MODULE_NOT_FOUND`). Real runtime/permission/syntax errors are always rethrown.
 */
export async function loadPlaywrightChromium<TBrowser>(deps?: {
  importModule?: (specifier: string) => Promise<unknown>
}): Promise<ChromiumPlaywrightLauncher<TBrowser>> {
  const importMod = deps?.importModule ?? ((specifier: string) => import(/* @vite-ignore */ specifier))
  try {
    const coreMod = await importMod('playwright-core') as {
      chromium?: ChromiumPlaywrightLauncher<TBrowser>
    }
    if (coreMod?.chromium) return coreMod.chromium
  } catch (err) {
    const code = (err as { code?: string } | null)?.code
    if (code !== 'ERR_MODULE_NOT_FOUND' && code !== 'MODULE_NOT_FOUND') {
      throw err
    }
  }
  const pw = await importMod('@playwright/test') as {
    chromium?: ChromiumPlaywrightLauncher<TBrowser>
  }
  if (!pw?.chromium) {
    throw new Error('Playwright chromium launcher is unavailable from both playwright-core and @playwright/test.')
  }
  return pw.chromium
}

/**
 * Shared Playwright Chromium launcher with fail-closed sandbox enforcement.
 * Never silently retries without the sandbox when `chromiumSandbox: true` fails to start.
 */
export async function launchPlaywrightChromium<TBrowser>(
  launchOptions: PlaywrightChromiumLaunchOptions,
  launcher?: ChromiumPlaywrightLauncher<TBrowser>['launch'],
): Promise<TBrowser> {
  if (!launchOptions.chromiumSandbox) {
    console.warn('WARNING: Chromium sandbox disabled (KOVO_INSECURE_NO_SANDBOX=1). Detection fidelity is reduced.')
  } else if (launchOptions.args.some(arg => arg === '--no-sandbox' || arg.startsWith('--no-sandbox='))) {
    throw new Error('Refusing to launch Chromium with --no-sandbox while chromiumSandbox is enabled.')
  }
  let launchFn = launcher
  if (!launchFn) {
    const chromium = await loadPlaywrightChromium<TBrowser>()
    launchFn = opts => chromium.launch(opts)
  }
  try {
    return await launchFn(launchOptions)
  } catch (err) {
    if (launchOptions.chromiumSandbox && isChromiumSandboxFailure(err)) {
      throw formatChromiumSandboxError(err)
    }
    throw err
  }
}

// ---------------------------------------------------------------------------
// Shared hardened browser-context egress guard (W1-A, DD-06 partial)
// ---------------------------------------------------------------------------
//
// Single authoritative WebRTC / WebSocket / route egress guard for every Kovo browser context
// (persona form + OIDC login, interactive sign-in capture, browser-session refresh). Callers supply
// only their scope decisions; the guard mechanics (init scripts, socket protocol rules, HTTP(S)
// equivalent scope evaluation, fail-closed close/abort) live here exactly once.

/** Disables in-page WebRTC/WebTransport constructors (raw UDP would bypass the loopback proxy). */
const WEBRTC_GUARD_SCRIPT = `(() => {
  const deny = function () { throw new Error('WebRTC/WebTransport are disabled inside Kovo browser sessions.'); };
  for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'WebTransport']) {
    try { Object.defineProperty(window, name, { configurable: false, writable: false, value: deny }); } catch (e) { void e; }
  }
})();`

/**
 * Fallback when `routeWebSocket` is unavailable: no socket can be scope-checked, so the page itself
 * loses the socket constructors (fail closed). Browser-level sockets to non-pinned names are
 * additionally unreachable because of `--host-resolver-rules`.
 */
const SOCKET_DENY_SCRIPT = `(() => {
  const deny = function () { throw new Error('WebSocket/WebTransport/WebRTC are disabled inside Kovo browser sessions.'); };
  for (const name of ['WebSocket', 'WebTransport', 'RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel']) {
    try { Object.defineProperty(window, name, { configurable: false, writable: false, value: deny }); } catch (e) { void e; }
  }
})();`

/** Close code for policy-blocked WebSocket upgrades (RFC 6455 "policy violation"). */
const WS_POLICY_VIOLATION = 1008

export interface BrowserGuardWebSocketRoute {
  url(): string
  close(options?: { code?: number; reason?: string }): Promise<void> | void
  connectToServer?(): Promise<void> | void
}

export interface BrowserGuardRoute {
  request(): { url(): string; method?(): string }
  continue(): Promise<void>
  abort(errorCode?: string): Promise<void>
}

/** Structural subset of a Playwright `BrowserContext` used by the guard. */
export interface BrowserGuardContext {
  addInitScript?(script: string): Promise<void>
  route?(pattern: string, handler: (route: BrowserGuardRoute) => Promise<void> | void): Promise<void>
  routeWebSocket?(pattern: string, handler: (ws: BrowserGuardWebSocketRoute) => Promise<void> | void): Promise<void>
}

export interface BrowserRequestGate {
  /** Raw-URL prefixes passed through untouched (e.g. `about:`); everything else must parse and pass `allow`. */
  readonly passthroughPrefixes: readonly string[]
  /** Scope decision for an HTTP(S) request routed through the context. */
  allow(parsed: URL, method: string): boolean
}

export interface BrowserContextEgressGuardOptions {
  /** Close reason sent with code 1008 to every blocked WebSocket upgrade. */
  readonly blockedReason: string
  /** Plain `ws:` is admitted only when this returns `true` for the socket URL (default: never). */
  allowPlaintextWebSocket?(url: URL): boolean
  /** Scope decision for a socket, evaluated on its HTTP(S)-equivalent URL (`wss:`->`https:`, `ws:`->`http:`). */
  allowWebSocket(httpEquivalent: URL): boolean | Promise<boolean>
  /** Optional shared HTTP route gate; omit when the caller installs its own `context.route` handler. */
  readonly requestGate?: BrowserRequestGate
}

async function guardBrowserWebSocket(ws: BrowserGuardWebSocketRoute, options: BrowserContextEgressGuardOptions): Promise<void> {
  const block = async (): Promise<void> => { await ws.close({ code: WS_POLICY_VIOLATION, reason: options.blockedReason }) }
  try {
    const url = new URL(ws.url())
    const plaintextAllowed = url.protocol === 'ws:' && options.allowPlaintextWebSocket?.(url) === true
    if (url.protocol !== 'wss:' && !plaintextAllowed) return await block()
    if (typeof ws.connectToServer !== 'function') return await block()
    const httpEquivalent = new URL(url.toString().replace(/^wss:/i, 'https:').replace(/^ws:/i, 'http:'))
    if (await options.allowWebSocket(httpEquivalent) !== true) return await block()
    await ws.connectToServer()
  } catch (err) {
    // Fail closed: any parse/scope/connect error closes the socket instead of letting it through.
    void err
    await block()
  }
}

async function guardBrowserRequest(route: BrowserGuardRoute, gate: BrowserRequestGate): Promise<void> {
  const req = route.request()
  const rawUrl = req.url()
  if (gate.passthroughPrefixes.some(prefix => rawUrl.startsWith(prefix))) return await route.continue()
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch (err) {
    void err
    return await route.abort('blockedbyclient')
  }
  if (!gate.allow(parsed, req.method?.() ?? 'GET')) return await route.abort('blockedbyclient')
  await route.continue()
}

/**
 * Install Kovo's browser-context egress guards: WebRTC/WebTransport init-script denial, scope-checked
 * WebSocket routing (or constructor denial when `routeWebSocket` is unavailable), and the optional
 * shared HTTP route gate.
 */
export async function installBrowserContextEgressGuards(
  context: BrowserGuardContext,
  options: BrowserContextEgressGuardOptions,
): Promise<void> {
  await context.addInitScript?.(WEBRTC_GUARD_SCRIPT)
  const gate = options.requestGate
  if (gate && typeof context.route === 'function') {
    await context.route('**/*', route => guardBrowserRequest(route, gate))
  }
  if (typeof context.routeWebSocket === 'function') {
    await context.routeWebSocket('**/*', ws => guardBrowserWebSocket(ws, options))
  } else if (context.addInitScript) {
    await context.addInitScript(SOCKET_DENY_SCRIPT)
  } else {
    console.warn('WARNING: routeWebSocket and addInitScript are unavailable; browser WebSocket egress cannot be intercepted.')
  }
}

/** Mandatory hardened options for every Kovo browser context (all routed through the loopback proxy). */
export interface HardenedBrowserContextOptions {
  readonly ignoreHTTPSErrors: false
  readonly javaScriptEnabled: boolean
  readonly serviceWorkers: 'block'
  readonly proxy: unknown
  readonly [extra: string]: unknown
}

/**
 * Single choke point for `browser.newContext(...)`: fails closed unless TLS errors are enforced,
 * CSP is honored (always stamped `bypassCSP: false`, rejecting any caller attempt to disable CSP),
 * service workers are blocked (they would bypass `context.route`), and a host loopback proxy is
 * configured.
 */
export async function newHardenedBrowserContext<TContext>(
  browser: { newContext(options?: Record<string, unknown>): Promise<TContext> },
  options: HardenedBrowserContextOptions,
): Promise<TContext> {
  if (
    options.ignoreHTTPSErrors !== false
    || ('bypassCSP' in options && options.bypassCSP !== false)
    || options.serviceWorkers !== 'block'
    || !options.proxy
  ) {
    throw new Error('Refusing to create a browser context without ignoreHTTPSErrors:false, bypassCSP:false, serviceWorkers:\'block\', and a loopback proxy.')
  }
  return await browser.newContext({ ...options, bypassCSP: false })
}

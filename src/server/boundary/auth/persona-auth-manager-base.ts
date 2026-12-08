/**
 * `PersonaAuthManager` base layer: owned state (session pool, run refreshers, raw reauth handlers, host-safety
 * cache), the credential transport (`credentialFetch` / `assertCredentialTarget` / `browserHostSafety` / form
 * loopback proxy), session-clone + reauth coordination, and run-refresher lifecycle. The `persona-auth.ts` facade
 * subclass supplies adapter resolution, provider discovery, and the drizzle-backed refresher scope inputs.
 */
import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  EphemeralPersonaSessionHandle,
  EphemeralSessionBootstrapOptions,
  PersonaAuthStrategyDeps,
  PersonaSessionClone,
  PersonaSessionRegistration,
  PlaywrightFormBrowserLike,
  RunRefresherControllerEntry,
  ValidatedCredentialTarget,
} from './persona-auth-types.ts'
import type { PersonaAuthManagerOptions } from './persona-auth.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightBrowserLike,
} from './browser-session-auth.ts'
import type { AuthAdapterRegistry } from './spi.ts'
import { resolveRunPersonas } from '../custody/vault.ts'
import type { MintedPersonaSession } from '../custody/vault.ts'
import { writePersonaSessionFile } from '../custody/vault.ts'
import { defaultCustodyVault } from '../custody/spi.ts'
import type { CustodyVault } from '../custody/spi.ts'
import { defaultEgressBoundary } from '../egress/spi.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import {
  EgressDeniedError,
  classifyAddress,
  defaultResolveHost,
  isLoopbackLiteral,
  warnIfEnvProxyEnabled,
} from '../egress/gateway.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { KillSwitchTrippedError, globalKillSwitch } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import {
  mintedSessionToIsolatedResult,
  resolveIsolatedPersonaTarget,
} from '../../broker-session-isolation.ts'
import type { IsolatedPersonaSession } from '../../broker-session-isolation.ts'
import { PersonaSessionPool, normalizePoolRunId, personaPoolKey } from './persona-auth-pool.ts'
import {
  bootstrapEphemeralPersonaSessions,
  startPersonaRunRefreshers,
} from './persona-auth-refresh.ts'
import type { PersonaRunRefresherHost } from './persona-auth-refresh.ts'
import { poolRefreshToReauthOutcome, reauthErrorClass, reauthSucceeded } from './session-expiry.ts'
import type { ReauthOutcome } from './session-expiry.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import type { ScopeEvaluator } from '../../core/scope/spi.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { isExactAllowlistedOrigin, isOriginInScope } from './persona-auth-cookies.ts'
import { defaultAuthAdapterRegistry } from './registry.ts'
import { isCredentialScopeHost, normalizeHostname } from '../../public-suffix.ts'
import { launchDefaultChromium } from './persona-auth-browser.ts'

const DEFAULT_TIMEOUT_MS = 15_000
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
  const timer = setTimeout(
    () => controller.abort(new Error(`Login request timed out after ${timeoutMs}ms.`)),
    timeoutMs,
  )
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

export abstract class PersonaAuthManagerBase {
  private readonly fetchImpl: typeof fetch | undefined
  private readonly fetchImplInjected: boolean
  private readonly resolveHostInjected: boolean
  private readonly launchBrowser: (
    pinnedHosts?: ReadonlyMap<string, readonly string[]>,
  ) => Promise<PlaywrightFormBrowserLike>
  private readonly launchBrowserSession:
    | ((opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>)
    | undefined
  private readonly timeoutMs: number
  private readonly reauthMinIntervalMs: number
  private readonly resolveHost: (hostname: string) => Promise<string[]>
  protected readonly killSwitch: GlobalKillSwitch
  private readonly hostSafety = new Map<
    string,
    { at: number; addresses: string[]; safe: boolean }
  >()
  private readonly runTimers = new Map<string, NodeJS.Timeout[]>()
  private readonly runControllers = new Map<string, RunRefresherControllerEntry>()
  private readonly reauthHandlers = new Map<
    string,
    {
      fn: () => Promise<void>
      lastAt: number
      inFlight?: Promise<ReauthOutcome> | undefined
      tenantId?: string | null
    }
  >()
  private readonly sessionPool: PersonaSessionPool
  protected readonly authAdapters: AuthAdapterRegistry
  protected readonly egress: EgressBoundary
  protected readonly custody: CustodyVault
  protected readonly scope: ScopeEvaluator
  protected readonly strategyDeps: PersonaAuthStrategyDeps
  private readonly refresherHost: PersonaRunRefresherHost

  constructor(
    options: PersonaAuthManagerOptions,
    clerkRefreshSec: number,
    mfaAbortMessage: (email: string) => string,
  ) {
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
      clerkRefreshSec,
      mfaAbortMessage,
      assertCredentialTarget: (...args) => this.assertCredentialTarget(...args),
      credentialFetch: (...args) => this.credentialFetch(...args),
      finishSession: (...args) => this.finishSession(...args),
      browserHostSafety: (...args) => this.browserHostSafety(...args),
      createFormLoopbackProxy: params => this.createFormLoopbackProxy(params),
      inspectTargetOrigin: (...args) => this.inspectTargetOrigin(...args),
      resolveBrowserRefresherHostInputs: (...args) =>
        this.resolveBrowserRefresherHostInputs(...args),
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
      throw signal.reason instanceof Error
        ? signal.reason
        : new PersonaAuthError('AUTH_FAILED', 'Authentication request aborted.')
    }
    const baseSignal = signal ?? new AbortController().signal
    const ksBound = this.killSwitch.bindSignal(baseSignal, tenantId ?? null)
    try {
      warnIfEnvProxyEnabled()
      if (this.fetchImpl) {
        return await fetchWithInjectedTransport(
          this.fetchImpl,
          url,
          init,
          timeoutMs,
          ksBound.signal,
        )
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
        if (this.killSwitch.isActive(tenantId ?? null))
          this.killSwitch.assertAllowed(tenantId ?? null)
        if (err instanceof EgressDeniedError) {
          throw new PersonaAuthError('AUTH_FAILED', err.message)
        }
        throw err
      }
    } finally {
      ksBound.release()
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
    const originAllowed =
      isOriginInScope(parsed.origin, allowlist) ||
      isExactAllowlistedOrigin(parsed.origin, allowlist)
    if (!originAllowed) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `${label} host ${parsed.hostname} is outside the persona origin allowlist.`,
      )
    }
    const loopback = isLoopbackLiteral(parsed.hostname)
    if (parsed.protocol === 'http:' && !loopback) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `${label} must use HTTPS; credentials are never sent over plaintext HTTP.`,
      )
    }
    const exactAllowlisted = isExactAllowlistedOrigin(parsed.origin, allowlist)
    if (loopback && !exactAllowlisted) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `${label} points at loopback without an explicit allowlist entry.`,
      )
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
    if (
      options.requireResolution === false ||
      (this.fetchImplInjected && !this.resolveHostInjected)
    ) {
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
        throw new PersonaAuthError(
          'AUTH_FAILED',
          `${label} host ${parsed.hostname} resolves to a private, loopback, or metadata address.`,
        )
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
      try {
        return normalizeHostname(new URL(entry).hostname) === host
      } catch {
        return false
      }
    })
    const kinds = addresses.map(address => classifyAddress(address))
    const safe =
      addresses.length > 0 &&
      kinds.every(kind => kind === 'public' || (kind === 'loopback' && exactAllowlisted))
    this.hostSafety.set(host, { at: Date.now(), addresses, safe })
    return { safe, addresses }
  }

  /** Shared per-run/persona session clones. Seeded by startRunRefreshers()/registerSession(). */
  get sessions(): PersonaSessionPool {
    return this.sessionPool
  }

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
  async requestReauth(
    handle: string,
    observedGeneration?: number,
    runId?: string,
    signal?: AbortSignal,
  ): Promise<boolean> {
    return reauthSucceeded(
      await this.requestReauthOutcome(handle, observedGeneration, runId, signal),
    )
  }

  /**
   * Invoked on a persona-bound expiry (401, session-expired 403, login redirect, GraphQL/tRPC UNAUTHENTICATED, SPA
   * login shell). Returns a typed {@link ReauthOutcome}: refresh failures, kill-switch trips, pacing, and handler
   * throws stay distinguishable instead of erasing into `false`. Pool-backed personas coordinate via generation
   * dedup + per-entry pacing/circuit breaker and are always gated by `killSwitch`.
   */
  async requestReauthOutcome(
    handle: string,
    observedGeneration?: number,
    runId?: string,
    signal?: AbortSignal,
  ): Promise<ReauthOutcome> {
    if (signal?.aborted) return { kind: 'skipped', reason: 'aborted' }
    const normalizedRunId = normalizePoolRunId(runId)
    if (this.sessionPool.has(handle, runId)) {
      if (this.killSwitch.isActive(this.sessionPool.tenantId(handle, runId)))
        return { kind: 'skipped', reason: 'kill_switch' }
      const runSignal = normalizedRunId
        ? this.runControllers.get(normalizedRunId)?.controller.signal
        : undefined
      const effectiveSignal =
        signal && runSignal ? AbortSignal.any([signal, runSignal]) : (signal ?? runSignal)
      if (effectiveSignal?.aborted) return { kind: 'skipped', reason: 'aborted' }
      try {
        return poolRefreshToReauthOutcome(
          await this.sessionPool.refresh(handle, observedGeneration, runId, {
            signal: effectiveSignal,
          }),
        )
      } catch (err) {
        return {
          kind: 'failed',
          reason: err instanceof KillSwitchTrippedError ? 'kill_switch_tripped' : 'refresh_failed',
          errorClass: reauthErrorClass(err),
        }
      }
    }
    const entry = normalizedRunId
      ? this.reauthHandlers.get(personaPoolKey(handle, normalizedRunId))
      : this.reauthHandlers.get(handle)
    if (!entry) return { kind: 'skipped', reason: 'no_handler' }
    if (this.killSwitch.isActive(entry.tenantId ?? null))
      return { kind: 'skipped', reason: 'kill_switch' }
    if (entry.inFlight) return entry.inFlight
    const now = Date.now()
    if (now - entry.lastAt < this.reauthMinIntervalMs) return { kind: 'skipped', reason: 'paced' }
    entry.lastAt = now
    const run = (async (): Promise<ReauthOutcome> => {
      try {
        await entry.fn()
        return { kind: 'refreshed' }
      } catch (err) {
        return {
          kind: 'failed',
          reason: err instanceof KillSwitchTrippedError ? 'kill_switch_tripped' : 'handler_threw',
          errorClass: reauthErrorClass(err),
        }
      } finally {
        entry.inFlight = undefined
      }
    })()
    entry.inFlight = run
    return run
  }

  private finishSession(
    sessionPath: string | undefined,
    session: MintedPersonaSession,
    persist: boolean,
  ): MintedPersonaSession {
    if (persist && sessionPath) writePersonaSessionFile(sessionPath, session)
    return session
  }

  /** Mint a fresh, isolated persona session without persisting or rotating `sessionPool`; returns `null` for non-login static personas. */
  async mintIsolatedPersonaSession(
    personaHandle: string,
    runId?: string,
    options: {
      storage?: Store
      projectId?: string
      personaId?: string
      origin?: string
      signal?: AbortSignal
    } = {},
  ): Promise<IsolatedPersonaSession | null> {
    const runKey = normalizePoolRunId(runId)
    const entry = runKey ? this.runControllers.get(runKey) : undefined
    const target = resolveIsolatedPersonaTarget(
      personaHandle,
      runKey,
      entry?.personas?.get(personaHandle),
      options,
    )
    if (!target) return null
    const persona = [
      ...resolveRunPersonas(target.storage, target.projectId, [target.personaId]).values(),
    ][0]
    if (!persona || persona.authKind !== 'login' || !persona.secretPath || !persona.loginConfig)
      return null
    const runSignal = entry?.controller.signal
    const effectiveSignal =
      options.signal && runSignal
        ? AbortSignal.any([options.signal, runSignal])
        : (options.signal ?? runSignal)
    if (effectiveSignal?.aborted) return null
    const authRes = await this.authenticatePersona(
      target.storage,
      target.projectId,
      target.personaId,
      effectiveSignal,
      runKey,
      { persist: false },
    )
    if (!authRes.session) return null
    const origin =
      options.origin && persona.originAllowlist.includes(options.origin)
        ? options.origin
        : persona.originAllowlist[0]
    return origin
      ? mintedSessionToIsolatedResult(
          authRes.session,
          persona.originAllowlist,
          origin,
          persona.headerName,
        )
      : null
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
        const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80
        if (Number.isInteger(port) && port >= 1 && port <= 65_535) allowedPorts.add(port)
      } catch {
        // Ignore malformed entries.
      }
    }
    return await this.egress.createLoopbackProxy({
      allowLocalLab: false,
      allowHttp: false,
      ...(allowedLoopbackHosts.size > 0
        ? { allowedLoopbackOnlyHosts: [...allowedLoopbackHosts] }
        : {}),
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
          return {
            allowed: false,
            reason: `Form-login proxy denied non-allowlisted HTTP origin "${origin}".`,
          }
        }
        const isReadOnly = method === 'GET' || method === 'HEAD'
        if (exactAllowed || (isReadOnly && isOriginInScope(origin, scopeForSubresources)))
          return true
        return {
          allowed: false,
          reason: `Form-login proxy denied out-of-scope origin "${origin}".`,
        }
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

  async startRunRefreshers(
    storage: Store,
    runId: string,
    projectId: string,
    approvedPersonaIds: readonly string[],
    signal?: AbortSignal,
  ): Promise<AuthenticateResult[]> {
    return await startPersonaRunRefreshers(
      this.refresherHost,
      storage,
      runId,
      projectId,
      approvedPersonaIds,
      signal,
    )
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
    const allRunIds = new Set<string>([...this.runTimers.keys(), ...this.runControllers.keys()])
    for (const runId of allRunIds) {
      this.stopRunRefreshers(runId)
    }
    this.runTimers.clear()
    this.runControllers.clear()
    this.reauthHandlers.clear()
  }

  /** Adapter-resolving persona login (facade-owned; dispatched through the `AuthAdapterRegistry`). */
  abstract authenticatePersona(
    storage: Store,
    projectId: string,
    personaId: string,
    signal?: AbortSignal,
    runId?: string,
    options?: { persist?: boolean },
  ): Promise<AuthenticateResult>

  protected abstract inspectTargetOrigin(
    ...args: Parameters<PersonaAuthStrategyDeps['inspectTargetOrigin']>
  ): ReturnType<PersonaAuthStrategyDeps['inspectTargetOrigin']>

  protected abstract resolveBrowserRefresherHostInputs(
    ...args: Parameters<PersonaAuthStrategyDeps['resolveBrowserRefresherHostInputs']>
  ): ReturnType<PersonaAuthStrategyDeps['resolveBrowserRefresherHostInputs']>
}

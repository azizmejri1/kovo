/**
 * Pooled visits for {@link ScopedBrowser} (split from `scoped-browser.ts`): one pooled Chromium and one leased
 * BrowserContext per `(runId, persona, origin)`, each with its own per-context Proxy-Authorization credential and
 * isolated policy on the shared loopback proxy. The facade-owned pool proxy, session-bundle resolution and pinned
 * helpers are reached through the abstract members below.
 */
import type { Grant } from '../transport/broker.ts'
import type { EgressLoopbackProxy, LoopbackProxyContextBinding } from '../egress/gateway.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { seededPoolKey } from './session-seed.ts'
import { installWireTap } from './wire-tap.ts'
import type { WireTapBrokerScope } from './wire-tap.ts'
import {
  installWebSocketGuard,
  isBrowserConnectPortAllowed,
  postMessageInstrumentationScript,
} from './scoped-browser-launch-guards.ts'
import { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import {
  classifyBrowserHttpRequest,
  collectBundleSecrets,
  effectiveHarvestMode,
  resolveBundleAllowedOrigins,
  validateSafeSelector,
  wireTapDeps,
} from './scoped-browser-request-policy.ts'
import { isBrowserConnected, ScopedBrowserPool } from './scoped-browser-pool.ts'
import type { PooledRuntime, PooledVisitState } from './scoped-browser-pool.ts'
import {
  attachWebSocketCapture,
  hydrateContextSession,
  recordPooledRequest,
  waitForBrowserSettle,
} from './scoped-browser-context-capture.ts'
import { traverseInteractive } from './scoped-browser-interactive.ts'
import {
  assemblePooledVisitResult,
  capturePooledSnapshot,
} from './scoped-browser-probe-snapshot.ts'
import {
  assertBrowserTierEnabled,
  boundedVisitActions,
  resolveVisitTimeoutMs,
  validateVisitActions,
  validateVisitTarget,
} from './scoped-browser-visit-validation.ts'
import { scopedContextOptions } from './scoped-browser-isolated-visit.ts'
import type { ScopedBrowserVisitHelpers } from './scoped-browser-isolated-visit.ts'
import type {
  BrowserCapturedFrame,
  BrowserHarvestMode,
  BrowserInteractiveTraversalSummary,
  BrowserJsChunk,
  BrowserSessionBundle,
  BrowserVisitRequest,
  BrowserVisitResult,
  PlaywrightBrowserLike,
  PlaywrightContext,
  PlaywrightPage,
} from './scoped-browser-types.ts'

/** Per-visit harvest wiring (side table: keeps `PooledVisitState` untouched). */
interface VisitHarvestSite {
  readonly harvestMode: BrowserHarvestMode
  readonly onCapturedFrame?: (frame: BrowserCapturedFrame) => void
  readonly onJsChunk?: (chunk: BrowserJsChunk) => void
  readonly frameBudget: { chars: number }
}
const visitHarvestSites = new WeakMap<PooledVisitState, VisitHarvestSite>()

/** Per-runtime (`runId`, persona, origin) benign form-submit ledger: one submit per form fingerprint. */
interface RuntimeFormLedger {
  readonly fingerprints: Set<string>
  submits: number
}
const runtimeFormLedgers = new WeakMap<PooledRuntime, RuntimeFormLedger>()
// kovo-cap: physical:HARVEST_FORM_SUBMIT_GUARD — benign form submits per pooled (run, persona, origin) context.
const formSubmitsPerOrigin = 12
// kovo-cap: physical:HARVEST_FORM_SUBMIT_GUARD — default / hard ceiling of benign submits in one traversal.
const formSubmitsPerTraversalDefault = 3
const formSubmitsPerTraversalCeiling = 6

/**
 * C5 + H-8: Dedicated per-context Proxy-Authorization credential + policy scoped strictly to THIS runtime, with
 * allowlisted-origin HttpOnly cookie / Authorization wire placeholder swap.
 */
function registerPooledContextPolicy(
  poolProxy: EgressLoopbackProxy,
  runtime: PooledRuntime,
  proxyResolveHost: ((hostname: string) => Promise<string[]>) | undefined,
): LoopbackProxyContextBinding {
  return poolProxy.registerContextPolicy({
    allowLocalLab: () => Boolean(runtime.active && runtime.activeAllowLocalLab),
    scopePolicy: () => runtime.activeGrant?.scopePolicy,
    allowConnectPort: (port, hostname) => {
      if (!runtime.active || !runtime.activeGrant) return false
      return isBrowserConnectPortAllowed({
        port,
        hostname,
        grant: runtime.activeGrant,
        allowLocalLab: runtime.activeAllowLocalLab,
        assetScope: runtime.active.assetScope,
      })
    },
    allowOrigin: (origin, method, url) => {
      if (!runtime.active || !runtime.activeGrant) {
        return {
          allowed: false,
          reason: 'Browser proxy denied request without an active visit grant.',
        }
      }
      const harvestMode = visitHarvestSites.get(runtime.active)?.harvestMode
      const decision = classifyBrowserHttpRequest({
        method: method === 'CONNECT' ? 'GET' : method,
        url: url.href,
        tier: runtime.active.tier,
        canRead: o => runtime.activeGrant!.canRead(o),
        allowLocalLab: runtime.activeAllowLocalLab,
        assetScope: runtime.active.assetScope,
        scopePolicy: runtime.activeGrant.scopePolicy,
        ...(harvestMode ? { harvestMode } : {}),
      })
      if (decision.allowed) return true
      if (method === 'CONNECT' && runtime.activeAllowLocalLab && url.protocol === 'https:') {
        const httpDecision = classifyBrowserHttpRequest({
          method: 'GET',
          url: url.href.replace(/^https:/i, 'http:'),
          tier: runtime.active.tier,
          canRead: o => runtime.activeGrant!.canRead(o),
          allowLocalLab: runtime.activeAllowLocalLab,
          assetScope: runtime.active.assetScope,
          scopePolicy: runtime.activeGrant.scopePolicy,
        })
        if (httpDecision.allowed) return true
      }
      return {
        allowed: false,
        reason: decision.reason ?? `Browser proxy denied out-of-scope origin "${origin}".`,
      }
    },
    transformRequestHeaders: (url, headers) =>
      runtime.wireVault.substituteWireHeaders(url, headers, origin =>
        Boolean(runtime.active && runtime.activeGrant?.canRead(origin)),
      ),
    ...(proxyResolveHost ? { resolveHost: proxyResolveHost } : {}),
    onDenied: event => {
      if (!runtime.active || !runtime.activeGrant) return
      if (event.origin) runtime.active.blockedOrigins.add(event.origin)
      try {
        runtime.activeGrant.audit('denied', event.origin || event.url)
      } catch {
        /* ignore */
      }
    },
  })
}

export abstract class ScopedBrowserPooledVisits extends ScopedBrowserPool {
  /** Shared pooled loopback proxy (owned by the facade: the `EgressGateway.createLoopbackProxy` call site). */
  protected abstract ensurePoolProxy(): Promise<EgressLoopbackProxy>
  protected abstract resolveBundle(
    req: BrowserVisitRequest,
    grant: Grant,
    origin: string,
  ): Promise<BrowserSessionBundle | null>
  /** Facade-pinned helpers (destructive-payload screen, secrets, C-8 attestation, WebRTC guard). */
  protected abstract get visitHelpers(): ScopedBrowserVisitHelpers

  /** Init scripts, guards, WireTap, the pooled page and its attestation binding / console / WebSocket capture. */
  private async instrumentPooledContext(
    context: PlaywrightContext,
    runtime: PooledRuntime,
    storageSeed: string | null,
  ): Promise<void> {
    await context.addInitScript(postMessageInstrumentationScript)
    await context.addInitScript(this.visitHelpers.webRtcGuardScript)
    await installWebSocketGuard(context, {
      canRead: origin => Boolean(runtime.activeGrant?.canRead(origin)),
      allowLocalLab: () => runtime.activeAllowLocalLab,
      scopePolicy: () => runtime.activeGrant?.scopePolicy,
      allowedPorts: () => runtime.activeGrant?.allowedPorts,
      allowConnectPort: (port, hostname) => {
        if (!runtime.activeGrant) return false
        return isBrowserConnectPortAllowed({
          port,
          hostname,
          grant: runtime.activeGrant,
          allowLocalLab: runtime.activeAllowLocalLab,
          assetScope: runtime.active?.assetScope,
        })
      },
      audit: (decision, origin) => {
        runtime.activeGrant?.audit(decision, origin)
      },
    })
    if (storageSeed) await context.addInitScript(storageSeed)

    await installWireTap(context, wireTapDeps, () => {
      const state = runtime.active,
        grant = runtime.activeGrant
      if (!state || !grant) return null
      const harvest = visitHarvestSites.get(state)
      return {
        broker: this.broker,
        grant,
        tier: state.tier,
        allowLocalLab: runtime.activeAllowLocalLab,
        assetScope: state.assetScope,
        pageOrigin: state.origin,
        persona: state.persona,
        validatedFetch: state.validatedFetch,
        brokerScope: {
          session: state.session,
          sessionGroupRole: state.sessionGroupRole as WireTapBrokerScope['sessionGroupRole'],
          csrfBind: state.csrfBind,
          runId: state.runId,
          assignmentId: state.assignmentId,
          traceId: state.traceId,
          ...(harvest?.harvestMode === 'safe_interactive'
            ? { jarIsolation: 'run_scoped' as const }
            : {}),
        },
        secrets: state.secrets,
        timeoutMs: 20_000,
        signal: state.signal ?? AbortSignal.timeout(25_000),
        xhrBodyBudget: state.xhrBodyBudget,
        readOnlyPrivileged: state.readOnlyPrivileged,
        ...(harvest
          ? {
              harvestMode: harvest.harvestMode,
              frameBudget: harvest.frameBudget,
              ...(harvest.onCapturedFrame ? { onCapturedFrame: harvest.onCapturedFrame } : {}),
              ...(harvest.onJsChunk ? { onJsChunk: harvest.onJsChunk } : {}),
            }
          : {}),
        onDenied: origin => {
          state.blockedOrigins.add(origin)
        },
        onRecord: (rec, ev) => recordPooledRequest(state, rec, ev),
      }
    })

    runtime.page = await context.newPage()
    this.poolStats.pagesCreated += 1
    // C-8: Register isolated-world host binding once per pooled page delegating to the active per-visit attestor.
    if (typeof runtime.page.exposeBinding === 'function') {
      await runtime.page.exposeBinding(
        this.visitHelpers.executionAttestationBinding,
        (source, rawNonce, rawSink) => {
          const attestor = runtime.activeAttestor
          if (!attestor) return { attested: false }
          return attestor.handleBindingCall(source, rawNonce, rawSink)
        },
      )
    }
    runtime.page.on('console', msg => {
      const state = runtime.active
      if (!state || state.consoleMessages.length >= 50) return
      const type = msg.type()
      if (type !== 'error' && type !== 'warning') return
      state.consoleMessages.push({ type, text: redact(msg.text(), state.secrets).slice(0, 500) })
    })
    runtime.page.on('pageerror', err => {
      const state = runtime.active
      if (!state || state.consoleMessages.length >= 50) return
      state.consoleMessages.push({
        type: 'error',
        text: redact(err.message || String(err), state.secrets).slice(0, 500),
      })
    })
    if (this.options.captureWebSockets !== false) {
      runtime.cdp = await attachWebSocketCapture(context, runtime.page, runtime.sockets, [])
    }
  }

  protected async ensurePooledContext(
    browser: PlaywrightBrowserLike,
    req: BrowserVisitRequest,
    initialOrigin: string,
    bundle: BrowserSessionBundle | null,
    signal?: AbortSignal,
  ): Promise<PooledRuntime> {
    // H9: `initialOrigin` in the key keeps cookies/initScripts/storage per origin; the seed fingerprint retires pre-refresh tokens.
    const { key, storageSeed } = seededPoolKey(
      `${req.runId ?? 'default'}::${req.persona ? `persona:${req.persona}` : 'anonymous'}::${initialOrigin}`,
      bundle,
      initialOrigin,
    )
    const existing = this.pooled.get(key)
    if (existing && !existing.closed && !existing.closeOnRelease) {
      existing.lastUsed = Date.now()
      return existing
    }
    // H-24: Dedupe concurrent first-use creation with a promise map so no BrowserContext is orphaned.
    const pending = this.pooledPending.get(key)
    if (pending) {
      const created = await pending
      if (!created.closed && !created.closeOnRelease) return created
    }

    const createPromise = (async (): Promise<PooledRuntime> => {
      await this.reservePoolCreationSlot(signal)
      let slotReserved = true
      try {
        const activeBrowser = isBrowserConnected(browser) ? browser : await this.ensurePoolBrowser()
        const poolProxy = await this.ensurePoolProxy()
        const wireVault = new BrowserWirePlaceholderVault()
        const runtime: PooledRuntime = {
          key,
          runId: req.runId,
          origin: initialOrigin,
          context: undefined as unknown as PlaywrightContext,
          page: undefined as unknown as PlaywrightPage,
          proxyBinding: undefined as unknown as LoopbackProxyContextBinding,
          wireVault,
          sockets: new Map(),
          cdp: null,
          active: null,
          activeGrant: null,
          activeAllowLocalLab: false,
          activeAttestor: null,
          activeLeases: 0,
          leaseOwner: null,
          leaseQueue: [],
          closeOnRelease: false,
          closed: false,
          lastUsed: Date.now(),
        }

        const proxyBinding = registerPooledContextPolicy(
          poolProxy,
          runtime,
          this.options.proxyResolveHost,
        )
        runtime.proxyBinding = proxyBinding

        let context: PlaywrightContext
        try {
          context = await activeBrowser.newContext(
            scopedContextOptions(proxyBinding.proxyConfig, 'Kovo/6 pooled scoped inspector'),
          )
        } catch (err) {
          proxyBinding.unregister()
          wireVault.clear()
          throw err
        }
        runtime.context = context
        this.poolStats.contextsCreated += 1

        await this.instrumentPooledContext(context, runtime, storageSeed)
        this.pooled.set(key, runtime)
        this.retireStaleSeedRuntimes(key)
        slotReserved = false
        this.pooledCreating = Math.max(0, this.pooledCreating - 1)
        return runtime
      } finally {
        if (slotReserved) {
          this.pooledCreating = Math.max(0, this.pooledCreating - 1)
          this.notifyPoolSlotWaiters()
        }
      }
    })()

    this.pooledPending.set(key, createPromise)
    try {
      return await createPromise
    } finally {
      if (this.pooledPending.get(key) === createPromise) {
        this.pooledPending.delete(key)
      }
    }
  }

  /** Navigate the leased pooled page, settle, and run the optional non-destructive interactive traversal. */
  private async navigatePooledVisit(
    runtime: PooledRuntime,
    req: BrowserVisitRequest,
    state: PooledVisitState,
    timing: { started: number; timeoutMs: number; secrets: NamedSecret[] },
  ): Promise<{
    navResponse: { status(): number } | null
    interactiveTraversal: BrowserInteractiveTraversalSummary | undefined
  }> {
    const { started, timeoutMs, secrets } = timing
    let navResponse: { status(): number } | null
    try {
      navResponse = await runtime.page.goto(state.targetHref, {
        waitUntil: 'domcontentloaded',
        timeout: Math.max(2_000, timeoutMs - (Date.now() - started)),
      })
    } catch (navErr) {
      if (state.primaryNavigationError instanceof Error) {
        throw state.primaryNavigationError
      }
      throw navErr
    }
    if (state.primaryNavigationError && state.exchanges.length === 0) {
      throw state.primaryNavigationError
    }
    if (req.waitForNetworkIdle !== false) {
      await waitForBrowserSettle(
        runtime.page,
        Math.max(500, timeoutMs - (Date.now() - started) - 250),
      )
    } else if ((req.waitAfterLoadMs ?? 0) > 0) {
      await runtime.page.waitForTimeout(Math.min(req.waitAfterLoadMs ?? 0, 5_000))
    }
    let interactiveTraversal: BrowserInteractiveTraversalSummary | undefined
    const traversal = req.interactiveTraversal
    if (traversal) {
      const harvestMode = effectiveHarvestMode(req.harvestMode, state.tier)
      // `safe_interactive` lifts read-only unless the caller pinned `readOnlyMode: true` explicitly.
      const readOnlyMode =
        req.readOnlyMode === true || (harvestMode === 'read_only' && req.readOnlyMode !== false)
      const maxClicks =
        typeof traversal === 'object' ? Math.max(1, Math.min(traversal.maxClicks ?? 6, 12)) : 6
      const ledger = runtimeFormLedgers.get(runtime) ?? {
        fingerprints: new Set<string>(),
        submits: 0,
      }
      runtimeFormLedgers.set(runtime, ledger)
      const requestedSubmits = typeof traversal === 'object' ? traversal.maxFormSubmits : undefined
      const maxFormSubmits = Math.max(
        0,
        Math.min(
          requestedSubmits ?? formSubmitsPerTraversalDefault,
          formSubmitsPerTraversalCeiling,
          formSubmitsPerOrigin - ledger.submits,
        ),
      )
      interactiveTraversal = await traverseInteractive(runtime.page, {
        maxClicks,
        readOnlyMode,
        timeoutMs: Math.max(1_000, timeoutMs - (Date.now() - started)),
        secrets,
        harvestMode,
        maxFormSubmits,
        submittedFormFingerprints: ledger.fingerprints,
      })
      ledger.submits += interactiveTraversal.formsSubmitted ?? 0
      await waitForBrowserSettle(
        runtime.page,
        Math.max(500, timeoutMs - (Date.now() - started) - 250),
      )
    }
    return { navResponse, interactiveTraversal }
  }

  /** Acquire the pooled runtime + exclusive per-runtime lease (retrying once if it closed mid-wait). */
  private async leasePooledRuntime(
    browser: PlaywrightBrowserLike,
    req: BrowserVisitRequest,
    initialOrigin: string,
    bundle: BrowserSessionBundle | null,
    deadline: AbortSignal,
  ): Promise<{ runtime: PooledRuntime; leaseOwner: symbol }> {
    // Acquire pooled runtime + exclusive per-runtime lease (retrying once if an idle entry closed mid-wait
    // or the underlying Chromium disconnected and relaunched).
    let runtime = await this.ensurePooledContext(browser, req, initialOrigin, bundle, deadline)
    let leaseOwner: symbol
    try {
      leaseOwner = await this.acquireRuntimeLease(runtime, deadline)
    } catch (err) {
      if (runtime.closed && !deadline.aborted) {
        const freshBrowser = await this.ensurePoolBrowser()
        runtime = await this.ensurePooledContext(freshBrowser, req, initialOrigin, bundle, deadline)
        leaseOwner = await this.acquireRuntimeLease(runtime, deadline)
      } else {
        throw err
      }
    }
    return { runtime, leaseOwner }
  }

  /**
   * Visit a sequence of pages through one pooled Chromium and one BrowserContext per `(runId, persona, origin)`.
   * Contexts are leased per-visit with serialization protection, never evicting active contexts from
   * concurrent runs. Call `releaseRun(runId)` on run disposal to cleanly close that run's contexts.
   */
  async visitPages(
    requests: readonly BrowserVisitRequest[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult[]> {
    const tier = assertBrowserTierEnabled(grant)
    if (!Array.isArray(requests) || requests.length === 0) return []
    const results: BrowserVisitResult[] = []
    const allowLocalLab = grantAllowsLocalLab(grant)
    const helpers = this.visitHelpers

    for (const req of requests) {
      signal.throwIfAborted()
      const browser = await this.ensurePoolBrowser()
      const { initialOrigin, targetUrl } = validateVisitTarget(
        req,
        grant,
        helpers.hasDestructiveInput,
      )
      if (req.selector !== undefined) validateSafeSelector(req.selector, initialOrigin, grant)
      validateVisitActions(
        boundedVisitActions(req.actions),
        initialOrigin,
        grant,
        helpers.hasDestructiveInput,
      )

      const started = Date.now()
      const timeoutMs = resolveVisitTimeoutMs(req)
      const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
      const secrets = [...helpers.collectSecrets(req, grant), ...this.broker.getRegisteredSecrets()]
      const bundle = await this.resolveBundle(req, grant, initialOrigin)
      secrets.push(...collectBundleSecrets(bundle))
      const allowedOrigins = resolveBundleAllowedOrigins(grant, req.persona, initialOrigin)

      const { runtime, leaseOwner } = await this.leasePooledRuntime(
        browser,
        req,
        initialOrigin,
        bundle,
        deadline,
      )

      const attestor = helpers.createHostExecutionAttestor({
        nonce: req.attestationNonce,
        expectedOrigin: initialOrigin,
      })

      const state: PooledVisitState = {
        origin: initialOrigin,
        targetHref: targetUrl.href,
        ...(req.persona ? { persona: req.persona } : {}),
        ...(req.session ? { session: req.session } : {}),
        ...(req.sessionGroupRole ? { sessionGroupRole: req.sessionGroupRole } : {}),
        ...(req.csrfBind ? { csrfBind: req.csrfBind } : {}),
        ...(req.runId ? { runId: req.runId } : {}),
        ...(req.assignmentId ? { assignmentId: req.assignmentId } : {}),
        ...(req.traceId ? { traceId: req.traceId } : {}),
        tier,
        secrets,
        assetScope: this.assetScopeFor(req) ?? {},
        validatedFetch: null,
        exchanges: [],
        exchangeIds: [],
        xhrRequests: [],
        allRequests: [],
        xhrBodyBudget: { chars: 0 },
        blockedOrigins: new Set(),
        consoleMessages: [],
        primaryNavigationError: null,
        readOnlyPrivileged:
          tier <= 1 && req.readOnlyMode !== false ? { primaryHref: targetUrl.href } : null,
        ...(req.onExchange ? { onExchange: req.onExchange } : {}),
        signal: deadline,
      }
      visitHarvestSites.set(state, {
        harvestMode: effectiveHarvestMode(req.harvestMode, tier),
        frameBudget: { chars: 0 },
        ...(req.onCapturedFrame ? { onCapturedFrame: req.onCapturedFrame } : {}),
        ...(req.onJsChunk ? { onJsChunk: req.onJsChunk } : {}),
      })

      try {
        await hydrateContextSession(
          runtime.context,
          bundle,
          initialOrigin,
          runtime.wireVault,
          allowedOrigins,
        )
        runtime.active = state
        runtime.activeGrant = grant
        runtime.activeAllowLocalLab = allowLocalLab
        runtime.activeAttestor = attestor
        runtime.lastUsed = Date.now()
        runtime.sockets.clear()

        const { navResponse, interactiveTraversal } = await this.navigatePooledVisit(
          runtime,
          req,
          state,
          { started, timeoutMs, secrets },
        )
        const snapshot = await capturePooledSnapshot(runtime.page)

        results.push(
          await assemblePooledVisitResult({
            page: runtime.page,
            snapshot,
            runtimeSecrets: [...secrets, ...this.broker.getRegisteredSecrets()],
            state,
            sockets: runtime.sockets,
            initialOrigin,
            targetHref: targetUrl.href,
            navResponse,
            interactiveTraversal,
            canaryToken: req.canaryToken ?? null,
            attestation: () => attestor.snapshot(),
            verifyTraceSinks: helpers.buildVerifiedTraceSinks,
            startedAt: started,
          }),
        )
      } finally {
        await this.releaseRuntimeLease(runtime, leaseOwner)
      }
    }
    return results
  }
}

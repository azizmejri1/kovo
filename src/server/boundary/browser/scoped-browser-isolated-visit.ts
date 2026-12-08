/**
 * One-shot isolated {@link ScopedBrowser.visitPage} (split from `scoped-browser.ts`): a dedicated Chromium + context
 * behind a per-visit loopback proxy, 100% WireTap/RequestBroker-routed, torn down on completion or abort. The
 * facade-owned pinned helpers (destructive-payload screen, secret collection, C-8 attestation, WebRTC guard) and the
 * loopback-proxy factory reach this module through {@link IsolatedBrowserHost}.
 */
import { BrokerDenied } from '../transport/broker.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../transport/broker.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { seedStorageInitScript } from './session-seed.ts'
import { installWireTap, isXhrRecord } from './wire-tap.ts'
import {
  buildDomSinkHookScript,
  installWebSocketGuard,
  isBrowserConnectPortAllowed,
  launchChromium,
  postMessageInstrumentationScript,
} from './scoped-browser-launch-guards.ts'
import { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import {
  collectBundleSecrets,
  resolveBundleAllowedOrigins,
  validateSafeSelector,
  wireTapDeps,
} from './scoped-browser-request-policy.ts'
import { hydrateContextSession } from './scoped-browser-context-capture.ts'
import { normalizeSeedBundle } from './scoped-browser-session-bundle.ts'
import { runInteractiveActions } from './scoped-browser-interactive.ts'
import { assembleProbeVisitResult, captureProbeSnapshot } from './scoped-browser-probe-snapshot.ts'
import type { VerifiedTraceSinkBuilder } from './scoped-browser-probe-snapshot.ts'
import {
  assertBrowserTierEnabled,
  boundedVisitActions,
  resolveVisitTimeoutMs,
  validateSameSiteFetch,
  validateVisitActions,
  validateVisitTarget,
} from './scoped-browser-visit-validation.ts'
import type { DestructiveInputCheck } from './scoped-browser-visit-validation.ts'
import type {
  AssetOriginScope,
  BrowserVisitRequest,
  BrowserVisitResult,
  BrowserXhrRecord,
  HostExecutionAttestor,
  PlaywrightContext,
  PlaywrightPage,
  ScopedBrowserOptions,
} from './scoped-browser-types.ts'

/** Per-visit loopback proxy policy inputs (`ScopedBrowser.createVisitLoopbackProxy`). */
export interface VisitLoopbackProxyParams {
  grant: Grant
  tier: number
  allowLocalLab: boolean
  assetScope?: AssetOriginScope | undefined
  wireVault?: BrowserWirePlaceholderVault
  getBlockedOrigins: () => Set<string>
}

/** Helpers that stay physically in the `scoped-browser.ts` facade (path-pinned) and are handed to the sub-modules. */
export interface ScopedBrowserVisitHelpers {
  hasDestructiveInput: DestructiveInputCheck
  collectSecrets(req: BrowserVisitRequest, grant: Grant): NamedSecret[]
  createHostExecutionAttestor(options: {
    nonce?: string | undefined
    expectedOrigin?: string | null
  }): HostExecutionAttestor
  buildVerifiedTraceSinks: VerifiedTraceSinkBuilder
  readonly webRtcGuardScript: string
  /** `KOVO_EXECUTION_ATTESTATION_BINDING`: the host `exposeBinding` name for C-8 attestation callbacks. */
  readonly executionAttestationBinding: string
}

/** The `ScopedBrowser` capabilities an isolated visit / session needs. */
export interface IsolatedBrowserHost {
  readonly broker: RequestBroker
  readonly options: ScopedBrowserOptions
  readonly helpers: ScopedBrowserVisitHelpers
  assetScopeFor(req: Pick<BrowserVisitRequest, 'assetOrigins'>): AssetOriginScope | undefined
  createVisitLoopbackProxy(params: VisitLoopbackProxyParams): Promise<EgressLoopbackProxy>
}

/** Hardened BrowserContext options shared by every scoped context (pooled and isolated). */
export function scopedContextOptions(proxy: EgressLoopbackProxy['proxyConfig'], userAgent: string) {
  return {
    ignoreHTTPSErrors: false,
    javaScriptEnabled: true,
    bypassCSP: false,
    serviceWorkers: 'block' as const,
    proxy,
    userAgent,
  }
}

/** postMessage instrumentation, WebRTC guard and the scoped WebSocket guard for an isolated context. */
export async function installIsolatedContextGuards(
  context: PlaywrightContext,
  opts: {
    grant: Grant
    allowLocalLab: boolean
    assetScope: () => AssetOriginScope | undefined
    webRtcGuardScript: string
  },
): Promise<void> {
  const { grant, allowLocalLab } = opts
  await context.addInitScript(postMessageInstrumentationScript)
  await context.addInitScript(opts.webRtcGuardScript)
  await installWebSocketGuard(context, {
    canRead: origin => grant.canRead(origin),
    allowLocalLab,
    scopePolicy: grant.scopePolicy,
    allowedPorts: grant.allowedPorts,
    allowConnectPort: (port, hostname) =>
      isBrowserConnectPortAllowed({
        port,
        hostname,
        grant,
        allowLocalLab,
        assetScope: opts.assetScope(),
      }),
    audit: (decision, origin) => grant.audit(decision, origin),
  })
}

/** Capture page console errors/warnings and uncaught page errors (bounded, redacted). */
export function captureConsoleMessages(
  page: PlaywrightPage,
  messages: () => Array<{ type: 'error' | 'warning'; text: string }>,
  secrets: () => NamedSecret[],
): void {
  page.on('console', msg => {
    const type = msg.type()
    if ((type === 'error' || type === 'warning') && messages().length < 50) {
      messages().push({
        type,
        text: redact(msg.text(), secrets()).slice(0, 500),
      })
    }
  })
  page.on('pageerror', err => {
    if (messages().length < 50) {
      messages().push({
        type: 'error',
        text: redact(err.message || String(err), secrets()).slice(0, 500),
      })
    }
  })
}

/** Validate a one-shot visit before any Chromium launch; returns the normalized target. */
function validateIsolatedVisit(host: IsolatedBrowserHost, req: BrowserVisitRequest, grant: Grant) {
  const { hasDestructiveInput } = host.helpers
  const tier = assertBrowserTierEnabled(grant)
  const { initialOrigin, targetUrl } = validateVisitTarget(req, grant, hasDestructiveInput)

  if (req.selector !== undefined) {
    validateSafeSelector(req.selector, initialOrigin, grant)
  }
  if (
    req.postMessagePayload !== undefined &&
    hasDestructiveInput(JSON.stringify(req.postMessagePayload))
  ) {
    grant.audit('denied', initialOrigin)
    throw new BrokerDenied('Browser postMessage payload blocked by destructive-payload denylist.')
  }

  // Validate all interactive actions up-front
  const actions = boundedVisitActions(req.actions)
  validateVisitActions(actions, initialOrigin, grant, hasDestructiveInput)

  const validatedFetch = req.sameSiteFetch
    ? validateSameSiteFetch(req.sameSiteFetch, grant, hasDestructiveInput)
    : null
  return { tier, initialOrigin, targetUrl, actions, validatedFetch }
}

export async function runIsolatedVisit(
  host: IsolatedBrowserHost,
  req: BrowserVisitRequest,
  grant: Grant,
  signal: AbortSignal,
): Promise<BrowserVisitResult> {
  const { tier, initialOrigin, targetUrl, actions, validatedFetch } = validateIsolatedVisit(
    host,
    req,
    grant,
  )

  const started = Date.now()
  const timeoutMs = resolveVisitTimeoutMs(req)
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
  deadline.throwIfAborted()

  const secrets = [
    ...host.helpers.collectSecrets(req, grant),
    ...host.broker.getRegisteredSecrets(),
  ]
  const allowLocalLab = grantAllowsLocalLab(grant)
  const secondOrderStorage = host.options.storage ?? grant.storage ?? host.broker.getStorage()
  const exchanges: BrokerExchangeResult[] = []
  const exchangeIds: string[] = []
  const xhrRequests: BrowserXhrRecord[] = []
  const allRequests: BrowserXhrRecord[] = []
  const xhrBodyBudget = { chars: 0 }
  const blockedOrigins = new Set<string>()
  const consoleMessages: Array<{ type: 'error' | 'warning'; text: string }> = []
  const xhrWaiters: Array<(rec: BrowserXhrRecord) => void> = []

  const bundle = req.sessionBundle ? normalizeSeedBundle(req.sessionBundle) : null
  if (bundle) secrets.push(...collectBundleSecrets(bundle))
  const allowedOrigins = resolveBundleAllowedOrigins(grant, req.persona, initialOrigin)
  const wireVault = new BrowserWirePlaceholderVault()
  const attestor = host.helpers.createHostExecutionAttestor({
    nonce: req.attestationNonce,
    expectedOrigin: initialOrigin,
  })
  const loopbackProxy = await host.createVisitLoopbackProxy({
    grant,
    tier,
    allowLocalLab,
    assetScope: host.assetScopeFor(req),
    wireVault,
    getBlockedOrigins: () => blockedOrigins,
  })
  const browser = await (host.options.launchBrowser
    ? host.options.launchBrowser()
    : launchChromium())
  let context: PlaywrightContext | undefined
  let page: PlaywrightPage | undefined
  let closed = false

  const forceClose = async () => {
    if (closed) return
    closed = true
    wireVault.clear()
    await page?.close().catch(() => undefined)
    await context?.close().catch(() => undefined)
    await browser.close().catch(() => undefined)
    await loopbackProxy.close().catch(() => undefined)
  }

  const onAbort = () => {
    void forceClose()
  }
  deadline.addEventListener('abort', onAbort, { once: true })

  try {
    deadline.throwIfAborted()
    context = await browser.newContext(
      scopedContextOptions(loopbackProxy.proxyConfig, 'Kovo/3 scoped headless inspector'),
    )
    await installIsolatedContextGuards(context, {
      grant,
      allowLocalLab,
      assetScope: () => host.assetScopeFor(req),
      webRtcGuardScript: host.helpers.webRtcGuardScript,
    })
    const storageSeed = seedStorageInitScript(bundle, initialOrigin)
    if (storageSeed) await context.addInitScript(storageSeed)
    await hydrateContextSession(context, bundle, initialOrigin, wireVault, allowedOrigins)

    const shouldInstallSinkHook = Boolean(
      req.enableSinkHook ||
      req.checkKind === 'dom_xss' ||
      actions.some(a => a.type === 'dom_xss_sink_hook'),
    )
    if (shouldInstallSinkHook) {
      await context.addInitScript(buildDomSinkHookScript(req.canaryToken ?? null))
    }

    // 100% network interception: every document, script, stylesheet, iframe, XHR, fetch, image, and redirect
    // is routed strictly through RequestBroker or aborted with blockedbyclient. Zero direct network egress!
    await installWireTap(context, wireTapDeps, () => ({
      broker: host.broker,
      grant,
      tier,
      allowLocalLab,
      assetScope: host.assetScopeFor(req),
      pageOrigin: initialOrigin,
      persona: req.persona,
      validatedFetch,
      brokerScope: {
        session: req.session,
        sessionGroupRole: req.sessionGroupRole,
        csrfBind: req.csrfBind,
        runId: req.runId,
        assignmentId: req.assignmentId,
        traceId: req.traceId,
      },
      secrets,
      timeoutMs: Math.max(2_000, timeoutMs - (Date.now() - started)),
      signal: deadline,
      xhrBodyBudget,
      readOnlyPrivileged:
        tier <= 1 && req.readOnlyMode !== false ? { primaryHref: targetUrl.href } : null,
      onDenied: origin => {
        blockedOrigins.add(origin)
      },
      onRecord: (rec, ev) => {
        if (ev.exchange && !ev.assetHydration) {
          exchanges.push(ev.exchange)
          const recordedId = req.onExchange?.(ev.exchange)
          if (typeof recordedId === 'string' && recordedId) exchangeIds.push(recordedId)
        }
        if (allRequests.length < 150) allRequests.push(rec)
        if ((!ev.exchange || !ev.assetHydration) && isXhrRecord(rec)) {
          xhrRequests.push(rec)
          for (const notify of xhrWaiters) notify(rec)
        }
      },
    }))

    page = await context.newPage()
    // C-8: Register host-minted isolated callback binding on the page before navigation.
    await attestor.attachToPage(page)
    captureConsoleMessages(
      page,
      () => consoleMessages,
      () => secrets,
    )

    const navResponse = await page.goto(targetUrl.href, {
      waitUntil: 'domcontentloaded',
      timeout: Math.max(2_000, timeoutMs - (Date.now() - started)),
    })
    deadline.throwIfAborted()

    // Execute safe interactive actions (still 100% broker-proxied)
    const actionOutcome = await runInteractiveActions(page, actions, {
      deadline,
      budgetMs: timeoutMs,
      startedAt: started,
      xhrRequests,
      xhrWaiters,
      secrets,
      canaryToken: req.canaryToken ?? null,
    })

    const settleMs = Math.min(
      req.waitAfterLoadMs ?? 800,
      Math.max(100, timeoutMs - (Date.now() - started) - 1000),
    )
    if (settleMs > 0) {
      await page.waitForTimeout(settleMs)
    }
    deadline.throwIfAborted()

    const canaryToken = req.canaryToken ?? null
    const snapshot = await captureProbeSnapshot(page, {
      checkKind: req.checkKind,
      canaryToken,
      selector: req.selector ?? null,
      postMessageOrigin: req.postMessageOrigin ?? null,
      postMessagePayload: req.postMessagePayload,
      hasCustomPostMessage:
        req.postMessageOrigin !== undefined || req.postMessagePayload !== undefined,
      sameSiteFetch: validatedFetch,
    })

    return await assembleProbeVisitResult({
      page,
      snapshot,
      runtimeSecrets: [...secrets, ...host.broker.getRegisteredSecrets()],
      origin: initialOrigin,
      initialHref: targetUrl.href,
      endpoint: req.pathAndQuery,
      identity: { runId: req.runId, assignmentId: req.assignmentId, persona: req.persona },
      secondOrderStorage,
      canaryToken,
      status: () => (navResponse ? navResponse.status() : (exchanges[0]?.status ?? null)),
      takeAttestation: () => attestor.snapshot(),
      verifyTraceSinks: host.helpers.buildVerifiedTraceSinks,
      exchanges,
      exchangeIds,
      xhrRequests,
      allRequests,
      blockedOrigins,
      consoleMessages,
      actions: actionOutcome,
      startedAt: started,
    })
  } finally {
    deadline.removeEventListener('abort', onAbort)
    await forceClose()
  }
}

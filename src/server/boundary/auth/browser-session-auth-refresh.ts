/**
 * Generic headless `storageState` auto-refresh (split from `browser-session-auth.ts`; ZERO IdP-specific code).
 *
 * The unattended refresher fails closed without a host-derived ScopePolicy or the run-modification guard
 * inputs, then loads the persisted `storageState` into a fresh headless context and lets the app's own JS
 * SDK rotate its short-lived session material. Every egress hop is admitted by the facade-owned strict
 * browser-session guards passed in as {@link BrowserSessionRefreshHost} (scope/egress policy, loopback
 * proxy, context guards, Chromium launcher, and the hardened refresher context).
 */
import {
  buildSessionFromBrowserBundle,
  normalizeBrowserStorageBundle,
  normalizePlaywrightStorageState,
  writeBrowserSessionCredentialFile,
} from '../custody/vault.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type {
  createBrowserSessionProxy,
  resolveBrowserSessionEgressPolicy,
} from './browser-session-auth.ts'
import {
  buildBrowserSessionChromiumLaunchOptions,
  filterStorageStateForRefresh,
  isVerifyPathModifiedByRun,
  normalizeTargetOrigin,
} from './browser-session-auth-origins.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightBrowserLike,
  PlaywrightContextLike,
  PlaywrightPageLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
} from './browser-session-auth-types.ts'
import { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'
import {
  createTargetRequestObserver,
  mergeRefreshObservedHeaders,
} from './browser-session-headers.ts'
import {
  createOrderedRefreshTeardown,
  normalizeRefreshAbortError,
  throwIfRefreshAborted,
} from './refresh-abort.ts'
import {
  assertBrowserSessionLive,
  normalizeVerifyPath,
  wireTruthStorageBearer,
} from './session-liveness.ts'

/** Facade-owned strict egress/scope guards and tunables the unattended refresher routes through. */
export interface BrowserSessionRefreshHost {
  readonly resolveBrowserSessionEgressPolicy: typeof resolveBrowserSessionEgressPolicy
  readonly createBrowserSessionProxy: typeof createBrowserSessionProxy
  readonly installBrowserSessionContextGuards: (
    context: PlaywrightContextLike,
    egressPolicy: ReturnType<typeof resolveBrowserSessionEgressPolicy>,
  ) => Promise<void>
  readonly launchDefaultBrowserSessionChromium: (
    opts: BrowserSessionChromiumLaunchOptions,
  ) => Promise<PlaywrightBrowserLike>
  /** Hardened refresher context (service workers blocked, CSP/TLS never bypassed, loopback proxy only). */
  readonly newRefreshBrowserContext: (
    browser: PlaywrightBrowserLike,
    storageState: PlaywrightStorageState,
    proxy: EgressLoopbackProxy,
  ) => Promise<PlaywrightContextLike>
  readonly DEFAULT_REFRESH_SETTLE_MS: number
  readonly DEFAULT_REFRESH_TIMEOUT_MS: number
}

/**
 * Load a persisted Playwright `storageState` into a fresh headless Chromium context routed
 * through `EgressGateway.createLoopbackProxy`, navigate to `targetOrigin + verifyPath`, wait
 * briefly so the app's own JS SDK rotates any short-lived JWT/session cookies, persist the
 * refreshed `storageState` back to disk (`0600`), and return fresh `MintedPersonaSession` material.
 */
export async function refreshBrowserSessionWith(
  host: BrowserSessionRefreshHost,
  options: RefreshBrowserSessionOptions,
): Promise<RefreshedBrowserSession> {
  const {
    resolveBrowserSessionEgressPolicy,
    createBrowserSessionProxy,
    installBrowserSessionContextGuards,
    launchDefaultBrowserSessionChromium,
    newRefreshBrowserContext,
    DEFAULT_REFRESH_SETTLE_MS,
    DEFAULT_REFRESH_TIMEOUT_MS,
  } = host
  const { signal } = options
  throwIfRefreshAborted(signal, 'before start')
  const allowLocalLab = Boolean(options.allowLocalLab)
  const targetUrl = normalizeTargetOrigin(options.targetOrigin, allowLocalLab)
  const verifyPath = normalizeVerifyPath(options.verifyPath)
  // R3-08 / R4-H-3: ScopePolicy is ALWAYS required unconditionally (zero test-only bypass flags).
  const effectiveScopePolicy = options.scopePolicy
  if (
    options.requireScopePolicy !== true ||
    !effectiveScopePolicy ||
    typeof effectiveScopePolicy !== 'object'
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
  if (
    options.verifyPathModifiedByRun ||
    isVerifyPathModifiedByRun(verifyPath, targetUrl.origin, options.modifiedPaths)
  ) {
    throw new BrowserSessionRefreshBlockedError(
      `Refusing automated browser session refresh on "${verifyPath}": path was modified by the active run.`,
    )
  }

  const visitUrl = `${targetUrl.origin}${verifyPath}`
  const settleMs = Math.max(
    200,
    Math.min(10_000, Math.floor(options.settleMs ?? DEFAULT_REFRESH_SETTLE_MS)),
  )
  const timeoutMs = Math.max(
    2_000,
    Math.min(60_000, Math.floor(options.timeoutMs ?? DEFAULT_REFRESH_TIMEOUT_MS)),
  )
  const originAllowlist =
    options.originAllowlist && options.originAllowlist.length > 0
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
  const { storageState: filteredInputStorageState } = filterStorageStateForRefresh(
    inputStorageState,
    {
      allowedOrigins: egressPolicy.allowedOrigins,
      allowThirdPartyCookies: options.allowThirdPartyCookies,
    },
  )
  // H-8 credential isolation: observe and extract target auth headers strictly on persona origins
  // (never on external IdP origins).
  const observedOrigins = new Set<string>(egressPolicy.personaOrigins)
  const { observedHeaders, observedHeadersByOrigin, onRequest } = createTargetRequestObserver(
    observedOrigins,
    targetUrl.origin,
  )

  let proxy: EgressLoopbackProxy | undefined
  let browser: PlaywrightBrowserLike | undefined
  let context: PlaywrightContextLike | undefined
  let page: PlaywrightPageLike | undefined

  const launch = options.launchBrowser ?? launchDefaultBrowserSessionChromium
  const teardown = createOrderedRefreshTeardown(() => ({
    chromium: [page, context, browser],
    proxy,
  }))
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
    context = await newRefreshBrowserContext(browser, filteredInputStorageState, proxy)
    throwIfRefreshAborted(signal, 'during context setup')
    await installBrowserSessionContextGuards(context, egressPolicy)
    page = await context.newPage()
    throwIfRefreshAborted(signal, 'during page setup')
    page.on?.('request', onRequest)

    const navResponse = await page.goto(visitUrl, {
      waitUntil: 'domcontentloaded',
      timeout: timeoutMs,
    })
    throwIfRefreshAborted(signal, 'during navigation')

    // Wait briefly for networkidle + client-side JS SDK background token refresh (e.g. Clerk/Auth0/Supabase/NextAuth).
    if (typeof page.waitForLoadState === 'function') {
      await page
        .waitForLoadState('networkidle', { timeout: Math.min(settleMs, 4_000) })
        .catch(() => undefined)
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
    const { observedHeaders: mergedHeaders, observedHeadersByOrigin: mergedByOrigin } =
      mergeRefreshObservedHeaders({
        targetOrigin: targetUrl.origin,
        priorObservedHeaders: options.priorObservedHeaders,
        priorObservedHeadersByOrigin: options.priorObservedHeadersByOrigin,
        freshObservedHeaders: observedHeaders,
        freshObservedHeadersByOrigin: observedHeadersByOrigin,
        storageJwt: () =>
          wireTruthStorageBearer({
            targetOrigin: targetUrl.origin,
            origins: observedOrigins,
            freshStorage: freshStorageState,
            priorStorage: filteredInputStorageState,
            freshHeaders: observedHeadersByOrigin[targetUrl.origin] ?? {},
            priorHeaders:
              options.priorObservedHeadersByOrigin?.[targetUrl.origin] ??
              options.priorObservedHeaders,
          }),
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
    const session = buildSessionFromBrowserBundle(
      updatedBundle,
      [...egressPolicy.personaOrigins],
      priorSecrets,
    )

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

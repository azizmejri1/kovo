import type { CsrfBind } from '../../../replay-spec.ts'
import type { RequestBroker } from '../transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../transport/broker.ts'
import type { EgressLoopbackProxy, LoopbackProxyContextBinding } from '../egress/gateway.ts'
import type { NamedSecret } from '../../redact.ts'
import type {
  PlaywrightBrowserLike,
  PlaywrightContext,
  PlaywrightPage,
  PlaywrightCdpSession,
  HostExecutionAttestor,
  AssetOriginScope,
  BrowserXhrRecord,
  ScopedBrowserOptions,
  BrowserPoolStats,
  BrowserVisitRequest,
} from './scoped-browser-types.ts'
import { BrowserLaunchUnavailableError, launchChromium } from './scoped-browser-launch-guards.ts'
import type { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import type { BrowserWebSocketRecord } from './scoped-browser-context-capture.ts'

const DEFAULT_POOL_ACQUIRE_TIMEOUT_MS = 15_000

interface PooledLeaseWaiter {
  resolve: () => void
  reject: (err: unknown) => void
  signal?: AbortSignal
  onAbort?: () => void
}

interface PoolSlotWaiter {
  wake: () => void
  fail: (err: unknown) => void
}

export function isBrowserConnected(browser: PlaywrightBrowserLike | null): boolean {
  if (!browser) return false
  if (typeof browser.isConnected === 'function') {
    try {
      return browser.isConnected()
    } catch {
      return false
    }
  }
  return true
}

/** Upper bound on the best-effort `about:blank` navigation when a lease is released. */
const LEASE_RELEASE_BLANK_NAV_TIMEOUT_MS = 2_000

function severBindingSockets(runtime: PooledRuntime): void {
  try {
    runtime.proxyBinding.severAll()
  } catch {
    /* best-effort: unregister() on close severs again */
  }
}

/**
 * Lease isolation: before the grant is cleared, sever every open proxy socket of this context
 * (`CONNECT` / WebSocket tunnels stay open past per-request grant checks), navigate the page away
 * so no in-flight document re-dials under the next lease, and drop the WebSocket capture.
 */
async function severLeaseTunnels(runtime: PooledRuntime): Promise<void> {
  severBindingSockets(runtime)
  if (!runtime.closed) {
    try {
      await runtime.page.goto('about:blank', { timeout: LEASE_RELEASE_BLANK_NAV_TIMEOUT_MS })
    } catch {
      /* best-effort: a closed or crashed page has no live document to re-dial from */
    }
  }
  runtime.sockets.clear()
}

export interface PooledRuntime {
  key: string
  runId: string | undefined
  origin: string
  context: PlaywrightContext
  page: PlaywrightPage
  proxyBinding: LoopbackProxyContextBinding
  wireVault: BrowserWirePlaceholderVault
  sockets: Map<string, BrowserWebSocketRecord>
  cdp: PlaywrightCdpSession | null
  active: PooledVisitState | null
  /** Mutable per-checkout grant bound on visit start and cleared on release (never stale across assignments). */
  activeGrant: Grant | null
  /** Mutable per-checkout local-lab flag paired with `activeGrant`. */
  activeAllowLocalLab: boolean
  /** Active host-side execution attestor for the current leased visit (cleared on release). */
  activeAttestor: HostExecutionAttestor | null
  /** Explicit lease counter (0 when idle, 1 while leased); LRU eviction skips active > 0. */
  activeLeases: number
  /** Ownership token guarding lease release so concurrent callers cannot clobber each other. */
  leaseOwner: symbol | null
  /** FIFO serialization queue for concurrent visits targeting the same runtime key. */
  leaseQueue: PooledLeaseWaiter[]
  /** Set by `releaseRun` when a run is disposed while a visit is still in flight. */
  closeOnRelease: boolean
  /** True once this runtime has been torn down. */
  closed: boolean
  lastUsed: number
}

export interface PooledVisitState {
  origin: string
  targetHref: string
  persona?: string
  session?: string
  sessionGroupRole?: string
  csrfBind?: CsrfBind
  runId?: string
  assignmentId?: string
  traceId?: string
  tier: number
  secrets: NamedSecret[]
  assetScope: AssetOriginScope
  validatedFetch: {
    url: string
    origin: string
    method: 'GET' | 'HEAD' | 'OPTIONS'
    credentials: 'include' | 'same-origin' | 'omit'
  } | null
  exchanges: BrokerExchangeResult[]
  exchangeIds: string[]
  xhrRequests: BrowserXhrRecord[]
  allRequests: BrowserXhrRecord[]
  xhrBodyBudget: { chars: number }
  blockedOrigins: Set<string>
  consoleMessages: Array<{ type: 'error' | 'warning'; text: string }>
  primaryNavigationError: unknown | null
  /** `readOnlyPrivileged` WireTap guard (Tier <= 1 read-only persona exploration); the requested navigation is exempt. */
  readOnlyPrivileged: { primaryHref: string } | null
  onExchange?: (exchange: BrokerExchangeResult) => string | void
  signal?: AbortSignal
}

/**
 * Pooled Chromium lifecycle for {@link ScopedBrowser}: one browser process, per-persona/run contexts, bounded
 * slot waiting, run-scoped lease accounting, and idempotent teardown (split verbatim from `scoped-browser.ts`).
 */
export abstract class ScopedBrowserPool implements AsyncDisposable {
  protected readonly broker: RequestBroker
  protected readonly options: ScopedBrowserOptions
  private poolBrowser: PlaywrightBrowserLike | null = null
  private poolLaunch: Promise<PlaywrightBrowserLike> | null = null
  protected poolProxy: EgressLoopbackProxy | null = null
  protected poolProxyLaunch: Promise<EgressLoopbackProxy> | null = null
  private poolBrowserDisconnectCleanup: (() => void) | null = null
  protected readonly pooled = new Map<string, PooledRuntime>()
  protected readonly pooledPending = new Map<string, Promise<PooledRuntime>>()
  protected pooledCreating = 0
  private readonly poolSlotWaiters: PoolSlotWaiter[] = []
  private readonly runActiveLeases = new Map<string, number>()
  private disposal: Promise<void> | null = null
  protected readonly poolStats: BrowserPoolStats = {
    launches: 0,
    contextsCreated: 0,
    contextsClosed: 0,
    pagesCreated: 0,
    activeContexts: 0,
  }

  constructor(broker: RequestBroker, options: ScopedBrowserOptions = {}) {
    this.broker = broker
    this.options = options
  }

  /** Telemetry for the pooled-context design (one Chromium, one context per persona). */
  getPoolStats(): BrowserPoolStats {
    return { ...this.poolStats, activeContexts: this.pooled.size }
  }

  /** Explicit per-run active lease count (`0` when no visits for `runId` are currently in flight). */
  getRunActiveLeases(runId: string): number {
    return this.runActiveLeases.get(runId) ?? 0
  }

  /** Atomically tear down stale pool state when the underlying Chromium process disconnects/crashes. */
  private resetPoolOnBrowserDisconnect(disconnectedBrowser: PlaywrightBrowserLike): void {
    if (this.poolBrowser !== disconnectedBrowser) return
    this.poolBrowserDisconnectCleanup?.()
    this.poolBrowserDisconnectCleanup = null
    this.poolBrowser = null
    this.poolLaunch = null

    const staleEntries = [...this.pooled.values()]
    this.pooled.clear()
    this.pooledPending.clear()
    this.runActiveLeases.clear()

    for (const entry of staleEntries) {
      if (entry.closed) continue
      entry.closed = true
      entry.active = null
      entry.activeGrant = null
      entry.activeAllowLocalLab = false
      entry.activeAttestor = null
      entry.leaseOwner = null
      entry.activeLeases = 0
      const pendingWaiters = entry.leaseQueue.splice(0)
      for (const waiter of pendingWaiters) {
        if (waiter.signal && waiter.onAbort) {
          waiter.signal.removeEventListener('abort', waiter.onAbort)
        }
        waiter.reject(
          new Error('Pooled browser disconnected unexpectedly before lease acquisition.'),
        )
      }
      entry.wireVault.clear()
      entry.proxyBinding.unregister()
      void entry.cdp?.detach?.().catch(() => undefined)
      void entry.page.close().catch(() => undefined)
      void entry.context.close().catch(() => undefined)
      this.poolStats.contextsClosed += 1
    }
    this.notifyPoolSlotWaiters()
  }

  protected async ensurePoolBrowser(allowRetry = true): Promise<PlaywrightBrowserLike> {
    if (this.poolBrowser) {
      if (isBrowserConnected(this.poolBrowser)) {
        return this.poolBrowser
      }
      // Browser process exited or crashed without firing disconnected yet: reset pool atomically.
      this.resetPoolOnBrowserDisconnect(this.poolBrowser)
    }
    if (!this.poolLaunch) {
      let launchPromise: Promise<PlaywrightBrowserLike> | null = null
      launchPromise = (async () => {
        try {
          const browser = await (this.options.launchBrowser
            ? this.options.launchBrowser()
            : launchChromium())
          if (!isBrowserConnected(browser)) {
            await browser.close().catch(() => undefined)
            throw new Error(
              'Launched Chromium browser disconnected before pool initialization completed.',
            )
          }
          this.poolStats.launches += 1
          this.poolBrowser = browser
          const onDisconnected = () => {
            this.resetPoolOnBrowserDisconnect(browser)
          }
          if (typeof browser.on === 'function') {
            browser.on('disconnected', onDisconnected)
            this.poolBrowserDisconnectCleanup = () => {
              try {
                browser.off?.('disconnected', onDisconnected)
              } catch {
                /* ignore */
              }
            }
          } else {
            this.poolBrowserDisconnectCleanup = null
          }
          return browser
        } catch (err) {
          if (this.poolLaunch === launchPromise) {
            this.poolLaunch = null
          }
          throw BrowserLaunchUnavailableError.wrap(err)
        }
      })()
      this.poolLaunch = launchPromise
    }
    const browser = await this.poolLaunch
    if (!isBrowserConnected(browser)) {
      this.resetPoolOnBrowserDisconnect(browser)
      if (allowRetry) {
        return await this.ensurePoolBrowser(false)
      }
      throw new Error('Pooled Chromium browser disconnected immediately after launch.')
    }
    return browser
  }

  protected assetScopeFor(
    req: Pick<BrowserVisitRequest, 'assetOrigins'>,
  ): AssetOriginScope | undefined {
    const origins = [...(this.options.assetOrigins ?? []), ...(req.assetOrigins ?? [])]
    if (origins.length === 0 && !this.options.assetOriginAllowlist) return undefined
    return {
      ...(origins.length > 0 ? { origins } : {}),
      ...(this.options.assetOriginAllowlist
        ? { allowlist: this.options.assetOriginAllowlist }
        : {}),
    }
  }

  private async closePooledRuntime(entry: PooledRuntime): Promise<void> {
    if (entry.closed) return
    entry.closed = true
    if (this.pooled.get(entry.key) === entry) {
      this.pooled.delete(entry.key)
    }
    entry.active = null
    entry.activeGrant = null
    entry.activeAllowLocalLab = false
    entry.activeAttestor = null
    entry.leaseOwner = null
    const pendingWaiters = entry.leaseQueue.splice(0)
    for (const waiter of pendingWaiters) {
      if (waiter.signal && waiter.onAbort) {
        waiter.signal.removeEventListener('abort', waiter.onAbort)
      }
      waiter.reject(new Error('Pooled browser context was closed before lease acquisition.'))
    }
    entry.wireVault.clear()
    entry.proxyBinding.unregister()
    await entry.cdp?.detach?.().catch(() => undefined)
    await entry.page.close().catch(() => undefined)
    await entry.context.close().catch(() => undefined)
    this.poolStats.contextsClosed += 1
    this.notifyPoolSlotWaiters()
  }

  private resolvePoolLimits(): { maxContexts: number; hardCap: number } {
    const maxContexts = Math.max(1, Math.min(this.options.maxPooledContexts ?? 8, 16))
    const hardCap =
      this.options.maxActiveContexts !== undefined
        ? Math.max(1, Math.min(Math.trunc(this.options.maxActiveContexts), 32))
        : Math.min(20, maxContexts + Math.max(1, Math.min(4, Math.floor(maxContexts / 2))))
    return { maxContexts, hardCap }
  }

  private hasIdlePooledContext(): boolean {
    for (const entry of this.pooled.values()) {
      if (
        !entry.closed &&
        entry.activeLeases === 0 &&
        entry.active === null &&
        entry.leaseQueue.length === 0
      ) {
        return true
      }
    }
    return false
  }

  protected notifyPoolSlotWaiters(): void {
    const waiters = this.poolSlotWaiters.splice(0)
    for (const waiter of waiters) {
      waiter.wake()
    }
  }

  private rejectAllPoolSlotWaiters(err: Error): void {
    const waiters = this.poolSlotWaiters.splice(0)
    for (const waiter of waiters) {
      waiter.fail(err)
    }
  }

  private waitForPoolSlotEvent(timeoutMs: number, signal?: AbortSignal): Promise<void> {
    signal?.throwIfAborted()
    return new Promise<void>((resolve, reject) => {
      let settled = false
      const cleanup = () => {
        clearTimeout(timer)
        if (signal && onAbort) signal.removeEventListener('abort', onAbort)
        const idx = this.poolSlotWaiters.indexOf(waiter)
        if (idx >= 0) this.poolSlotWaiters.splice(idx, 1)
      }
      const waiter: PoolSlotWaiter = {
        wake: () => {
          if (settled) return
          settled = true
          cleanup()
          resolve()
        },
        fail: err => {
          if (settled) return
          settled = true
          cleanup()
          reject(err)
        },
      }
      const onAbort = signal
        ? () => {
            if (settled) return
            settled = true
            cleanup()
            reject(signal.reason ?? new Error('Browser pool context wait aborted.'))
          }
        : undefined
      const timer = setTimeout(
        () => {
          if (settled) return
          settled = true
          cleanup()
          resolve()
        },
        Math.max(1, timeoutMs),
      )
      if (signal && onAbort) {
        signal.addEventListener('abort', onAbort, { once: true })
      }
      this.poolSlotWaiters.push(waiter)
    })
  }

  /** Evict strictly idle (`activeLeases === 0`) LRU contexts; never evict an active context. */
  private async evictIdleLruIfNeeded(maxContexts: number): Promise<void> {
    while (this.pooled.size >= maxContexts) {
      let oldestIdle: PooledRuntime | null = null
      for (const entry of this.pooled.values()) {
        if (
          entry.closed ||
          entry.activeLeases > 0 ||
          entry.active !== null ||
          entry.leaseQueue.length > 0
        ) {
          continue
        }
        if (!oldestIdle || entry.lastUsed < oldestIdle.lastUsed) {
          oldestIdle = entry
        }
      }
      if (!oldestIdle) break
      await this.closePooledRuntime(oldestIdle)
    }
  }

  /**
   * Bounded semaphore backpressure for pooled context creation:
   * - Evicts idle LRU contexts down below `maxContexts` (never evicting active contexts).
   * - When all slots up to `hardCap` are actively leased or being created, waits for an active
   *   context to release (bounded by `poolAcquireTimeoutMs` and `signal`) rather than silently
   *   leaking unbounded Chromium contexts.
   * - Reserves one creation slot (`this.pooledCreating += 1`) synchronously upon acquisition.
   */
  protected async reservePoolCreationSlot(signal?: AbortSignal): Promise<void> {
    const { maxContexts, hardCap } = this.resolvePoolLimits()
    const acquireTimeoutMs = Math.max(
      50,
      this.options.poolAcquireTimeoutMs ?? DEFAULT_POOL_ACQUIRE_TIMEOUT_MS,
    )
    const deadlineAt = Date.now() + acquireTimeoutMs

    for (;;) {
      signal?.throwIfAborted()
      await this.evictIdleLruIfNeeded(maxContexts)
      // Synchronously check capacity after eviction and reserve slot before any further await.
      if (this.pooled.size + this.pooledCreating < hardCap) {
        this.pooledCreating += 1
        return
      }
      if (this.hasIdlePooledContext()) {
        // An idle context became available during eviction/yield; loop to reclaim it immediately.
        await this.evictIdleLruIfNeeded(Math.max(1, hardCap - this.pooledCreating))
        if (this.pooled.size + this.pooledCreating < hardCap) {
          this.pooledCreating += 1
          return
        }
      }
      const remainingMs = deadlineAt - Date.now()
      if (remainingMs <= 0) {
        throw new Error(
          `ScopedBrowser pool capacity exhausted (${this.pooled.size} active/pooled, ${this.pooledCreating} creating, limit ${hardCap}); timed out after ${acquireTimeoutMs} ms waiting for a pooled context slot.`,
        )
      }
      await this.waitForPoolSlotEvent(remainingMs, signal)
    }
  }

  protected async acquireRuntimeLease(
    runtime: PooledRuntime,
    signal?: AbortSignal,
  ): Promise<symbol> {
    signal?.throwIfAborted()
    while (runtime.activeLeases > 0) {
      if (runtime.closed) {
        throw new Error('Pooled browser context was closed while waiting for lease.')
      }
      await new Promise<void>((resolve, reject) => {
        const waiter: PooledLeaseWaiter = { resolve, reject, ...(signal ? { signal } : {}) }
        if (signal) {
          const onAbort = () => {
            const idx = runtime.leaseQueue.indexOf(waiter)
            if (idx >= 0) runtime.leaseQueue.splice(idx, 1)
            reject(signal.reason ?? new Error('Browser lease acquisition aborted.'))
          }
          waiter.onAbort = onAbort
          signal.addEventListener('abort', onAbort, { once: true })
        }
        runtime.leaseQueue.push(waiter)
      })
      signal?.throwIfAborted()
    }
    if (runtime.closed) {
      throw new Error('Pooled browser context was closed.')
    }
    const owner = Symbol('pooled-runtime-lease')
    runtime.leaseOwner = owner
    runtime.activeLeases = 1
    if (runtime.runId) {
      this.runActiveLeases.set(runtime.runId, (this.runActiveLeases.get(runtime.runId) ?? 0) + 1)
    }
    return owner
  }

  protected async releaseRuntimeLease(runtime: PooledRuntime, owner: symbol): Promise<void> {
    // Ownership-checked release: a caller that does not own the lease can never clobber an active visit.
    if (runtime.leaseOwner !== owner) return
    await severLeaseTunnels(runtime)
    runtime.active = null
    runtime.activeGrant = null
    runtime.activeAllowLocalLab = false
    runtime.activeAttestor = null
    runtime.leaseOwner = null
    // Second sever after the grant is cleared closes any tunnel opened during the blank navigation.
    severBindingSockets(runtime)
    runtime.activeLeases = Math.max(0, runtime.activeLeases - 1)
    runtime.lastUsed = Date.now()
    if (runtime.runId) {
      const nextCount = (this.runActiveLeases.get(runtime.runId) ?? 1) - 1
      if (nextCount <= 0) this.runActiveLeases.delete(runtime.runId)
      else this.runActiveLeases.set(runtime.runId, nextCount)
    }
    if (runtime.closeOnRelease && runtime.activeLeases === 0 && runtime.leaseQueue.length === 0) {
      await this.closePooledRuntime(runtime)
      return
    }
    while (runtime.leaseQueue.length > 0 && !runtime.closed) {
      const next = runtime.leaseQueue.shift()!
      if (next.signal && next.onAbort) {
        next.signal.removeEventListener('abort', next.onAbort)
      }
      if (next.signal?.aborted) continue
      next.resolve()
      return
    }
    if (runtime.activeLeases === 0 && !runtime.closed) {
      const { maxContexts } = this.resolvePoolLimits()
      if (this.pooled.size > maxContexts) {
        await this.closePooledRuntime(runtime)
        return
      }
      this.notifyPoolSlotWaiters()
    }
  }

  /** Retire same run/persona/origin contexts whose baked storage seed predates a mid-run refresh. */
  protected retireStaleSeedRuntimes(freshKey: string): void {
    const prefix = freshKey.slice(0, freshKey.lastIndexOf('::seed:') + '::seed:'.length)
    for (const entry of [...this.pooled.values()]) {
      if (entry.key === freshKey || !entry.key.startsWith(prefix)) continue
      if (entry.activeLeases === 0 && entry.active === null && entry.leaseQueue.length === 0)
        void this.closePooledRuntime(entry).catch(() => undefined)
      else entry.closeOnRelease = true
    }
  }

  /**
   * Cleanly close only idle/completed pooled contexts belonging to `runId` on run disposal.
   * Any context for `runId` that is still actively leased is marked to close immediately when
   * its lease releases; contexts belonging to other runs are never touched.
   */
  async releaseRun(runId: string): Promise<number> {
    if (!runId) return 0
    let closedCount = 0
    for (const entry of [...this.pooled.values()]) {
      if (entry.runId !== runId) continue
      if (entry.activeLeases === 0 && entry.active === null && entry.leaseQueue.length === 0) {
        await this.closePooledRuntime(entry)
        closedCount += 1
      } else {
        entry.closeOnRelease = true
      }
    }
    return closedCount
  }

  /** Close every pooled context and the single Chromium process. Idempotent. */
  async close(): Promise<void> {
    this.rejectAllPoolSlotWaiters(
      new Error('ScopedBrowser was closed while waiting for a pooled context slot.'),
    )
    for (const entry of [...this.pooled.values()]) {
      await this.closePooledRuntime(entry)
    }
    this.pooled.clear()
    this.pooledPending.clear()
    this.runActiveLeases.clear()
    this.poolBrowserDisconnectCleanup?.()
    this.poolBrowserDisconnectCleanup = null
    if (this.poolBrowser) {
      const browserToClose = this.poolBrowser
      this.poolBrowser = null
      this.poolLaunch = null
      await browserToClose.close().catch(() => undefined)
    }
    if (this.poolProxy) {
      const proxyToClose = this.poolProxy
      this.poolProxy = null
      this.poolProxyLaunch = null
      await proxyToClose.close().catch(() => undefined)
    }
  }

  /**
   * `RunScope` / `await using` teardown: delegates to {@link close} exactly once (concurrent and repeated
   * disposals share one promise), so pooled pages/contexts, Chromium, and the loopback proxy close in LIFO
   * order with the rest of the run's resources and never hang a completed run.
   */
  [Symbol.asyncDispose](): Promise<void> {
    this.disposal ??= this.close()
    return this.disposal
  }
}

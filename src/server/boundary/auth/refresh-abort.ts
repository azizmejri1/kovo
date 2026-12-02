/**
 * Refresh lifecycle cancellation primitives for unattended browser session refreshes.
 *
 * A refresh cancelled by its caller (run finished, refreshers stopped, worker cancelled) is a benign
 * lifecycle event, NEVER an authentication failure. This module owns:
 *   - the typed cancellation error (`BrowserRefreshAbortedError`) and its realm-safe guard;
 *   - the single persona-level cancellation classifier (`isPersonaRefreshCancellation`);
 *   - the ordered, serialized refresh teardown queue (`createOrderedRefreshTeardown`).
 */
import { KillSwitchTrippedError } from '../../kill-switch.ts'

/**
 * Typed lifecycle cancellation for unattended browser session refreshes.
 *
 * Thrown whenever the caller's `AbortSignal` fires before or during a refresh. Callers MUST treat it
 * as a benign cancellation — never as an authentication failure — so raw Playwright teardown noise
 * (proxy connection failures, closed page/context errors) never surfaces as a user-facing auth warning.
 */
export class BrowserRefreshAbortedError extends Error {
  readonly code = 'REFRESH_ABORTED' as const

  constructor(message = 'Browser session refresh aborted.', options?: { cause?: unknown }) {
    super(message, options)
    this.name = 'BrowserRefreshAbortedError'
  }
}

/** True for `BrowserRefreshAbortedError` (also across module/realm copies via name + code). */
export function isBrowserRefreshAbortedError(err: unknown): err is BrowserRefreshAbortedError {
  if (err instanceof BrowserRefreshAbortedError) return true
  if (!err || typeof err !== 'object') return false
  const candidate = err as { name?: unknown; code?: unknown }
  return candidate.name === 'BrowserRefreshAbortedError' && candidate.code === 'REFRESH_ABORTED'
}

/** Throw the typed cancellation if `signal` has fired; `stage` describes where the refresh was. */
export function throwIfRefreshAborted(signal: AbortSignal | undefined, stage: string): void {
  if (signal?.aborted) {
    throw new BrowserRefreshAbortedError(`Browser session refresh aborted ${stage}.`, { cause: signal.reason })
  }
}

/**
 * Normalize a refresh failure: an abort racing teardown surfaces as raw Playwright noise (proxy
 * connection failure, closed page/context/browser). Every failure observed after abort becomes the
 * typed lifecycle cancellation so callers never mistake it for an authentication failure; any other
 * error is returned unchanged.
 */
export function normalizeRefreshAbortError(err: unknown, signal: AbortSignal | undefined): unknown {
  if (signal?.aborted && !isBrowserRefreshAbortedError(err)) {
    return new BrowserRefreshAbortedError('Browser session refresh aborted.', { cause: err })
  }
  return err
}

/**
 * Single classifier for benign refresh lifecycle cancellations (run finished, refreshers stopped,
 * caller cancelled). A cancellation is NEVER an authentication failure: it must not trip the
 * refresh circuit breaker and must not surface a `persona.refresh_failed` warning. Kill-switch
 * trips are excluded — they keep their dedicated fail-closed handling.
 */
export function isPersonaRefreshCancellation(
  err: unknown,
  ...signals: ReadonlyArray<AbortSignal | undefined>
): boolean {
  if (err instanceof KillSwitchTrippedError) return false
  if (isBrowserRefreshAbortedError(err)) return true
  return signals.some(signal => signal?.aborted === true)
}

interface ClosableHandle {
  close(): Promise<void>
}

/** Live view of the refresh's handles; read at each pass so late-acquired handles are included. */
export interface RefreshTeardownHandles {
  /** Chromium handles in close order: page, context, browser. */
  chromium: ReadonlyArray<ClosableHandle | undefined>
  proxy: ClosableHandle | undefined
}

export interface OrderedRefreshTeardown {
  /** Enqueue a teardown pass; resolves once this pass (and every earlier pass) has finished. */
  close(options: { includeProxy: boolean }): Promise<void>
}

/**
 * Ordered, serialized teardown: page -> context -> browser -> proxy. Each handle is closed at most
 * once and every close is awaited before the next starts, so the loopback refresh proxy is NEVER
 * torn down while Chromium still has an in-flight navigation through it. Passes chain onto one queue
 * and only close handles acquired since the previous pass. The abort pass should close only the
 * Chromium handles (that is what unblocks an in-flight `goto`); the proxy should be closed exclusively
 * by the final pass after the refresh flow has settled and no further handle (e.g. a browser whose
 * launch resolves after the abort) can still be acquired.
 */
export function createOrderedRefreshTeardown(handles: () => RefreshTeardownHandles): OrderedRefreshTeardown {
  const closedHandles = new WeakSet<object>()
  let queue: Promise<void> = Promise.resolve()
  const closeOnce = async (handle: ClosableHandle | undefined): Promise<void> => {
    if (!handle || closedHandles.has(handle)) return
    closedHandles.add(handle)
    // Already-closed / disconnected handles reject on close(); teardown is best-effort per handle.
    await handle.close().catch(() => undefined)
  }
  return {
    close({ includeProxy }) {
      queue = queue.then(async () => {
        // Re-read the live handles before each close so a handle acquired mid-pass is still closed.
        for (let i = 0; i < handles().chromium.length; i++) await closeOnce(handles().chromium[i])
        if (includeProxy) await closeOnce(handles().proxy)
      })
      return queue
    },
  }
}

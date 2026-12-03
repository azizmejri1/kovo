/**
 * Execution-side `ScopedBrowser` lifecycle helpers.
 *
 * - `releaseScopedBrowserForRun` runs on every run disposal: it drops the verify-support registry entry
 *   and closes that run's pooled browser contexts (`ScopedBrowser.releaseRun`) without touching other
 *   runs or the shared Chromium process, so a long-lived server keeps its warm pool across runs.
 * - `closeOwnedScopedBrowser` runs once from `Execution.stop()`: when the engine created the pool itself,
 *   it terminates the pooled Chromium child process and the `EgressLoopbackProxy` listener so a CLI
 *   process can exit naturally after `status=complete` instead of hanging on open handles.
 *
 * Both are best-effort teardown: failures surface as a single bounded `process.emitWarning` and never
 * throw into run disposal or shutdown.
 */
import { unregisterScopedBrowserForRun } from '../verify/script/verify-support.ts'

/** Structural subset of `ScopedBrowser` used here (test doubles may omit either method). */
export interface ScopedBrowserLifecycle {
  releaseRun?(runId: string): Promise<number>
  close?(): Promise<void>
}

function warnTeardown(op: string, err: unknown): void {
  const message = (err instanceof Error ? err.message : String(err)).slice(0, 200)
  try { process.emitWarning(`ScopedBrowser ${op} failed during teardown: ${message}`, { code: 'KOVO_BROWSER_TEARDOWN' }) } catch { /* warning sink unavailable */ }
}

/** Unregister `runId` from the verify browser registry and close only that run's idle pooled contexts. */
export function releaseScopedBrowserForRun(browser: ScopedBrowserLifecycle | null | undefined, runId: string): Promise<void> {
  unregisterScopedBrowserForRun(runId)
  if (!browser || typeof browser.releaseRun !== 'function') return Promise.resolve()
  try {
    return browser.releaseRun(runId).then(() => undefined, err => warnTeardown('releaseRun', err))
  } catch (err) {
    warnTeardown('releaseRun', err)
    return Promise.resolve()
  }
}

/** Close the pooled Chromium process + loopback egress proxy, but only when the caller owns the browser. */
export async function closeOwnedScopedBrowser(browser: ScopedBrowserLifecycle | null | undefined, owns: boolean): Promise<void> {
  if (!owns || !browser || typeof browser.close !== 'function') return
  try { await browser.close() } catch (err) { warnTeardown('close', err) }
}

/**
 * Process-wide registry of per-run in-memory state disposers (R2-08).
 *
 * Any module under `src/server/**` that maintains module-level state keyed by
 * `runId` / `assignmentId` / `persona` registers its synchronous disposer here
 * at module load time. `Execution.cleanupRunState(runId)` drains every
 * registered disposer deterministically when a run finishes, cancels, or is
 * disposed — preventing silent memory growth and cross-run state bleed.
 *
 * Effect-Lite Wave 1 (fx-2): each active run also owns one native `RunScope`
 * (`getOrCreateRunScope`) for per-run `AsyncDisposable` resources, child scopes, and a linked
 * cancellation `signal`. `disposeRunScope(runId)` is the single teardown entry point: it aborts
 * `scope.signal`, disposes run-scoped resources in strict LIFO order, then drains the
 * module-level `registerRunDisposer` registry as the base of the stack (its first-in, last-out).
 *
 * fx-4: there is ONE teardown engine. The orchestration `RunScope` (`orchestration/scope/run-scope.ts`)
 * is a keyed adapter over the same native `core/fx` scope, and live per-run pools (the run's
 * `ScopedBrowser` contexts, `repo_bash` worker sessions) join this run's scope through
 * `liveRunScope` / `deferRunCleanup`, so they are LIFO-disposed when the run completes, aborts, or throws.
 */
import { RunScope } from './core/fx/run-scope.ts'

export type RunDisposerFn = (runId: string) => void

export interface RunDisposerDrainResult {
  readonly runId: string
  readonly invoked: number
  readonly errors: ReadonlyArray<{ name: string; error: string }>
}

const runDisposers = new Map<string, RunDisposerFn>()

/**
 * Register (or replace by name) a synchronous per-run disposer invoked during
 * `Execution.cleanupRunState(runId)`. Returns an idempotent unregister handle.
 */
export function registerRunDisposer(name: string, fn: RunDisposerFn): () => void {
  const key = name.trim()
  if (!key) throw new Error('registerRunDisposer requires a non-empty disposer name.')
  runDisposers.set(key, fn)
  return () => {
    if (runDisposers.get(key) === fn) {
      runDisposers.delete(key)
    }
  }
}

/**
 * Drain every registered per-run disposer for `runId`.
 * Each disposer runs in isolation so a single throw never skips later disposers.
 */
export function runAllRunDisposers(runId: string): RunDisposerDrainResult {
  const normalized = typeof runId === 'string' ? runId.trim() : ''
  if (!normalized) {
    return { runId: '', invoked: 0, errors: [] }
  }
  let invoked = 0
  const errors: Array<{ name: string; error: string }> = []
  for (const [name, fn] of [...runDisposers.entries()]) {
    invoked += 1
    try {
      fn(normalized)
    } catch (err) {
      errors.push({
        name,
        error: err instanceof Error ? err.message : String(err),
      })
    }
  }
  return { runId: normalized, invoked, errors }
}

// ---------------------------------------------------------------------------
// fx-2: per-run native `RunScope` lifecycle
// ---------------------------------------------------------------------------

export interface RunScopeDisposeResult extends RunDisposerDrainResult {
  /** True when a live `RunScope` existed for the run and was disposed by this call. */
  readonly scopeDisposed: boolean
}

const runScopes = new Map<string, RunScope>()
const runScopeDisposals = new Map<string, Promise<RunScopeDisposeResult>>()

function normalizeRunId(runId: string): string {
  return typeof runId === 'string' ? runId.trim() : ''
}

/**
 * Return the live `RunScope` for `runId`, creating it on first use. `parentSignal` (e.g. the
 * run actor's signal) is linked only at creation, so aborting it aborts `scope.signal`. While a
 * disposal is in flight the disposing scope is returned, so late `defer`/`acquire` fail closed.
 */
export function getOrCreateRunScope(runId: string, parentSignal?: AbortSignal): RunScope {
  const id = normalizeRunId(runId)
  if (!id) throw new Error('getOrCreateRunScope requires a non-empty runId.')
  let scope = runScopes.get(id)
  if (!scope) {
    scope = new RunScope(parentSignal)
    runScopes.set(id, scope)
  }
  return scope
}

/**
 * The run's scope for adopting a live resource, or `undefined` once its teardown has started (the
 * caller then owns cleanup itself, e.g. via its own `close()`), so a late adopter never throws
 * `scope_disposed` into a live code path.
 */
export function liveRunScope(runId: string, parentSignal?: AbortSignal): RunScope | undefined {
  const id = normalizeRunId(runId)
  if (!id || runScopeDisposals.has(id)) return undefined
  const scope = getOrCreateRunScope(id, parentSignal)
  return scope.disposed ? undefined : scope
}

const keyedCleanups = new WeakMap<RunScope, Set<string>>()

/**
 * Register `cleanup` (once per `key`) on the run's scope for LIFO teardown. If the run's teardown has
 * already started, the late cleanup runs right after that disposal settles (never dropped, never
 * thrown into the caller); failures are reported like any other scope disposal error.
 * Returns `true` when adopted by a live scope, `false` when it was scheduled as a late cleanup.
 */
export function deferRunCleanup(
  runId: string,
  key: string,
  cleanup: () => void | Promise<void>,
  options: { readonly parentSignal?: AbortSignal; readonly report?: SettlementErrorReporter } = {},
): boolean {
  const id = normalizeRunId(runId)
  if (!id) throw new Error('deferRunCleanup requires a non-empty runId.')
  const scope = liveRunScope(id, options.parentSignal)
  if (scope) {
    const keys = keyedCleanups.get(scope) ?? new Set<string>()
    keyedCleanups.set(scope, keys)
    if (!keys.has(key)) { keys.add(key); scope.defer(cleanup) }
    return true
  }
  const inflight: Promise<unknown> = runScopeDisposals.get(id) ?? runScopes.get(id)?.dispose() ?? Promise.resolve()
  // The in-flight disposal's own errors belong to its caller; the late cleanup runs either way.
  void inflight.then(() => cleanup(), () => cleanup()).catch((err: unknown) => {
    handleSettlementFailure(id, `run_scope.late_cleanup:${key}`, err, options.report)
  })
  return false
}

function flattenDisposalError(err: unknown, out: string[]): void {
  if (err instanceof SuppressedError) {
    flattenDisposalError(err.error, out)
    flattenDisposalError(err.suppressed, out)
    return
  }
  out.push(formatSettlementError(err).slice(0, 400))
}

/**
 * Dispose the run's `RunScope` (abort `signal` first, then LIFO teardown, every cleanup runs even
 * if one throws) and drain the `registerRunDisposer` registry last. Idempotent: concurrent calls
 * share one disposal and the map entry is removed once it settles. Never throws — disposal errors
 * are aggregated into the result (and reported via `report`) so they never mask the run outcome.
 */
export function disposeRunScope(runId: string, report?: SettlementErrorReporter): Promise<RunScopeDisposeResult> {
  const id = normalizeRunId(runId)
  const inflight = runScopeDisposals.get(id)
  if (inflight) return inflight
  const scope = runScopes.get(id)
  const finish = (scopeErrors: string[]): RunScopeDisposeResult => {
    const drain = runAllRunDisposers(id)
    const errors = [...scopeErrors.map(error => ({ name: 'run-scope', error })), ...drain.errors]
    for (const { name, error } of errors) handleSettlementFailure(id, `run_scope.dispose:${name}`, new Error(error), report)
    return { ...drain, errors, scopeDisposed: Boolean(scope) }
  }
  // No scope: drain synchronously (pre-RunScope behavior) so callers observe cleared state at once.
  if (!scope) return Promise.resolve(finish([]))
  const work = scope.dispose().then(
    () => finish([]),
    (err: unknown) => { const errors: string[] = []; flattenDisposalError(err, errors); return finish(errors) },
  ).finally(() => {
    if (runScopes.get(id) === scope) runScopes.delete(id)
    if (runScopeDisposals.get(id) === work) runScopeDisposals.delete(id)
  })
  runScopeDisposals.set(id, work)
  return work
}

// ---------------------------------------------------------------------------
// R3-07: Structured lifecycle settlement reporting with known-race classification
// ---------------------------------------------------------------------------

export type KnownSettlementRaceKind =
  | 'run_not_found'
  | 'assignment_not_found'
  | 'store_closed'
  | 'already_terminal'
  | 'aborted'

export type SettlementErrorReporter = (
  runId: string,
  kind: string,
  message: string,
  detail?: Record<string, unknown>,
) => void

export interface SettlementResult<T = void> {
  readonly ok: boolean
  readonly value?: T
  readonly race?: KnownSettlementRaceKind
  readonly error?: string
}

const RUN_NOT_FOUND_RE = /\brun\s+not\s+found\b|foreign\s+key\s+constraint\s+failed|\bno\s+such\s+run\b/i
const ASSIGNMENT_NOT_FOUND_RE = /\b(?:assignment|worker)\s+not\s+found\b/i
const STORE_CLOSED_RE = /database(?:\s+connection)?\s+is\s+not\s+open|sqlite_misuse|store(?:\s+is)?\s+closed|connection\s+closed/i
const ALREADY_TERMINAL_RE = /already\s+(?:terminal|complete|completed|canceled|cancelled|failed|stopped|settled)|cannot\s+(?:park|resume|settle)\s+an?\s+assignment\s+in\s+state\s+(?:complete|failed|canceled)/i
const ABORTED_RE = /\babort(?:ed|error)\b|signal\s+is\s+aborted/i

function formatSettlementError(err: unknown): string {
  if (err instanceof Error) return err.message || err.name
  return String(err)
}

/**
 * Classify benign, expected lifecycle races (deleted run, closed store during teardown,
 * already-terminal row, or explicit abort) so `settleOrReport` suppresses noisy
 * `lifecycle.settlement_failed` alerts while still surfacing real settlement failures.
 */
export function classifyKnownSettlementRace(error: unknown): KnownSettlementRaceKind | null {
  if (error instanceof Error && error.name === 'AbortError') return 'aborted'
  const msg = formatSettlementError(error)
  if (STORE_CLOSED_RE.test(msg)) return 'store_closed'
  if (RUN_NOT_FOUND_RE.test(msg)) return 'run_not_found'
  if (ASSIGNMENT_NOT_FOUND_RE.test(msg)) return 'assignment_not_found'
  if (ALREADY_TERMINAL_RE.test(msg)) return 'already_terminal'
  if (ABORTED_RE.test(msg)) return 'aborted'
  return null
}

function handleSettlementFailure<T>(
  runId: string,
  kind: string,
  err: unknown,
  report?: SettlementErrorReporter,
  detail?: Record<string, unknown>,
): SettlementResult<T> {
  const error = formatSettlementError(err).slice(0, 400)
  const race = classifyKnownSettlementRace(err)
  if (race) {
    return { ok: false, race, error }
  }
  if (report && runId) {
    try {
      report(
        runId,
        'lifecycle.settlement_failed',
        `Lifecycle settlement failed (${kind}): ${error}`,
        { settlementKind: kind, error, ...(detail ?? {}) },
      )
    } catch (reportErr) {
      // Never cascade if the store/event sink itself failed concurrently.
      void reportErr
    }
  }
  return { ok: false, error }
}

/**
 * Execute a synchronous lifecycle settlement/reconciliation action and emit a structured
 * `lifecycle.settlement_failed` event on unexpected errors (while quietly suppressing
 * classified known races such as a deleted run or already-closed store).
 */
export function settleOrReport<T>(
  runId: string,
  kind: string,
  fn: () => T,
  report?: SettlementErrorReporter,
  detail?: Record<string, unknown>,
): SettlementResult<T> {
  try {
    const value = fn()
    return { ok: true, value }
  } catch (err) {
    return handleSettlementFailure<T>(runId, kind, err, report, detail)
  }
}

/**
 * Async counterpart to `settleOrReport` for promise-returning settlement, eviction, or
 * audit hooks (e.g., `warm-pool:evict`, `runSourceFirstCodeAudit`).
 */
export async function settleOrReportAsync<T>(
  runId: string,
  kind: string,
  fn: () => Promise<T>,
  report?: SettlementErrorReporter,
  detail?: Record<string, unknown>,
): Promise<SettlementResult<T>> {
  try {
    const value = await fn()
    return { ok: true, value }
  } catch (err) {
    return handleSettlementFailure<T>(runId, kind, err, report, detail)
  }
}

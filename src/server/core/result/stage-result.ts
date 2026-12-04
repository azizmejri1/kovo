/**
 * C8-S5 — algebraic `StageResult<T>`: the single fail-closed alternative to `catch { return [] }`.
 *
 * Pipeline stages (GC liveness snapshots, canary promotion, policy/obligation extraction, redaction
 * keyring loads) used to erase failures into `[]` / `null` / `0`, which is indistinguishable from a
 * genuinely empty result. A `StageResult` keeps the three outcomes apart:
 *
 *  - `ok`       — the stage produced its value;
 *  - `degraded` — the stage produced a usable (possibly partial) value AND recorded failures that the
 *                 caller must surface as telemetry (never silently);
 *  - `fault`    — the stage produced nothing trustworthy. Callers MUST fail closed (abort the
 *                 destructive step, refuse to export, keep the outbox row for retry, ...).
 *
 * `attempt()` wraps a thunk with an optional bounded transient-retry policy (e.g. SQLITE_BUSY) and
 * converts thrown errors into a structured, secret-free `StageFailure`. `RunCompletenessReport`
 * aggregates many stage outcomes into one verdict so a run that silently skipped an advisory stage
 * can never claim to be complete.
 *
 * Also hosts the fail-closed redaction keyring algebra (`KeyringLoad`, `RedactionUnavailableError`):
 * an empty keyring (no personas/keys configured) is a legitimate `empty` outcome, while a keyring that
 * failed to load is a `load_error` that MUST abort any redacting reader/exporter.
 *
 * Pure core primitive: no Node builtins beyond `Atomics`/`SharedArrayBuffer`, no storage imports.
 */

/** Machine reason codes (stable, secret-free) for stage failures. */
export type StageFailureCode =
  | 'sqlite_busy'
  | 'schema_missing'
  | 'corrupt_reference'
  | 'keyring_load_error'
  | 'aborted'
  | 'exception'
  | (string & {})

export interface StageFailure {
  /** Stage identifier (e.g. `gc.liveness`, `canary.promote_oob`, `v9.policy_model`). */
  readonly stage: string
  /** Stable machine reason code. */
  readonly code: StageFailureCode
  /** Error constructor name (e.g. `Error`, `SqliteError`) — never the raw message. */
  readonly errorName: string
  /**
   * Bounded human-readable message for local diagnostics. Never forward this into product
   * telemetry or run events without redaction: use `stageFailureTelemetry()` instead.
   */
  readonly message: string
  /** Whether the failure class is transient (retryable later, e.g. SQLITE_BUSY). */
  readonly transient: boolean
  /** How many attempts were made before giving up (>= 1). */
  readonly attempts: number
}

export interface StageOk<T> {
  readonly status: 'ok'
  readonly stage: string
  readonly value: T
  readonly attempts: number
}

export interface StageDegraded<T> {
  readonly status: 'degraded'
  readonly stage: string
  readonly value: T
  readonly failures: readonly StageFailure[]
}

export interface StageFault {
  readonly status: 'fault'
  readonly stage: string
  readonly failure: StageFailure
}

export type StageResult<T> = StageOk<T> | StageDegraded<T> | StageFault

const MAX_FAILURE_MESSAGE_CHARS = 240

export function stageOk<T>(stage: string, value: T, attempts = 1): StageOk<T> {
  return { status: 'ok', stage, value, attempts }
}

export function stageFault(stage: string, failure: StageFailure | unknown, attempts = 1): StageFault {
  return { status: 'fault', stage, failure: isStageFailure(failure) ? failure : toStageFailure(stage, failure, attempts) }
}

export function isStageFailure(value: unknown): value is StageFailure {
  if (!value || typeof value !== 'object') return false
  const rec = value as Record<string, unknown>
  return typeof rec.stage === 'string' && typeof rec.code === 'string' && typeof rec.attempts === 'number'
    && typeof rec.transient === 'boolean' && typeof rec.errorName === 'string'
}

/** True when `error` is a transient SQLite lock (`SQLITE_BUSY` / `SQLITE_LOCKED` / "database is locked"). */
export function isSqliteBusyError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return typeof error === 'string' && /SQLITE_BUSY|SQLITE_LOCKED|database is locked|database table is locked/i.test(error)
  const rec = error as { code?: unknown; errcode?: unknown; errstr?: unknown; message?: unknown }
  if (rec.code === 'SQLITE_BUSY' || rec.code === 'SQLITE_LOCKED') return true
  // node:sqlite surfaces the primary result code on `errcode` (5 = BUSY, 6 = LOCKED, extended codes keep the low byte).
  if (typeof rec.errcode === 'number' && ((rec.errcode & 0xff) === 5 || (rec.errcode & 0xff) === 6)) return true
  const text = `${typeof rec.errstr === 'string' ? rec.errstr : ''} ${typeof rec.message === 'string' ? rec.message : ''}`
  return /SQLITE_BUSY|SQLITE_LOCKED|database is locked|database table is locked/i.test(text)
}

/** Classify any thrown value into a structured, bounded `StageFailure`. */
export function toStageFailure(
  stage: string,
  error: unknown,
  attempts = 1,
  overrides: { code?: StageFailureCode; transient?: boolean } = {},
): StageFailure {
  if (isStageFailure(error)) return { ...error, stage, attempts: Math.max(error.attempts, attempts) }
  const busy = isSqliteBusyError(error)
  const explicitCode = error && typeof error === 'object' && typeof (error as { stageCode?: unknown }).stageCode === 'string'
    ? (error as { stageCode: string }).stageCode
    : undefined
  const aborted = error instanceof Error && error.name === 'AbortError'
  const code = overrides.code ?? explicitCode ?? (busy ? 'sqlite_busy' : aborted ? 'aborted' : 'exception')
  const rawMessage = error instanceof Error ? error.message : typeof error === 'string' ? error : 'non-error thrown'
  return {
    stage,
    code,
    errorName: error instanceof Error ? (error.constructor?.name || error.name || 'Error') : typeof error,
    message: rawMessage.replace(/\s+/g, ' ').trim().slice(0, MAX_FAILURE_MESSAGE_CHARS),
    transient: overrides.transient ?? busy,
    attempts: Math.max(1, Math.trunc(attempts)),
  }
}

/** Error carrying an explicit stage reason code (e.g. `schema_missing`, `corrupt_reference`). */
export class StageError extends Error {
  readonly stageCode: StageFailureCode
  constructor(stageCode: StageFailureCode, message: string) {
    super(message)
    this.name = 'StageError'
    this.stageCode = stageCode
  }
}

export interface AttemptRetryPolicy {
  /** Total attempts including the first (bounded to [1, 20]). Default 1 (no retry). */
  maxAttempts?: number
  /** Which failures are retryable. Default: `isSqliteBusyError`. */
  isTransient?: (error: unknown) => boolean
  /** Linear backoff base in ms (sleep = base * attempt, capped at 100ms). Default 5. `0` disables sleeping. */
  backoffMs?: number
}

const MAX_ATTEMPTS_CAP = 20
const sleepBuffer = new Int32Array(new SharedArrayBuffer(4))

function syncSleep(ms: number): void {
  if (ms <= 0) return
  // Atomics.wait is unavailable on some restricted main threads; fall through to an immediate retry.
  try { Atomics.wait(sleepBuffer, 0, 0, ms) } catch (error) { void error }
}

/**
 * Run `fn` and capture its outcome as a `StageResult`. Transient failures (default: SQLITE_BUSY) are
 * retried up to `maxAttempts` with bounded linear backoff; any other throw becomes a `fault` immediately.
 */
export function attempt<T>(stage: string, fn: () => T, retry: AttemptRetryPolicy = {}): StageResult<T> {
  const maxAttempts = Math.min(MAX_ATTEMPTS_CAP, Math.max(1, Math.trunc(retry.maxAttempts ?? 1)))
  const isTransient = retry.isTransient ?? isSqliteBusyError
  const backoffMs = Math.max(0, retry.backoffMs ?? 5)
  for (let n = 1; ; n += 1) {
    try {
      return stageOk(stage, fn(), n)
    } catch (error) {
      const transient = isTransient(error)
      if (!transient || n >= maxAttempts) {
        return stageFault(stage, toStageFailure(stage, error, n, { transient }))
      }
      syncSleep(Math.min(100, backoffMs * n))
    }
  }
}

/** All failures recorded by a result (empty for `ok`). */
export function stageFailures(result: StageResult<unknown>): readonly StageFailure[] {
  if (result.status === 'ok') return []
  if (result.status === 'degraded') return result.failures
  return [result.failure]
}

/**
 * Explicit, visible degradation: an advisory stage fault becomes `degraded` with `fallback` as its value.
 * The failure is preserved — callers must still route `stageFailures()` into telemetry.
 */
export function degradeTo<T>(result: StageResult<T>, fallback: T): StageOk<T> | StageDegraded<T> {
  if (result.status !== 'fault') return result
  return { status: 'degraded', stage: result.stage, value: fallback, failures: [result.failure] }
}

/** Throw the captured failure (fail-closed boundary into exception-based callers). */
export function unwrapStage<T>(result: StageResult<T>): T {
  if (result.status !== 'fault') return result.value
  throw new StageFaultError(result.failure)
}

export class StageFaultError extends Error {
  readonly failure: StageFailure
  readonly stageCode: StageFailureCode
  constructor(failure: StageFailure) {
    super(`Stage ${failure.stage} failed closed (${failure.code}).`)
    this.name = 'StageFaultError'
    this.failure = failure
    this.stageCode = failure.code
  }
}

/**
 * Secret-free structured telemetry for a stage outcome: stage ids, codes, error class names, attempt
 * counts. Never includes raw messages (which may carry paths, hosts, or SQL).
 */
export function stageFailureTelemetry(result: StageResult<unknown>): {
  stage: string
  status: StageResult<unknown>['status']
  failures: Array<{ stage: string; code: string; errorName: string; transient: boolean; attempts: number }>
} {
  return {
    stage: result.stage,
    status: result.status,
    failures: stageFailures(result).map(f => ({
      stage: f.stage,
      code: f.code,
      errorName: f.errorName,
      transient: f.transient,
      attempts: f.attempts,
    })),
  }
}

/**
 * Advisory stages degrade VISIBLY: for every non-`ok` result, emit ONE secret-free structured event
 * (stage ids, reason codes, error class names — never raw messages) through `emit`, so a silently
 * missing seam (e.g. `policyLeads` / `sdlOperations`) can never masquerade as "nothing found". If the
 * sink itself fails, a token-free console line is the terminal fallback. Returns the count reported.
 */
export function reportDegradedStages(
  results: ReadonlyArray<StageResult<unknown>>,
  emit: (message: string, detail: ReturnType<typeof stageFailureTelemetry>) => unknown,
): number {
  let reported = 0
  for (const result of results) {
    if (result.status === 'ok') continue
    reported += 1
    const telemetry = stageFailureTelemetry(result)
    const codes = telemetry.failures.map(f => f.code).join(',') || 'unknown'
    const message = `Advisory stage ${telemetry.stage} degraded (${codes}); continuing without its output.`
    const sunk = attempt('stage.degradation_event', () => emit(message, telemetry))
    if (sunk.status === 'fault') console.warn(JSON.stringify({ event: 'stage.degraded', ...telemetry }))
  }
  return reported
}

/** Aggregated completeness report across every stage of a run / maintenance cycle. */
export interface RunCompletenessReport {
  /** `complete` only when every stage is `ok`. */
  readonly verdict: 'complete' | 'degraded' | 'faulted'
  readonly complete: boolean
  readonly stages: ReadonlyArray<{ stage: string; status: StageResult<unknown>['status']; codes: string[] }>
  readonly failures: readonly StageFailure[]
  /** Stage ids that faulted (callers must treat their outputs as missing, never as empty). */
  readonly faultedStages: readonly string[]
  /** Stage ids that degraded to a fallback value. */
  readonly degradedStages: readonly string[]
}

export function buildRunCompletenessReport(results: Iterable<StageResult<unknown>>): RunCompletenessReport {
  const stages: Array<{ stage: string; status: StageResult<unknown>['status']; codes: string[] }> = []
  const failures: StageFailure[] = []
  const faultedStages: string[] = []
  const degradedStages: string[] = []
  for (const result of results) {
    const fs = stageFailures(result)
    failures.push(...fs)
    stages.push({ stage: result.stage, status: result.status, codes: fs.map(f => f.code) })
    if (result.status === 'fault') faultedStages.push(result.stage)
    else if (result.status === 'degraded') degradedStages.push(result.stage)
  }
  const verdict = faultedStages.length > 0 ? 'faulted' : degradedStages.length > 0 ? 'degraded' : 'complete'
  return { verdict, complete: verdict === 'complete', stages, failures, faultedStages, degradedStages }
}

// ---------------------------------------------------------------------------------------------------
// Fail-closed redaction keyring algebra.
// ---------------------------------------------------------------------------------------------------

/**
 * Outcome of loading a redaction keyring (persona secrets, model keys, ...):
 *  - `loaded`     — at least one secret is available;
 *  - `empty`      — the source legitimately has nothing to redact (no personas / keys configured);
 *  - `load_error` — the source exists but could not be read. Redacting consumers MUST refuse.
 */
export type KeyringLoad<S> =
  | { readonly kind: 'loaded'; readonly source: string; readonly secrets: readonly S[] }
  | { readonly kind: 'empty'; readonly source: string; readonly secrets: readonly [] }
  | { readonly kind: 'load_error'; readonly source: string; readonly failure: StageFailure }

/** Load a keyring through `loader`, distinguishing a genuinely empty keyring from a load fault. */
export function loadKeyring<S>(source: string, loader: () => readonly S[]): KeyringLoad<S> {
  const result = attempt(`keyring.${source}`, loader)
  if (result.status === 'fault') {
    return { kind: 'load_error', source, failure: { ...result.failure, code: 'keyring_load_error' } }
  }
  const secrets = result.value
  return secrets.length > 0 ? { kind: 'loaded', source, secrets } : { kind: 'empty', source, secrets: [] }
}

/** Thrown when a redacting reader/exporter cannot obtain its keyring: never fall back to `secrets = []`. */
export class RedactionUnavailableError extends Error {
  readonly code = 'redaction_unavailable' as const
  readonly sources: readonly string[]
  readonly failures: readonly StageFailure[]
  constructor(failures: readonly StageFailure[], context = 'redaction') {
    const sources = [...new Set(failures.map(f => f.stage))]
    super(`Redaction keyring unavailable for ${context} (${sources.join(', ') || 'unknown source'}); refusing to emit unredacted content.`)
    this.name = 'RedactionUnavailableError'
    this.sources = sources
    this.failures = failures
  }
}

/**
 * Merge keyring loads into one secret list, throwing `RedactionUnavailableError` if ANY source failed to
 * load. Empty sources contribute nothing (legitimate), loaded sources contribute their secrets.
 */
export function requireRedactionKeyring<S>(loads: ReadonlyArray<KeyringLoad<S>>, context = 'redaction'): S[] {
  const failures: StageFailure[] = []
  const secrets: S[] = []
  for (const load of loads) {
    if (load.kind === 'load_error') failures.push(load.failure)
    else secrets.push(...load.secrets)
  }
  if (failures.length > 0) throw new RedactionUnavailableError(failures, context)
  return secrets
}

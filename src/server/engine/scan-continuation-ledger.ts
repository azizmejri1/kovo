/**
 * C26 durable `ScanContinuationLedger`: per-`(operationKey, oracle)` verification outcome fingerprints persisted in a
 * SQLite DB, so a Pass-2 / continuation scan skips pairs a previous pass already proved exhausted instead of re-burning
 * its window on them.
 *
 * Three outcome classes, with a monotone precedence (a pair never downgrades):
 *   - `confirmed`            — a kernel confirmation landed on the pair (recorded, never skipped: findings stay visible);
 *   - `exhausted_structural` — the host non-progress budget closed the pair (structural rejections, not transient);
 *   - `transient_retryable`  — a rejection that may succeed on retry (tool fault, timeout, unclassified reject).
 * Only `exhausted_structural` pairs are skipped: the worker answers a re-submission with a typed host refusal WITHOUT
 * executing it. Purely budgetary: the confirmation kernel is never consulted or bypassed here.
 *
 * Storage: `node:sqlite` with WAL + `BEGIN IMMEDIATE` upserts. A run gets one ledger per swarm blackboard
 * (`scanContinuationLedgerFor`), in-memory by default; a host that supplies a file path (`openScanContinuationLedger`)
 * makes it durable across continuation scans. Rows are bounded by the duration-scaled `maxObservations` budget; a
 * refused row is counted (`truncated`), never silent.
 */
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { resolveDurationScaledRunBudgets } from '../core/budgets/run-safety-budgets-run-scale.ts'
import { parseToolSummary } from './tools/registry.ts'

export type ContinuationOutcome = 'confirmed' | 'exhausted_structural' | 'transient_retryable'

/** Seam event emitted for every recorded outcome. */
export const CONTINUATION_OUTCOME_RECORDED_EVENT = 'continuation.outcome_recorded'
/** Seam event emitted when a re-submission of an exhausted pair is answered without executing. */
export const CONTINUATION_PAIR_SKIPPED_EVENT = 'continuation.pair_skipped'
/** Typed host refusal code of a skipped exhausted pair. */
export const CONTINUATION_EXHAUSTED_PAIR = 'continuation_exhausted_pair'
/** Host non-progress refusal code (`swarm-verify-non-progress.ts`) — a structural exhaustion of the pair. */
const NON_PROGRESS_EXHAUSTED = 'verify_non_progress_budget_exhausted'

const OUTCOME_RANK: Readonly<Record<ContinuationOutcome, number>> = {
  transient_retryable: 0,
  exhausted_structural: 1,
  confirmed: 2,
}

export interface ContinuationRecordInput {
  readonly operationKey: string
  readonly oracle: string
  readonly outcome: ContinuationOutcome
  /** Short secret-free stage / reason code (never raw bodies or probe strings). */
  readonly reasonCode?: string
}

export interface ContinuationRow {
  readonly operationKey: string
  readonly oracle: string
  readonly outcome: ContinuationOutcome
  readonly fingerprint: string
  readonly attempts: number
  readonly reasonCode: string | null
}

export interface ContinuationRecordResult {
  /** The stored outcome after precedence (may differ from the input when an earlier outcome outranks it). */
  readonly outcome: ContinuationOutcome
  readonly fingerprint: string
  /** `false` when the row cap refused a new pair (counted in `stats().truncated`). */
  readonly stored: boolean
  readonly upgraded: boolean
}

export interface ContinuationLedgerStats {
  readonly rows: number
  readonly recorded: number
  readonly skipped: number
  readonly truncated: number
  readonly maxRows: number
  readonly byOutcome: Readonly<Record<ContinuationOutcome, number>>
}

export interface ScanContinuationLedgerOptions {
  /** SQLite file path; `:memory:` (default) keeps the ledger for the run's lifetime only. */
  readonly path?: string
  /** Scan scope (target fingerprint); rows of other scopes in a shared file never leak in. */
  readonly scope?: string
  /** Planned run window / concurrency: scales the row cap via `resolveDurationScaledRunBudgets`. */
  readonly durationMin?: number
  readonly workerConcurrency?: number
  readonly now?: () => number
}

const norm = (v: string): string => v.trim().toLowerCase()

/** Stable short fingerprint of one `(scope, operationKey, oracle, outcome)` tuple. */
export function continuationFingerprint(
  scope: string,
  operationKey: string,
  oracle: string,
  outcome: ContinuationOutcome,
): string {
  return createHash('sha256')
    .update(`${scope}\0${norm(operationKey)}\0${norm(oracle)}\0${outcome}`)
    .digest('hex')
    .slice(0, 24)
}

const isOutcome = (v: unknown): v is ContinuationOutcome =>
  v === 'confirmed' || v === 'exhausted_structural' || v === 'transient_retryable'

export class ScanContinuationLedger {
  private readonly db: DatabaseSync
  private readonly scope: string
  private readonly maxRows: number
  private readonly now: () => number
  private recorded = 0
  private skipped = 0
  private truncated = 0
  private closed = false

  constructor(options: ScanContinuationLedgerOptions = {}) {
    this.db = new DatabaseSync(options.path ?? ':memory:')
    this.scope = options.scope ?? 'run'
    this.now = options.now ?? Date.now
    this.maxRows = resolveDurationScaledRunBudgets(options).budgets.maxObservations
    if (options.path && options.path !== ':memory:') this.db.exec('PRAGMA journal_mode = WAL')
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS scan_continuation_outcomes (' +
        'scope TEXT NOT NULL, operation_key TEXT NOT NULL, oracle TEXT NOT NULL, outcome TEXT NOT NULL, ' +
        'fingerprint TEXT NOT NULL, attempts INTEGER NOT NULL, reason_code TEXT, updated_at INTEGER NOT NULL, ' +
        'PRIMARY KEY (scope, operation_key, oracle))',
    )
  }

  private row(operationKey: string, oracle: string): ContinuationRow | undefined {
    const raw = this.db
      .prepare(
        'SELECT operation_key, oracle, outcome, fingerprint, attempts, reason_code FROM scan_continuation_outcomes ' +
          'WHERE scope = ? AND operation_key = ? AND oracle = ?',
      )
      .get(this.scope, norm(operationKey), norm(oracle)) as Record<string, unknown> | undefined
    if (!raw || !isOutcome(raw.outcome)) return undefined
    return {
      operationKey: String(raw.operation_key),
      oracle: String(raw.oracle),
      outcome: raw.outcome,
      fingerprint: String(raw.fingerprint),
      attempts: Number(raw.attempts),
      reasonCode: typeof raw.reason_code === 'string' ? raw.reason_code : null,
    }
  }

  private count(): number {
    const raw = this.db
      .prepare('SELECT COUNT(*) AS n FROM scan_continuation_outcomes WHERE scope = ?')
      .get(this.scope) as { n?: number } | undefined
    return Number(raw?.n ?? 0)
  }

  /** Upsert one outcome inside a `BEGIN IMMEDIATE` transaction (monotone precedence; bounded row count). */
  record(input: ContinuationRecordInput): ContinuationRecordResult {
    const opKey = norm(input.operationKey) || '*'
    const oracle = norm(input.oracle) || 'auto'
    const reason = input.reasonCode?.slice(0, 96) ?? null
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const prev = this.row(opKey, oracle)
      if (!prev && this.count() >= this.maxRows) {
        this.db.exec('COMMIT')
        this.truncated += 1
        const fingerprint = continuationFingerprint(this.scope, opKey, oracle, input.outcome)
        return { outcome: input.outcome, fingerprint, stored: false, upgraded: false }
      }
      const keep = prev && OUTCOME_RANK[prev.outcome] > OUTCOME_RANK[input.outcome]
      const outcome = keep ? prev.outcome : input.outcome
      const fingerprint = continuationFingerprint(this.scope, opKey, oracle, outcome)
      this.db
        .prepare(
          'INSERT INTO scan_continuation_outcomes (scope, operation_key, oracle, outcome, fingerprint, attempts, ' +
            'reason_code, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?) ON CONFLICT (scope, operation_key, oracle) ' +
            'DO UPDATE SET outcome = excluded.outcome, fingerprint = excluded.fingerprint, ' +
            'attempts = attempts + 1, reason_code = COALESCE(excluded.reason_code, reason_code), ' +
            'updated_at = excluded.updated_at',
        )
        .run(this.scope, opKey, oracle, outcome, fingerprint, keep ? prev.reasonCode : reason, this.now())
      this.db.exec('COMMIT')
      this.recorded += 1
      return { outcome, fingerprint, stored: true, upgraded: !!prev && prev.outcome !== outcome }
    } catch (err) {
      this.db.exec('ROLLBACK')
      throw err
    }
  }

  lookup(operationKey: string, oracle: string): ContinuationRow | undefined {
    return this.row(operationKey, oracle)
  }

  /** True when a previous pass proved the pair structurally exhausted (the only skipped class). */
  shouldSkip(operationKey: string, oracle: string): boolean {
    if (!operationKey.trim() || operationKey.trim() === '*') return false
    return this.row(operationKey, oracle)?.outcome === 'exhausted_structural'
  }

  noteSkipped(): void {
    this.skipped += 1
  }

  stats(): ContinuationLedgerStats {
    const rows = this.db
      .prepare(
        'SELECT outcome, COUNT(*) AS n FROM scan_continuation_outcomes WHERE scope = ? GROUP BY outcome',
      )
      .all(this.scope) as Array<{ outcome?: unknown; n?: number }>
    const byOutcome = { confirmed: 0, exhausted_structural: 0, transient_retryable: 0 }
    for (const r of rows) if (isOutcome(r.outcome)) byOutcome[r.outcome] = Number(r.n ?? 0)
    return {
      rows: byOutcome.confirmed + byOutcome.exhausted_structural + byOutcome.transient_retryable,
      recorded: this.recorded,
      skipped: this.skipped,
      truncated: this.truncated,
      maxRows: this.maxRows,
      byOutcome,
    }
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    this.db.close()
  }
}

/** Open a (file-backed when `path` is set) continuation ledger. */
export function openScanContinuationLedger(
  options: ScanContinuationLedgerOptions = {},
): ScanContinuationLedger {
  return new ScanContinuationLedger(options)
}

const RUN_LEDGERS = new WeakMap<object, ScanContinuationLedger>()

/** The run's continuation ledger, keyed by the run-shared swarm blackboard (one ledger per run, every worker). */
export function scanContinuationLedgerFor(runKey: object): ScanContinuationLedger {
  let ledger = RUN_LEDGERS.get(runKey)
  if (!ledger) {
    ledger = openScanContinuationLedger()
    RUN_LEDGERS.set(runKey, ledger)
  }
  return ledger
}

/**
 * Classify one verify / prove tool result into a continuation outcome (`null` for non-verdict results). Structured
 * fields only: `verified` / `confirmed`, the host non-progress block, and typed failure codes.
 */
export function classifyContinuationOutcome(
  result: string,
): { readonly outcome: ContinuationOutcome; readonly reasonCode: string } | null {
  const out = parseToolSummary(result)
  if (!out) return null
  if (out.verified === true || out.confirmed === true) return { outcome: 'confirmed', reasonCode: 'confirmed' }
  const code =
    (typeof out.failureCode === 'string' && out.failureCode) ||
    (typeof out.error === 'string' && out.error) ||
    'rejected'
  const nonProgress = out.nonProgress
  const stop =
    nonProgress !== null && typeof nonProgress === 'object'
      ? (nonProgress as { consecutiveRejections?: unknown; stopThreshold?: unknown })
      : null
  const atStop =
    !!stop &&
    typeof stop.consecutiveRejections === 'number' &&
    typeof stop.stopThreshold === 'number' &&
    stop.consecutiveRejections >= stop.stopThreshold
  if (code === NON_PROGRESS_EXHAUSTED || atStop) return { outcome: 'exhausted_structural', reasonCode: code }
  if (out.verified === false || out.confirmed === false || out.ok === false)
    return { outcome: 'transient_retryable', reasonCode: code }
  return null
}

/** Typed host refusal for a re-submitted exhausted pair (answered without executing). */
export function continuationSkipResult(operationKey: string, oracle: string): string {
  return JSON.stringify({
    ok: false,
    tool: 'verify_finding',
    verified: false,
    confirmed: false,
    error: CONTINUATION_EXHAUSTED_PAIR,
    failureCode: CONTINUATION_EXHAUSTED_PAIR,
    rejectedBy: 'host_continuation_ledger',
    pivotRequired: true,
    continuation: { operationKey, oracle, outcome: 'exhausted_structural' },
    nextHint:
      `Not executed: an earlier pass already exhausted oracle ${oracle} at ${operationKey}. Pivot to a distinct ` +
      'endpoint or vulnerability class, or call complete() so other queued units can run.',
  })
}

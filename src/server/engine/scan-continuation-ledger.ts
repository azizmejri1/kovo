/**
 * C26 durable `ScanContinuationLedger`: per-`(operationKey, oracle)` verification outcome fingerprints held in a
 * run-scoped in-memory map, so a Pass-2 / continuation scan skips pairs a previous pass already proved exhausted instead of re-burning
 * its window on them.
 *
 * Three outcome classes, with a monotone precedence (a pair never downgrades):
 *   - `confirmed`            — a kernel confirmation landed on the pair (recorded, never skipped: findings stay visible);
 *   - `exhausted_structural` — the host non-progress budget closed the pair (structural rejections, not transient);
 *   - `transient_retryable`  — a rejection that may succeed on retry (tool fault, timeout, unclassified reject).
 * Only `exhausted_structural` pairs are skipped: the worker answers a re-submission with a typed host refusal WITHOUT
 * executing it. Purely budgetary: the confirmation kernel is never consulted or bypassed here.
 *
 * Storage: a pure in-memory `Map` (no native handle, nothing to close). A run gets one ledger per swarm blackboard
 * (`scanContinuationLedgerFor`, `WeakMap`-keyed), shared by every worker so a later pass / sibling worker of the run
 * skips exhausted pairs; the rows are released with the blackboard. Rows are bounded by
 * `CONTINUATION_LEDGER_MAX_ROWS`; a refused row is counted (`truncated`) and reported (`stored: false`), never silent.
 */
import { createHash } from 'node:crypto'
import { CONTINUATION_LEDGER_MAX_ROWS } from '../core/budgets/run-safety-budgets-run-scale.ts'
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

interface ContinuationRow {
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
  /** `false` when the row cap refused a new pair (surfaced as `stored: false` on the recorded seam event). */
  readonly stored: boolean
  readonly upgraded: boolean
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
  private readonly scope = 'run'
  private readonly maxRows = CONTINUATION_LEDGER_MAX_ROWS
  /** Pure in-memory rows keyed by normalized `(operationKey, oracle)`; released with the ledger (no native handle). */
  private readonly rows = new Map<string, ContinuationRow>()

  private static key(operationKey: string, oracle: string): string {
    return `${norm(operationKey)}\0${norm(oracle)}`
  }

  private row(operationKey: string, oracle: string): ContinuationRow | undefined {
    return this.rows.get(ScanContinuationLedger.key(operationKey, oracle))
  }

  /** Upsert one outcome (monotone precedence; bounded row count). */
  record(input: ContinuationRecordInput): ContinuationRecordResult {
    const opKey = norm(input.operationKey) || '*'
    const oracle = norm(input.oracle) || 'auto'
    const reason = input.reasonCode ?? null
    const prev = this.row(opKey, oracle)
    if (!prev && this.rows.size >= this.maxRows) {
      const fingerprint = continuationFingerprint(this.scope, opKey, oracle, input.outcome)
      return { outcome: input.outcome, fingerprint, stored: false, upgraded: false }
    }
    const keep = !!prev && OUTCOME_RANK[prev.outcome] > OUTCOME_RANK[input.outcome]
    const outcome = keep && prev ? prev.outcome : input.outcome
    const fingerprint = continuationFingerprint(this.scope, opKey, oracle, outcome)
    this.rows.set(ScanContinuationLedger.key(opKey, oracle), {
      operationKey: opKey,
      oracle,
      outcome,
      fingerprint,
      attempts: (prev?.attempts ?? 0) + 1,
      reasonCode: (keep ? null : reason) ?? prev?.reasonCode ?? null,
    })
    return { outcome, fingerprint, stored: true, upgraded: !!prev && prev.outcome !== outcome }
  }

  /** True when a previous pass proved the pair structurally exhausted (the only skipped class). */
  shouldSkip(operationKey: string, oracle: string): boolean {
    if (!operationKey.trim() || operationKey.trim() === '*') return false
    return this.row(operationKey, oracle)?.outcome === 'exhausted_structural'
  }
}

const RUN_LEDGERS = new WeakMap<object, ScanContinuationLedger>()

/** The run's continuation ledger, keyed by the run-shared swarm blackboard (one ledger per run, every worker). */
export function scanContinuationLedgerFor(runKey: object): ScanContinuationLedger {
  let ledger = RUN_LEDGERS.get(runKey)
  if (!ledger) {
    ledger = new ScanContinuationLedger()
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
  if (out.verified === true || out.confirmed === true)
    return { outcome: 'confirmed', reasonCode: 'confirmed' }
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
  if (code === NON_PROGRESS_EXHAUSTED || atStop)
    return { outcome: 'exhausted_structural', reasonCode: code }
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

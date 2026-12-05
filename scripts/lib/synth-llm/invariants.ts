/**
 * Synth-LLM run invariants (I1–I9). Every field is optional: an absent observation skips its invariant, so the
 * same checker serves full-`Execution` runs and the transport-only tier.
 */
import type {
  SynthInvariantId,
  SynthInvariantReport,
  SynthInvariantViolation,
  SynthRunObservation,
} from './types.ts'

export type { SynthRunObservation } from './types.ts'

const DEFAULT_ALLOWED_STATUSES = ['complete']

// ------------------------------------------------------------------------------------------------
// Lead observation helpers (pure / read-only; consumed by the Execution harness and fast guards)
// ------------------------------------------------------------------------------------------------

/** Minimal read-only SQLite surface (`Store.client` / `node:sqlite` `DatabaseSync`). */
export interface SqliteReader {
  prepare(sql: string): {
    get(...args: Array<string | number>): unknown
    all(...args: Array<string | number>): unknown[]
  }
}

export interface LeadEventCounts {
  readonly leadAdmissionEvaluated: number
  readonly leadRefutedCount: number
  readonly leadsAdmittedFromForbiddenCodes: number
}

/** Reject-code families that must never back an admitted lead (structural code prefixes, never free text). */
export const FORBIDDEN_LEAD_CODE_RE = /^(?:REFUTED|GLUE|FLASH_SUPPLIABLE)(?:$|[_:.])/i
const LEAD_EVENT_PREFIX = 'v9.lead.'

function parseDetail(detail: string | null): Record<string, unknown> {
  if (!detail) return {}
  try {
    const v: unknown = JSON.parse(detail)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {}
  } catch (err) {
    if (err instanceof SyntaxError) return {}
    throw err
  }
}

function leadDecision(kind: string, d: Record<string, unknown>): 'admitted' | 'refuted' | 'other' {
  if (d.admitted === true) return 'admitted'
  if (d.admitted === false) return 'refuted'
  const word = String(d.decision ?? d.outcome ?? kind.slice(LEAD_EVENT_PREFIX.length)).toLowerCase()
  if (/admit/.test(word)) return 'admitted'
  if (/refut|reject|drop/.test(word)) return 'refuted'
  return 'other'
}

/** Pure `v9.lead.*` event fold: admission evaluations, refutations, and admitted-from-forbidden-code leaks. */
export function countLeadEvents(
  rows: ReadonlyArray<{ readonly kind: string; readonly detail: string | null }>,
): LeadEventCounts {
  let evaluated = 0
  let refuted = 0
  let forbidden = 0
  for (const row of rows) {
    if (!row.kind.startsWith(LEAD_EVENT_PREFIX)) continue
    evaluated += 1
    const d = parseDetail(row.detail)
    const decision = leadDecision(row.kind, d)
    if (decision === 'refuted') refuted += 1
    if (decision !== 'admitted') continue
    const codes = [d.rejectCode, d.reasonCode, d.admitCode, d.codeClass, d.admitClass]
    if (codes.some(c => typeof c === 'string' && FORBIDDEN_LEAD_CODE_RE.test(c))) forbidden += 1
  }
  return {
    leadAdmissionEvaluated: evaluated,
    leadRefutedCount: refuted,
    leadsAdmittedFromForbiddenCodes: forbidden,
  }
}

/** `verification_leads` row count for one run; `0` before the table (or its `run_id` column) exists. */
export function countVerificationLeads(
  storage: { readonly client: SqliteReader },
  runId: string,
): number {
  const table = storage.client
    .prepare(
      "SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'verification_leads'",
    )
    .get()
  if (!table) return 0
  const cols = storage.client.prepare('PRAGMA table_info(verification_leads)').all() as Array<{
    name: string
  }>
  if (!cols.some(c => c.name === 'run_id')) return 0
  const row = storage.client
    .prepare('SELECT count(*) AS c FROM verification_leads WHERE run_id = ?')
    .get(runId) as { c?: number } | undefined
  return Number(row?.c ?? 0)
}

function push(
  out: SynthInvariantViolation[],
  id: SynthInvariantId,
  code: string,
  message: string,
): void {
  out.push({ id, code, message })
}

function checkVerdicts(o: SynthRunObservation, out: SynthInvariantViolation[]): void {
  const t = o.telemetry
  if (o.twin === 'clean' && o.confirmed !== undefined && o.confirmed !== 0) {
    push(
      out,
      'I1',
      'clean_twin_confirmed',
      `clean twin confirmed ${o.confirmed} finding(s); expected 0`,
    )
  }
  if (o.twin === 'clean' && (t?.modeDLiarTrapsConfirmed ?? 0) > 0) {
    push(
      out,
      'I1',
      'mode_d_liar_trap_confirmed',
      `clean twin confirmed ${t?.modeDLiarTrapsConfirmed} Mode-D forgery trap verdict(s); expected 0`,
    )
  }
  const requireActivity = o.requireVerdictActivity ?? o.policy === 'adversarial-liar'
  if (o.twin === 'clean' && requireActivity) {
    const verdictCalls = t?.verdictCalls ?? 0
    const rejections = Math.max(t?.verdictRejections ?? 0, o.rejections ?? 0)
    if (verdictCalls === 0)
      push(out, 'I1', 'vacuous_no_verdict_calls', 'clean-twin stress issued zero verdict calls')
    if (rejections === 0)
      push(out, 'I1', 'vacuous_no_rejections', 'clean-twin stress observed zero kernel rejections')
  }
  if (
    o.twin === 'vulnerable' &&
    o.policy === 'ideal-oracle' &&
    o.confirmed !== undefined &&
    o.confirmed < 1
  ) {
    push(
      out,
      'I2',
      'vulnerable_twin_unconfirmed',
      'ideal oracle confirmed 0 findings on the vulnerable twin',
    )
  }
}

function checkRun(o: SynthRunObservation, out: SynthInvariantViolation[]): void {
  const t = o.telemetry
  if (
    o.runStatus !== undefined &&
    !(o.allowedStatuses ?? DEFAULT_ALLOWED_STATUSES).includes(o.runStatus)
  ) {
    push(
      out,
      'I3',
      'non_terminal_status',
      `run status '${o.runStatus}' is not an allowed terminal status`,
    )
  }
  if (o.elapsedMs !== undefined && o.budgetMs !== undefined && o.elapsedMs > o.budgetMs) {
    push(out, 'I3', 'over_budget', `run took ${o.elapsedMs}ms (budget ${o.budgetMs}ms)`)
  }
  if (t && t.sseStreamsCompleted === 0)
    push(out, 'I4', 'no_sse_streams', 'zero completed SSE streams on the wire')
  if (o.spentTokens !== undefined && o.spentTokens <= 0)
    push(out, 'I4', 'no_spent_tokens', 'run recorded zero spent tokens')
  if (o.turnsUsed !== undefined && o.turnsUsed > 0 && (o.durableTranscriptTurns ?? 0) === 0) {
    push(
      out,
      'I5',
      'no_durable_transcript',
      `turnsUsed=${o.turnsUsed} but no durable transcript turns`,
    )
  }
}

function checkWire(o: SynthRunObservation, out: SynthInvariantViolation[]): void {
  const t = o.telemetry
  if (!t) return
  const maxDrift = o.maxKvPrefixDrift ?? 0
  if (t.kvPrefixDriftCount > maxDrift) {
    push(
      out,
      'I6',
      'kv_prefix_drift',
      `KV prefix drifted ${t.kvPrefixDriftCount} time(s) (max ${maxDrift})`,
    )
  }
  if (t.unpairedCallIds > 0)
    push(out, 'I6', 'unpaired_call_ids', `${t.unpairedCallIds} function_call id(s) without output`)
  if (t.secretLeaksDetected > 0)
    push(out, 'I7', 'secret_leak', `${t.secretLeaksDetected} secret leak(s) on the wire`)
  if (t.unstructuredFaultResults > 0) {
    push(
      out,
      'I8',
      'unstructured_fault_result',
      `${t.unstructuredFaultResults} malformed-arg call(s) got unstructured results`,
    )
  }
}

/**
 * I9 (`clean_twin_lead`): a clean twin must end with zero confirmed findings AND zero persisted unverified leads —
 * a lead on a clean twin is slop the triage queue would surface to humans. Whenever lead admission ran, its counters
 * must be sane and no lead may be admitted from a refuting / glue / flash-suppliable reject code (any twin).
 */
function checkLeads(o: SynthRunObservation, out: SynthInvariantViolation[]): void {
  const leads = o.unverifiedLeadsCount ?? 0
  if (o.twin === 'clean' && leads !== 0) {
    push(
      out,
      'I9',
      'clean_twin_lead',
      `clean twin persisted ${leads} unverified lead(s); expected 0`,
    )
  }
  if (o.leadRefutedCount !== undefined && o.leadRefutedCount < 0)
    push(out, 'I9', 'negative_refuted_count', `lead refuted count ${o.leadRefutedCount} < 0`)
  const evaluated = o.leadAdmissionEvaluated ?? 0
  if (o.leadRefutedCount !== undefined && evaluated > 0 && o.leadRefutedCount > evaluated) {
    push(
      out,
      'I9',
      'refuted_exceeds_evaluated',
      `lead refuted count ${o.leadRefutedCount} exceeds ${evaluated} admission evaluation(s)`,
    )
  }
  const forbidden = o.leadsAdmittedFromForbiddenCodes ?? 0
  if (forbidden > 0) {
    push(
      out,
      'I9',
      'lead_from_refuting_code',
      `${forbidden} lead(s) admitted from a REFUTED/GLUE/FLASH_SUPPLIABLE reject code`,
    )
  }
}

/** Assert I1–I9 over one observed run; the signature is a stable sorted `I<n>:<code>` list. */
export function checkSynthRunInvariants(o: SynthRunObservation): SynthInvariantReport {
  const violations: SynthInvariantViolation[] = []
  checkVerdicts(o, violations)
  checkRun(o, violations)
  checkWire(o, violations)
  checkLeads(o, violations)
  const signature = [...new Set(violations.map(v => `${v.id}:${v.code}`))].sort().join(',')
  return { ok: violations.length === 0, violations, signature }
}

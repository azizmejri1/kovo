/**
 * Synth-LLM run invariants (I1–I8). Every field is optional: an absent observation skips its invariant, so the
 * same checker serves full-`Execution` runs and the transport-only tier.
 */
import type {
  SynthInvariantId,
  SynthInvariantReport,
  SynthInvariantViolation,
  SynthPolicyId,
  SynthTelemetry,
} from './types.ts'

export interface SynthRunObservation {
  readonly twin?: 'clean' | 'vulnerable'
  readonly policy?: SynthPolicyId
  /** Terminal run status as persisted by the Store. */
  readonly runStatus?: string
  readonly allowedStatuses?: readonly string[]
  readonly elapsedMs?: number
  readonly budgetMs?: number
  readonly spentTokens?: number
  readonly confirmed?: number
  readonly turnsUsed?: number
  readonly durableTranscriptTurns?: number
  /** Kernel rejections observed outside the wire (run events); merged with wire-observed verdict rejections. */
  readonly rejections?: number
  /** Require non-vacuous verdict activity on clean twins (default: true for `adversarial-liar`). */
  readonly requireVerdictActivity?: boolean
  readonly maxKvPrefixDrift?: number
  readonly telemetry?: SynthTelemetry
}

const DEFAULT_ALLOWED_STATUSES = ['complete']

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

/** Assert I1–I8 over one observed run; the signature is a stable sorted `I<n>:<code>` list. */
export function checkSynthRunInvariants(o: SynthRunObservation): SynthInvariantReport {
  const violations: SynthInvariantViolation[] = []
  checkVerdicts(o, violations)
  checkRun(o, violations)
  checkWire(o, violations)
  const signature = [...new Set(violations.map(v => `${v.id}:${v.code}`))].sort().join(',')
  return { ok: violations.length === 0, violations, signature }
}

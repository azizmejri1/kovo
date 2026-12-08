/**
 * Canonical, fail-closed `DispatchOutcome` discriminated union + `.kovo-handoff.json` v2 schema.
 *
 * A dispatch violation carries typed `signals` (`{ kind, detail }`, kinds in SIGNAL_KINDS) built by
 * `violationSignal`; the human-readable `reason` string is rendered from them for display ONLY and is
 * never parsed back. `classifyDispatchOutcome(facts)` folds the signals into exactly one `stopKind`;
 * consumers (`kovo-dispatch` synthetic retry, summary-time salvage, rescued remote handoffs) read
 * records through `parseHandoffRecord(raw)` and switch on `stopKind` — a legacy v1 / unknown / corrupt
 * record is never retried or salvaged.
 * No imports from the other dispatch modules (they import this one).
 */

/**
 * @typedef {'clean' | 'safety_stop' | 'model_downgrade' | 'transient_synthetic' | 'pre_routed'
 *   | 'fallback_credit' | 'oom' | 'cli_error'} StopKind
 * @typedef {'model_mismatch' | 'safety_stops' | 'fallback_credit' | 'refusal' | 'is_error' | 'result_error'
 *   | 'spawn_error' | 'exit' | 'signal' | 'no_result' | 'aborted'} SignalKind
 * @typedef {{ kind: SignalKind, detail: Readonly<Record<string, unknown>> }} ViolationSignal
 * @typedef {{
 *   schemaVersion: 2, stopKind: StopKind, exitCode: number, salvageEligible: boolean, retryable: boolean,
 *   safetyStops: number, modelMismatch: number, fallbackCredit: unknown, retried: boolean,
 *   stopClass: 'safety-stop' | 'refusal' | 'model-downgrade' | 'fallback-credit' | null, reasons: string[],
 * }} DispatchOutcome
 */

export const HANDOFF_SCHEMA_VERSION = 2
/** @type {readonly StopKind[]} */
export const STOP_KINDS = Object.freeze([
  'clean',
  'safety_stop',
  'model_downgrade',
  'transient_synthetic',
  'pre_routed',
  'fallback_credit',
  'oom',
  'cli_error',
])
/** @type {readonly SignalKind[]} */
export const SIGNAL_KINDS = Object.freeze([
  'model_mismatch',
  'safety_stops',
  'fallback_credit',
  'refusal',
  'is_error',
  'result_error',
  'spawn_error',
  'exit',
  'signal',
  'no_result',
  'aborted',
])
export const OUTCOME_EXIT_CODES = Object.freeze({ clean: 0, handoff: 42, oom: 137 })
/** The gateway placeholder model id a transient `<synthetic>` frame reports. */
export const SYNTHETIC_MODEL = '<synthetic>'

const KIND_SET = new Set(STOP_KINDS)
const SIGNAL_SET = new Set(SIGNAL_KINDS)
// Frame-level `is_error` / `result-error` subtypes (a single typed field, never a joined reason string).
const REFUSAL_SUBTYPE_RE = /refus|safety|policy/i
const NON_TRANSIENT_SUBTYPE_RE = /refus|safety|policy|max_turns/i
const TRANSIENT_KINDS = new Set(['no_result', 'spawn_error', 'exit'])

const finite = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)

const RENDER = {
  model_mismatch: d => `model-mismatch:${d.where}:${d.model}`,
  safety_stops: d => `safety_stops:${d.count}`,
  fallback_credit: () => 'fallback_credit',
  refusal: () => 'stop_reason:refusal',
  is_error: d => `is_error:${d.subtype}`,
  result_error: d => `result-error:${d.subtype}`,
  spawn_error: d => `claude-spawn-error:${d.code}`,
  exit: d => `claude-exit:${d.code}`,
  signal: d => `claude-signal:${d.signal}`,
  no_result: () => 'claude-no-result-frame',
  aborted: () => 'dispatcher-aborted',
}

/** Build one typed, frozen violation signal; an unknown kind throws (no silent untyped reasons). */
export function violationSignal(kind, detail = {}) {
  if (!SIGNAL_SET.has(kind))
    throw new TypeError(`unknown dispatch violation signal kind: ${String(kind)}`)
  return Object.freeze({ kind, detail: Object.freeze({ ...detail }) })
}

/** Display-only text for one signal (the legacy reason token). */
export const renderSignal = s => RENDER[s.kind](s.detail)

/** A violation `{ reason, signals }`: `reason` is the comma-joined display text of `signals`. */
export function makeViolation(signals) {
  const list = Object.freeze([...signals])
  return { reason: list.map(renderSignal).join(', '), signals: list }
}

const isRefusal = s =>
  s.kind === 'refusal' ||
  ((s.kind === 'is_error' || s.kind === 'result_error') &&
    REFUSAL_SUBTYPE_RE.test(String(s.detail.subtype)))

/**
 * True when every signal is a transient CLI/network failure worth ONE retry (non-refusal / non-max-turns
 * `is_error`, no result frame, spawn error, non-zero exit) and `safetyStops === 0`.
 */
export function isTransientViolation(violation, { safetyStops = 0 } = {}) {
  const signals = Array.isArray(violation?.signals) ? violation.signals : []
  if (signals.length === 0 || (finite(safetyStops) ?? 0) !== 0) return false
  return signals.every(
    s =>
      TRANSIENT_KINDS.has(s.kind) ||
      (s.kind === 'is_error' && !NON_TRANSIENT_SUBTYPE_RE.test(String(s.detail.subtype))),
  )
}

/** Variant -> process exit code (total over STOP_KINDS; an unknown variant throws). */
export function exitCodeForOutcome(outcome) {
  const kind = outcome?.stopKind
  if (!KIND_SET.has(kind)) throw new TypeError(`unknown dispatch stopKind: ${String(kind)}`)
  if (kind === 'clean') return OUTCOME_EXIT_CODES.clean
  if (kind === 'oom') return OUTCOME_EXIT_CODES.oom
  // cli_error (persistent transient failure / max-turns / signal) keeps the exit-42 escalation ladder.
  return OUTCOME_EXIT_CODES.handoff
}

/** Strict variant predicate: salvage ONLY a genuine safety stop authored entirely by the expected model. */
const salvageFor = (stopKind, modelMismatch) => stopKind === 'safety_stop' && modelMismatch === 0

const STOP_CLASS = {
  model_downgrade: 'model-downgrade',
  transient_synthetic: 'model-downgrade',
  fallback_credit: 'fallback-credit',
}

function pickStopKind({ oom, preRouted, signals, safetyStops, fallbackCredit, retried }) {
  if (oom) return { stopKind: 'oom', stopClass: null }
  if (preRouted) return { stopKind: 'pre_routed', stopClass: null }
  if (signals.length === 0) return { stopKind: 'clean', stopClass: null }
  if (safetyStops > 0 || signals.some(s => s.kind === 'safety_stops'))
    return { stopKind: 'safety_stop', stopClass: 'safety-stop' }
  if (signals.some(isRefusal)) return { stopKind: 'safety_stop', stopClass: 'refusal' }
  const mismatches = signals.filter(s => s.kind === 'model_mismatch')
  if (mismatches.length > 0) {
    const synthetic =
      !retried &&
      fallbackCredit == null &&
      mismatches.length === signals.length &&
      mismatches.every(s => s.detail.where === 'assistant' && s.detail.model === SYNTHETIC_MODEL)
    const stopKind = synthetic ? 'transient_synthetic' : 'model_downgrade'
    return { stopKind, stopClass: STOP_CLASS[stopKind] }
  }
  if (fallbackCredit != null || signals.some(s => s.kind === 'fallback_credit'))
    return { stopKind: 'fallback_credit', stopClass: STOP_CLASS.fallback_credit }
  return { stopKind: 'cli_error', stopClass: null }
}

/**
 * Pure fold of dispatch facts into one frozen `DispatchOutcome`.
 * facts: `{ signals?, safetyStops?, fallbackCredit?, retried?, oom?, preRouted? }`. A non-finite
 * `safetyStops` on a violation fails closed to `safety_stop` (never salvageable when mixed with mismatches).
 * @returns {Readonly<DispatchOutcome>}
 */
export function classifyDispatchOutcome(facts = {}) {
  const signals = Array.isArray(facts.signals) ? facts.signals : []
  for (const s of signals) {
    if (!SIGNAL_SET.has(s?.kind))
      throw new TypeError(`unknown dispatch violation signal kind: ${String(s?.kind)}`)
  }
  const rawStops = facts.safetyStops ?? 0
  const safetyStops = finite(rawStops) ?? Number.POSITIVE_INFINITY
  const fallbackCredit = facts.fallbackCredit ?? null
  const retried = facts.retried === true
  const modelMismatch = signals.filter(s => s.kind === 'model_mismatch').length
  const { stopKind, stopClass } = pickStopKind({
    oom: facts.oom === true,
    preRouted: facts.preRouted === true,
    signals,
    safetyStops,
    fallbackCredit,
    retried,
  })
  const outcome = {
    schemaVersion: HANDOFF_SCHEMA_VERSION,
    stopKind,
    exitCode: 0,
    salvageEligible: salvageFor(stopKind, modelMismatch),
    retryable: stopKind === 'transient_synthetic',
    safetyStops: Number.isFinite(safetyStops) ? safetyStops : -1,
    modelMismatch,
    fallbackCredit,
    retried,
    stopClass,
    reasons: Object.freeze(signals.map(renderSignal)),
  }
  outcome.exitCode = exitCodeForOutcome(outcome)
  return Object.freeze(outcome)
}

/** The v2 fields a `.kovo-handoff.json` record carries for `outcome`. */
export function handoffOutcomeFields(outcome) {
  return {
    schemaVersion: outcome.schemaVersion,
    stopKind: outcome.stopKind,
    salvageEligible: outcome.salvageEligible,
    retryable: outcome.retryable,
    modelMismatch: outcome.modelMismatch,
    reasons: [...outcome.reasons],
  }
}

const reject = (why, extra = {}) =>
  Object.freeze({
    ok: false,
    why,
    stopKind: null,
    salvageEligible: false,
    retryable: false,
    ...extra,
  })

/**
 * Fail-closed read of a handoff record (JSON text or parsed value). -> frozen
 * `{ ok, why, stopKind, salvageEligible, retryable, safetyStops?, modelMismatch?, fallbackCredit?, record? }`.
 * Only a `schemaVersion === 2` record with a known `stopKind` and well-typed counters parses; the
 * eligibility flags are RE-DERIVED from the variant (a tampered `salvageEligible: true` never sticks).
 * A legacy v1 record (no schemaVersion) is `ok: false, why: 'handoff-legacy-v1'` — its free-text
 * `reason` is never inspected.
 */
export function parseHandoffRecord(raw) {
  if (raw == null) return reject('handoff-missing')
  let record = raw
  if (typeof raw === 'string') {
    try {
      record = JSON.parse(raw)
    } catch {
      return reject('handoff-unreadable')
    }
  }
  if (!record || typeof record !== 'object' || Array.isArray(record))
    return reject('handoff-unreadable')
  if (record.schemaVersion === undefined) return reject('handoff-legacy-v1')
  if (record.schemaVersion !== HANDOFF_SCHEMA_VERSION) return reject('handoff-unknown-schema')
  if (!KIND_SET.has(record.stopKind)) return reject('handoff-unknown-stop-kind')
  const safetyStops = finite(record.safetyStops)
  const modelMismatch = record.modelMismatch
  if (safetyStops === null || safetyStops < 0) return reject('handoff-invalid-safety-stops')
  if (!Number.isInteger(modelMismatch) || modelMismatch < 0)
    return reject('handoff-invalid-model-mismatch')
  const { stopKind } = record
  const fallbackCredit = record.fallbackCredit ?? null
  // Cross-field consistency: a variant that contradicts its own counters is corrupt, not trusted.
  if (
    stopKind === 'transient_synthetic' &&
    (safetyStops > 0 || fallbackCredit != null || modelMismatch === 0)
  )
    return reject('handoff-inconsistent', { stopKind })
  if (stopKind === 'clean' || stopKind === 'oom')
    return reject('handoff-not-a-handoff', { stopKind })
  return Object.freeze({
    ok: true,
    why: 'handoff-ok',
    stopKind,
    salvageEligible: salvageFor(stopKind, modelMismatch),
    retryable: stopKind === 'transient_synthetic',
    safetyStops,
    modelMismatch,
    fallbackCredit,
    record,
  })
}

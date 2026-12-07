/**
 * Per-unit `verify_finding` non-progress budget for swarm workers.
 *
 * A single hunter can burn a whole run window re-submitting the same rejected verification with a slightly varied
 * trace (evading the identical-script loop guard) while every other queued unit starves. This tracker counts
 * consecutive rejections per normalized `(oracle, endpoint)` inside ONE worker:
 *   - at `VERIFY_NON_PROGRESS_PIVOT_THRESHOLD` rejections each further reject result carries `pivotRequired: true`, a
 *     structured `nonProgress` block and a pivot `nextHint` (`swarm.verify.non_progress_pivot`);
 *   - at `VERIFY_NON_PROGRESS_STOP_THRESHOLD` rejections further calls on that pair are answered by the host with the
 *     typed `verify_non_progress_budget_exhausted` guard WITHOUT executing (`swarm.verify.non_progress_capped`).
 * A confirmation resets its pair; a different `(oracle, endpoint)` pair keeps its own fresh count. The endpoint is the
 * cited trace's terminal operation shape (Mode B script run > Mode A exchange ids > Mode C reproducer, matching the
 * tool's own precedence); a Mode D script (no host-recorded endpoint) is scoped to the worker's unit (`*`).
 * Every host-observed verdict (and every budget-exhausted refusal) is also relayed to the optional `onVerdict` sink: the
 * worker's finite turn lease (`swarm-turn-leases.ts`) counts consecutive non-confirming verdicts across ALL pairs of
 * the unit and trips the unit-wide circuit breaker.
 * Purely advisory/budgetary: the confirmation kernel is never consulted or bypassed here.
 */
import {
  VERIFY_NON_PROGRESS_PIVOT_THRESHOLD,
  VERIFY_NON_PROGRESS_STOP_THRESHOLD,
} from '../run-safety-budgets.ts'
import { operationShapeKey } from './swarm-unverified-guard.ts'
import { parseToolSummary } from './tools/registry.ts'

export const VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED = 'verify_non_progress_budget_exhausted'
export const VERIFY_NON_PROGRESS_PIVOT_EVENT = 'swarm.verify.non_progress_pivot'
export const VERIFY_NON_PROGRESS_CAPPED_EVENT = 'swarm.verify.non_progress_capped'
/** Endpoint label for a trace with no host-recorded endpoint (Mode D script): the worker's unit as a whole. */
export const UNIT_SCOPE_ENDPOINT = '*'

export interface VerifyNonProgressCall {
  readonly tool: string
  readonly [arg: string]: unknown
}

export interface VerifyNonProgressThresholds {
  readonly pivot: number
  readonly stop: number
}

export interface VerifyNonProgressTracker {
  /** Pre-dispatch: the typed budget-exhausted guard result for an exhausted pair, else `null` (execute normally). */
  precheck(call: VerifyNonProgressCall): string | null
  /** Post-dispatch: records the outcome and returns the tool result, pivot-annotated once the pair is over budget. */
  observe(call: VerifyNonProgressCall, result: string): string
}

type SeamEmitter = (kind: string, detail: Readonly<Record<string, unknown>>) => void

const str = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() ? v.trim() : undefined
const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim().length > 0) : []

/** `origin METHOD /shape` with concrete ids, query string and fragment folded away. */
function endpointLabel(origin: unknown, method: unknown, path: unknown): string | undefined {
  const p = str(path)
  if (!p) return undefined
  const objectPath = p.split('?')[0]!.split('#')[0]!
  const shape = operationShapeKey(str(method) ?? 'GET', objectPath || '/')
  const o = str(origin)?.toLowerCase()
  return o ? `${o} ${shape}` : shape
}

function resolveThresholds(
  input?: Partial<VerifyNonProgressThresholds>,
): VerifyNonProgressThresholds {
  const pivot = Math.max(1, Math.floor(input?.pivot ?? VERIFY_NON_PROGRESS_PIVOT_THRESHOLD))
  const stop = Math.max(pivot, Math.floor(input?.stop ?? VERIFY_NON_PROGRESS_STOP_THRESHOLD))
  return { pivot, stop }
}

/** Unit-wide verdict sink (`true` = kernel confirmation, `false` = non-confirming verdict or refused retry). */
export type VerifyVerdictSink = (confirmed: boolean) => void

export function createVerifyNonProgressTracker(
  emit: SeamEmitter,
  thresholdOverrides?: Partial<VerifyNonProgressThresholds>,
  onVerdict?: VerifyVerdictSink,
): VerifyNonProgressTracker {
  const { pivot, stop } = resolveThresholds(thresholdOverrides)
  /** Host-recorded exchange id -> endpoint label (from this worker's `http_send` / `run_sandbox_script` results). */
  const exchangeEndpoints = new Map<string, string>()
  /** `run_sandbox_script` run id -> its terminal exchange's endpoint label. */
  const scriptRunEndpoints = new Map<string, string>()
  /** `oracle|endpoint` -> consecutive rejections without a confirmation. */
  const rejections = new Map<string, number>()
  const shortCircuits = new Map<string, number>()

  const pairOf = (
    call: VerifyNonProgressCall,
  ): { oracle: string; endpoint: string; key: string } => {
    const oracle = str(call.oracle)?.toLowerCase() ?? 'auto'
    const runId = str(call.scriptRunId)
    const ids = strings(call.exchangeIds)
    const steps = strings(call.attackerSteps)
    const terminal = str(call.terminalExchangeId) ?? steps[steps.length - 1] ?? ids[ids.length - 1]
    const reproducer = Array.isArray(call.reproducer) ? (call.reproducer as unknown[]) : []
    const last = reproducer[reproducer.length - 1]
    const step =
      last !== null && typeof last === 'object' ? (last as Record<string, unknown>) : null
    const endpoint =
      (runId ? scriptRunEndpoints.get(runId) : undefined) ??
      (terminal ? exchangeEndpoints.get(terminal) : undefined) ??
      (step ? endpointLabel(step.origin, step.method, step.path) : undefined) ??
      UNIT_SCOPE_ENDPOINT
    return { oracle, endpoint, key: `${oracle}|${endpoint}` }
  }

  const recordExchanges = (call: VerifyNonProgressCall, out: Record<string, unknown>): void => {
    if (call.tool === 'http_send' && out.wireSent === true) {
      const id = str(out.exchangeId) ?? str(out.hostExchangeId)
      const label = endpointLabel(call.origin, call.method, call.path)
      if (id && label) exchangeEndpoints.set(id, label)
      return
    }
    if (call.tool !== 'run_sandbox_script' || !Array.isArray(out.exchanges)) return
    let terminal: string | undefined
    for (const raw of out.exchanges as unknown[]) {
      if (raw === null || typeof raw !== 'object') continue
      const e = raw as Record<string, unknown>
      const id = str(e.hostExchangeId)
      const label = endpointLabel(e.origin, e.method, e.path)
      if (!id || !label) continue
      exchangeEndpoints.set(id, label)
      terminal = label
    }
    const runId = str(out.scriptRunId)
    if (runId && terminal) scriptRunEndpoints.set(runId, terminal)
  }

  return {
    precheck(call) {
      if (call.tool !== 'verify_finding') return null
      const { oracle, endpoint, key } = pairOf(call)
      const count = rejections.get(key) ?? 0
      if (count < stop) return null
      const capped = (shortCircuits.get(key) ?? 0) + 1
      shortCircuits.set(key, capped)
      emit(VERIFY_NON_PROGRESS_CAPPED_EVENT, {
        oracle,
        endpoint,
        consecutiveRejections: count,
        stopThreshold: stop,
        shortCircuits: capped,
      })
      onVerdict?.(false)
      return JSON.stringify({
        ok: false,
        tool: 'verify_finding',
        verified: false,
        confirmed: false,
        error: VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED,
        failureCode: VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED,
        rejectedBy: 'host_non_progress_budget',
        pivotRequired: true,
        nonProgress: {
          oracle,
          endpoint,
          consecutiveRejections: count,
          pivotThreshold: pivot,
          stopThreshold: stop,
        },
        nextHint:
          `Not executed: ${count} consecutive verify_finding rejections already spent on oracle ${oracle} at ` +
          `${endpoint}. This pair is closed for this worker. Pivot to a distinct endpoint or vulnerability class, ` +
          'or call complete() so other queued units can run.',
      })
    },
    observe(call, result) {
      const out = parseToolSummary(result)
      if (!out) return result
      if (call.tool !== 'verify_finding') {
        recordExchanges(call, out)
        return result
      }
      const { oracle, endpoint, key } = pairOf(call)
      if (out.verified === true || out.confirmed === true) {
        rejections.delete(key)
        onVerdict?.(true)
        return result
      }
      if (out.verified !== false && out.confirmed !== false) return result
      onVerdict?.(false)
      const count = (rejections.get(key) ?? 0) + 1
      rejections.set(key, count)
      if (count < pivot) return result
      const failureCode = str(out.failureCode) ?? str(out.errorCode) ?? 'unknown'
      emit(VERIFY_NON_PROGRESS_PIVOT_EVENT, {
        oracle,
        endpoint,
        consecutiveRejections: count,
        pivotThreshold: pivot,
        stopThreshold: stop,
        failureCode,
      })
      const remaining = Math.max(0, stop - count)
      const priorHint = str(out.nextHint)
      const directive =
        `PIVOT REQUIRED: ${count} consecutive verify_finding rejections (${failureCode}) on oracle ${oracle} at ` +
        `${endpoint}. Stop retrying this pair with minor variations; pivot to a distinct endpoint or vulnerability ` +
        `class, or call complete() so other queued units run. ` +
        (remaining > 0
          ? `${remaining} attempt(s) left on this pair before the host refuses it.`
          : 'Further attempts on this pair will not be executed.')
      return JSON.stringify({
        ...out,
        pivotRequired: true,
        nonProgress: {
          oracle,
          endpoint,
          consecutiveRejections: count,
          pivotThreshold: pivot,
          stopThreshold: stop,
        },
        nextHint: priorHint ? `${directive} (Reject hint: ${priorHint})` : directive,
      })
    },
  }
}

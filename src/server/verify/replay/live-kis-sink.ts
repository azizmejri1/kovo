/**
 * C3-P1 Kernel-Input Snapshot sink for live v11 claim adjudication, so live scans fill `kernel_input_snapshots` in
 * `kovo.sqlite` for offline `scripts/kovo-why.ts` counterfactual diffing. It uses a per-run monotone `attemptIndex`.
 * Persistence is best-effort, and failures surface as a secret-free `v11.kis.persist_failed` event.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import type {
  V11KisPersistResult,
  V11KisSink,
  V11OracleClaim,
} from '../adjudicator/v11-claim-adjudicator.ts'
import type { KisStoreLike } from './kernel-input-snapshot.ts'

/** Minimal storage surface: structured run events (+ optional KIS table insert). */
export interface LiveKisEventSink {
  event(runId: string, kind: string, message: string, detail?: Record<string, unknown>): unknown
}

/** Per-run attempt counters, released by the run disposer. The oldest-run eviction past the cap is a backstop for runs never cleaned up. */
const MAX_TRACKED_KIS_RUNS = 1024
const kisAttemptByRun = new Map<string, number>()
registerRunDisposer('v11:live-kis-attempts', (runId: string): void => {
  kisAttemptByRun.delete(runId)
})

function nextKisAttemptIndex(runId: string): number {
  const next = kisAttemptByRun.get(runId) ?? 0
  kisAttemptByRun.delete(runId)
  kisAttemptByRun.set(runId, next + 1)
  if (kisAttemptByRun.size > MAX_TRACKED_KIS_RUNS)
    kisAttemptByRun.delete(kisAttemptByRun.keys().next().value!)
  return next
}

const hasKisStore = (store: unknown): store is KisStoreLike & Partial<LiveKisEventSink> =>
  typeof store === 'object' &&
  store !== null &&
  typeof (store as Partial<KisStoreLike>).insertKernelInputSnapshot === 'function'

/**
 * `METHOD /path/{template}` op id of a `flow_canary` claim's probe exchange (that capsule has no kernel `operationKey`
 * fallback). Other oracles return `null` so their capsules keep the kernel's protocol-aware `operationKey`.
 */
export function liveClaimOpId(
  claim: V11OracleClaim,
  recorded: readonly RecordedRequestExchange[],
): string | null {
  const probe =
    claim.oracle === 'flow_canary'
      ? recorded.find(ex => ex.exchangeId === claim.probeExchangeId)
      : undefined
  if (!probe) return null
  return `${probe.method.toUpperCase()} ${normalizePathTemplate(probe.pathAndQuery.split(/[?#]/, 1)[0] || '/')}`
}

/** KIS sink for one live adjudication attempt; `undefined` when the run store cannot persist snapshots. */
export function liveKisSink(
  store: unknown,
  runId: string,
  opId?: string | null,
): V11KisSink | undefined {
  if (!hasKisStore(store)) return undefined
  const onResult = (r: V11KisPersistResult): void => {
    if (r.saved || typeof store.event !== 'function') return
    try {
      store.event(
        runId,
        'v11.kis.persist_failed',
        `KIS ${r.oracle} snapshot not persisted: ${r.reason}`,
        {
          oracle: r.oracle,
          reason: r.reason,
          ...(r.bytes !== undefined ? { bytes: r.bytes } : {}),
          ...(r.errorName ? { errorName: r.errorName } : {}),
        },
      )
    } catch (err) {
      process.emitWarning(
        `KIS persist event failed (${err instanceof Error ? err.name : typeof err})`,
        { code: 'KOVO_KIS_PERSIST' },
      )
    }
  }
  return {
    store,
    runId,
    attemptIndex: nextKisAttemptIndex(runId),
    ...(opId ? { opId } : {}),
    onResult,
  }
}

/**
 * Structured telemetry-counter sink for live adjudication scan budgets (e.g. secondary-FK truncation): one secret-free
 * `kind` run event per hit carrying only the enum counter. Best-effort: a closed store surfaces a process warning.
 */
export function liveTelemetryCounterSink(
  store: unknown,
  runId: string,
  kind: string,
): (counter: string) => void {
  const sink = store as Partial<LiveKisEventSink> | null
  return counter => {
    if (typeof sink?.event !== 'function') return
    try {
      sink.event(runId, kind, `telemetry counter: ${counter}`, { counter })
    } catch (err) {
      process.emitWarning(
        `telemetry counter event failed (${err instanceof Error ? err.name : typeof err})`,
        { code: 'KOVO_TELEMETRY_COUNTER' },
      )
    }
  }
}

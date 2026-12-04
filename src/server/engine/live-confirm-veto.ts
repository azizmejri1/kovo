/**
 * C4-P2 live wiring for two verify-layer diagnostics around host-confirmed findings, kept strictly OUTSIDE the
 * confirmation kernel (`src/server/kernel/*`, `composite-receipt.ts`): neither can confirm or upgrade anything.
 *
 *  - `liveKisSink`: a C3-P1 Kernel-Input Snapshot sink for live v11 claim adjudication, so live scans fill
 *    `kernel_input_snapshots` in `kovo.sqlite` for offline `scripts/kovo-why.ts` counterfactual diffing. It uses a
 *    per-run monotone `attemptIndex`. Persistence is best-effort, and failures surface as a secret-free
 *    `v11.kis.persist_failed` event.
 *  - `judgeLiveKernelConfirm`: Lane J2 `evaluateConfirmVetoWithFlash` over each kernel confirm, run before the
 *    finding is persisted. In the default `shadow` mode (`KOVO_VETO_JUDGE` unset/`shadow`) and in `off`, the finding
 *    status never changes. Only `on` demotes `confirmed -> needs_review`. Cryptographic / floor proofs
 *    (`flow_canary`, victim-seed `tenancy_canary`, `oob`, `browser_dom_sink`) are exempt before any model call. Every
 *    evaluated confirm emits one enum-only `v9.option7.confirm_veto_judge` event (no prose, URLs or bodies).
 */
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { HostTranscriptEntry } from '../composite-receipt.ts'
import { normalizePathTemplate } from '../core/url/path-shape.ts'
import { registerRunDisposer } from '../run-disposers.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { buildFactLogFromRecordedExchanges } from '../verify/adjudicator/transcript-adjudicator.ts'
import type { V11KisPersistResult, V11KisSink, V11OracleClaim } from '../verify/adjudicator/v11-claim-adjudicator.ts'
import { evaluateConfirmVetoWithFlash, resolveVetoJudgeMode, type ConfirmVetoDecision, type FlashJudgeCall, type VetoJudgeEvent } from '../verify/confirm-veto-judge.ts'
import type { HostCanaryMintRecord } from '../verify/inline/live-tenancy-verifier.ts'
import type { KisStoreLike } from '../verify/replay/kernel-input-snapshot.ts'
import type { CrownJewelAsset } from './asset-triage.ts'
import type { Option7TurnDriver } from './option7-coordinator.ts'

/** Minimal storage surface: structured run events (+ optional KIS table insert). */
export interface LiveVetoEventSink { event(runId: string, kind: string, message: string, detail?: Record<string, unknown>): unknown }

/* ─────────────────────────────── KIS sink ─────────────────────────────── */

/** Per-run attempt counters, released by the run disposer. The oldest-run eviction past the cap is a backstop for runs never cleaned up. */
const MAX_TRACKED_KIS_RUNS = 1024
const kisAttemptByRun = new Map<string, number>()
registerRunDisposer('v11:live-kis-attempts', (runId: string): void => { kisAttemptByRun.delete(runId) })

function nextKisAttemptIndex(runId: string): number {
  const next = kisAttemptByRun.get(runId) ?? 0
  kisAttemptByRun.delete(runId)
  kisAttemptByRun.set(runId, next + 1)
  if (kisAttemptByRun.size > MAX_TRACKED_KIS_RUNS) kisAttemptByRun.delete(kisAttemptByRun.keys().next().value!)
  return next
}

const hasKisStore = (store: unknown): store is KisStoreLike & Partial<LiveVetoEventSink> =>
  typeof store === 'object' && store !== null && typeof (store as Partial<KisStoreLike>).insertKernelInputSnapshot === 'function'

/**
 * `METHOD /path/{template}` op id of a `flow_canary` claim's probe exchange (that capsule has no kernel `operationKey`
 * fallback). Other oracles return `null` so their capsules keep the kernel's protocol-aware `operationKey`.
 */
export function liveClaimOpId(claim: V11OracleClaim, recorded: readonly RecordedRequestExchange[]): string | null {
  const probe = claim.oracle === 'flow_canary' ? recorded.find(ex => ex.exchangeId === claim.probeExchangeId) : undefined
  if (!probe) return null
  return `${probe.method.toUpperCase()} ${normalizePathTemplate(probe.pathAndQuery.split(/[?#]/, 1)[0] || '/')}`
}

/** KIS sink for one live adjudication attempt; `undefined` when the run store cannot persist snapshots. */
export function liveKisSink(store: unknown, runId: string, opId?: string | null): V11KisSink | undefined {
  if (!hasKisStore(store)) return undefined
  const onResult = (r: V11KisPersistResult): void => {
    if (r.saved || typeof store.event !== 'function') return
    try {
      store.event(runId, 'v11.kis.persist_failed', `KIS ${r.oracle} snapshot not persisted: ${r.reason}`, {
        oracle: r.oracle, reason: r.reason, ...(r.bytes !== undefined ? { bytes: r.bytes } : {}), ...(r.errorName ? { errorName: r.errorName } : {}),
      })
    } catch (err) { process.emitWarning(`KIS persist event failed (${err instanceof Error ? err.name : typeof err})`, { code: 'KOVO_KIS_PERSIST' }) }
  }
  return { store, runId, attemptIndex: nextKisAttemptIndex(runId), ...(opId ? { opId } : {}), onResult }
}

/* ─────────────────────────────── Confirm veto (Lane J2) ─────────────────────────────── */

/** Live judge seam: an explicit `llmCall`, else the run's turn driver; with neither the judge records `skipped: no_llm`. */
export interface LiveConfirmVetoSeam {
  readonly llmCall?: FlashJudgeCall
  readonly turnDriver?: Option7TurnDriver
  readonly env?: Readonly<Record<string, string | undefined>>
}

const JUDGE_ASSET: CrownJewelAsset = {
  assetId: 'asset_confirm_veto_judge', category: 'verification', title: 'Confirm veto judge (read-only review)', origins: [],
  routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 0,
}

/** Lane J2 `FlashJudgeCall` over the run's own turn driver: one `complete`-only turn whose `summary` carries the JSON verdict. */
export function flashJudgeCallFromTurnDriver(turnDriver: Option7TurnDriver): FlashJudgeCall {
  return async prompt => {
    const actions = await turnDriver({
      asset: JUDGE_ASSET, branchId: `confirm_veto_${prompt.lane}`, turn: 1, role: 'tactical', toolNames: ['complete'],
      messages: [
        { role: 'system', content: `${prompt.system}\nSubmit that JSON object as the \`summary\` argument of the complete tool.` },
        { role: 'user', content: prompt.user },
      ],
    })
    const done = actions.find(a => a.tool === 'complete')
    if (!done || done.tool !== 'complete') throw new Error('judge_no_complete')
    return done.summary ?? ''
  }
}

/** Judge proof family from the confirmed receipt: OOB / browser evidence wins, then the adjudicator oracle id. */
function proofKindOf(row: ReplayProofReceiptRow, oracleId: string | null | undefined): string {
  if (oracleId === 'flow_canary') return 'flow_canary'
  if ((row.receipt.oobEventIds ?? []).length > 0) return 'oob'
  if ((row.receipt.browserTraceIds ?? []).length > 0) return 'browser_dom_sink'
  return (oracleId ?? '').trim() || row.verification.rule || 'unknown'
}

export interface LiveKernelConfirmInput {
  readonly storage: LiveVetoEventSink
  readonly runId: string
  readonly assignmentId: string
  readonly findingId: string
  readonly receiptRow: ReplayProofReceiptRow
  readonly vulnClass: string
  readonly oracleId?: string | null
  /** Host-signed entries (script proofs); otherwise projected from `recorded` (host-adjudicated claims / experiments). */
  readonly entries?: readonly HostTranscriptEntry[] | null
  readonly recorded?: readonly RecordedRequestExchange[]
  readonly personas?: ReadonlyMap<string, ResolvedPersona>
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
}

function judgeEntriesOf(input: LiveKernelConfirmInput, cited: ReadonlySet<string>): readonly HostTranscriptEntry[] {
  if (input.entries && input.entries.length > 0) return input.entries
  const recorded = (input.recorded ?? []).filter(ex => cited.has(ex.exchangeId))
  return recorded.length > 0 ? (buildFactLogFromRecordedExchanges(recorded, input.personas).toHostSignedTranscript().entries ?? []) : []
}

function emitJudgeEvent(input: LiveKernelConfirmInput, kind: string, message: string, detail: Record<string, unknown>): void {
  try { input.storage.event(input.runId, kind, message, { assignmentId: input.assignmentId, findingId: input.findingId, ...detail }) } catch { /* storage closed: telemetry only */ }
}

/**
 * Run the Lane J2 veto judge on one kernel confirm before it is persisted. Never throws. On an internal failure it
 * upholds the kernel verdict (`null`). Only an applied `on`-mode veto returns `statusAfter: 'needs_review'`.
 */
export async function judgeLiveKernelConfirm(seam: LiveConfirmVetoSeam | null | undefined, input: LiveKernelConfirmInput): Promise<ConfirmVetoDecision | null> {
  const mode = resolveVetoJudgeMode(seam?.env)
  if (mode === 'off') return null
  const proofKind = proofKindOf(input.receiptRow, input.oracleId)
  try {
    const citedIds = input.receiptRow.receipt.exchangeIds ?? [], cited = new Set(citedIds)
    const canaryPurpose = proofKind === 'tenancy_canary' && (input.hostMintLedger ?? []).some(m => m.purpose === 'victim_seed' && m.mintedInExchangeId !== undefined && cited.has(m.mintedInExchangeId)) ? 'victim_seed' : null
    const llmCall = seam?.llmCall ?? (seam?.turnDriver ? flashJudgeCallFromTurnDriver(seam.turnDriver) : undefined)
    const decision = await evaluateConfirmVetoWithFlash({
      findingId: input.findingId, status: 'confirmed', proofKind, vulnClass: input.vulnClass, canaryPurpose,
      exchanges: judgeEntriesOf(input, cited), ...(citedIds.length > 0 ? { citedExchangeIds: citedIds } : {}),
    }, {
      mode, ...(llmCall ? { llmCall } : {}),
      onEvent: (ev: VetoJudgeEvent) => emitJudgeEvent(input, `v9.option7.${ev.type}`, `confirm veto judge ${ev.type} (${ev.vetoCode})`, { ...ev }),
    })
    emitJudgeEvent(input, 'v9.option7.confirm_veto_judge', `confirm veto judge ${decision.verdict} (${mode})`, {
      mode, proofKind, verdict: decision.verdict, vetoCode: decision.vetoCode, exempt: decision.exempt,
      exemptReason: decision.exemptReason, skipped: decision.skipped, shadowVeto: decision.shadowVeto === true, applied: decision.applied,
      ...(decision.malformedOutput ? { malformedOutput: true } : {}), ...(decision.unverifiedCitation ? { unverifiedCitation: true } : {}),
      ...(decision.judgeError ? { judgeError: decision.judgeError } : {}),
    })
    return decision
  } catch (err) {
    emitJudgeEvent(input, 'v9.option7.confirm_veto_judge', `confirm veto judge failed open (${mode})`, {
      mode, proofKind, verdict: 'uphold', applied: false, judgeError: `judge_internal_error:${err instanceof Error ? err.name : typeof err}`,
    })
    return null
  }
}

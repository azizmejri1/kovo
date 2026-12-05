/**
 * Live Option 7 matrix-sweep stage (split from `option7-coordinator.ts`): runs the shared $0-LLM matrix-sweep pipeline
 * under the run's pre-investigator request ceiling (`withPrepassRequestCeiling`), so the deterministic sweep can never
 * exhaust `budgetRequests` before the agentic investigator takes a turn, and records every kernel-confirmed outcome on
 * the coordinator's confirmed-finding / confirmed-endpoint ledgers and evidence bus.
 *
 * Since C17 the sweep is a T=0 lane running CONCURRENTLY with the swarm, so the run-total request counter includes the
 * hunters' traffic. The ceiling therefore meters the run spend observed at lane start plus this lane's OWN sends
 * (`meterMatrixSweepLane`): concurrent swarm spend can never halt the sweep or starve the confirmation of anomalies it
 * already found. The ceiling (and the sweep's own stop) gates ONLY the sweep slots: kernel confirmation of anomalies
 * the sweep already found runs under the host stop alone (abort / run deadline / run budget), bounded by the finite
 * anomaly count. One secret-free `v10.matrix_sweep.lane_summary` event carries the stop reason and reject-code counts.
 */
import {
  PREPASS_REQUEST_CEILING_STOP_REASON,
  withPrepassRequestCeiling,
} from '../run-safety-budgets.ts'
import type { SecurityInvariantKind } from './engine-types.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { runOption7MatrixSweepPipeline } from './matrix-sweep-confirm.ts'
import type { MatrixTenancyCorroborationOutcome } from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { Option7ToolContext } from './option7-tools.ts'
import type { GridRoute } from './proxy-grid.ts'
import type { Option7HttpTransport } from './option7-types.ts'

export type MatrixSweepStageHost = Pick<
  Option7ToolContext,
  'deps' | 'now' | 'bus' | 'confirmed' | 'confirmedEndpoints' | 'allowedOrigins'
>

/** Record one kernel-confirmed matrix outcome on the coordinator ledgers (persisted finding id wins). */
export function recordMatrixSweepConfirmed(
  host: MatrixSweepStageHost,
  outcome: MatrixTenancyCorroborationOutcome,
): { readonly findingId: string; readonly created: boolean } | void {
  const persisted = host.deps.onMatrixConfirmed?.(outcome)
  const fid = persisted?.findingId ?? `mxs_${host.confirmed.length + 1}`
  const inv: SecurityInvariantKind =
    outcome.oracleId === 'tenancy_canary' ? 'tenant_isolation' : 'privilege_boundary'
  host.confirmedEndpoints?.record({
    findingId: fid,
    origin: outcome.origin,
    method: outcome.method,
    path: outcome.path,
    ...(outcome.verdict?.operationKey ? { operationKey: outcome.verdict.operationKey } : {}),
    oracleId: outcome.oracleId,
    vulnClass: outcome.vulnClass,
    invariantKind: inv,
    source: 'matrix_sweep',
  })
  if (!host.confirmed.some(f => f.findingId === fid)) {
    host.confirmed.push({
      findingId: fid,
      assetId: 'asset_matrix_sweep',
      invariantKind: inv,
      principalId: 'host_verified',
      draftId: `matrix_${outcome.oracleId}`,
      summary: outcome.title,
      terminal: {
        origin: outcome.origin,
        method: outcome.method,
        path: outcome.path,
        impactTier: 'matrix_kernel_confirmed',
      },
      verifierReason: outcome.reason,
    })
    host.bus.publish({
      kind: 'invariant_falsified',
      assetId: 'asset_matrix_sweep',
      invariantKind: inv,
      principalId: 'host_verified',
      findingId: fid,
      draftId: `matrix_${outcome.oracleId}`,
      summary: outcome.reason,
    })
  }
  return persisted
}

export interface MatrixSweepLaneMeter {
  readonly transport: Option7HttpTransport
  /** Run spend at lane start + this lane's own sends; `undefined` when the run has no live spend counter. */
  readonly spentRequests: (() => number) | undefined
  readonly laneRequests: () => number
  readonly spentAtStart: number
}

/** Meter the sweep lane's own requests on top of the run spend sampled ONCE at lane start (never concurrent spend). */
export function meterMatrixSweepLane(
  transport: Option7HttpTransport,
  runSpent: (() => number) | undefined,
): MatrixSweepLaneMeter {
  const sampled = runSpent ? Number(runSpent()) : 0
  const spentAtStart = Number.isFinite(sampled) ? Math.max(0, Math.floor(sampled)) : 0
  let sent = 0
  return {
    transport: req => {
      sent += 1
      return transport(req)
    },
    spentRequests: runSpent ? () => spentAtStart + sent : undefined,
    laneRequests: () => sent,
    spentAtStart,
  }
}

/** Secret-free reject-code histogram (`oracleId:reasonCode` -> count). */
function countReasons(reasons: readonly string[]): Record<string, number> {
  const out: Record<string, number> = {}
  for (const r of reasons) out[r] = (out[r] ?? 0) + 1
  return out
}

/** Run the shared pipeline (enrich -> seed baselines -> sweep -> kernel confirm) under the pre-investigator ceiling. */
export async function runCoordinatorMatrixSweep(
  host: MatrixSweepStageHost,
  routes: readonly GridRoute[],
  authXRay: AuthXRayReport | null,
): ReturnType<typeof runOption7MatrixSweepPipeline> {
  const { deps } = host
  const precomputedAuthXRay = authXRay ?? deps.precomputedAuthXRay
  const lane = meterMatrixSweepLane(deps.transport, deps.spentRequests)
  const out = await runOption7MatrixSweepPipeline({
    allowedOrigins: host.allowedOrigins,
    routes,
    principals: deps.principals,
    transport: lane.transport,
    wireCatalog: deps.wireCatalog,
    personaLedger: deps.personaLedger,
    ...(deps.dataAccessObligations ? { obligations: deps.dataAccessObligations } : {}),
    ...(deps.policyLeads ? { policyLeads: deps.policyLeads } : {}),
    ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}),
    ...(deps.runtimeServerActions ? { runtimeServerActions: deps.runtimeServerActions } : {}),
    ...(precomputedAuthXRay ? { precomputedAuthXRay } : {}),
    ...(deps.repoDir ? { repoDir: deps.repoDir } : {}),
    ...(deps.signal ? { signal: deps.signal } : {}),
    ...withPrepassRequestCeiling({
      stage: 'matrix_sweep',
      runBudgetRequests: deps.requestBudget,
      spentRequests: lane.spentRequests,
      shouldStop: deps.shouldStop,
      onEvent: deps.onEvent,
    }),
    // Confirming already-found anomalies honours ONLY host abort + run budget, never the prepass ceiling.
    confirmShouldStop: deps.shouldStop ?? (() => null),
    hostRolePremises: deps.hostRolePremises,
    now: host.now,
    canaryRunId: deps.runId,
    ...(deps.onEvent ? { onEvent: deps.onEvent } : {}),
    onConfirmed: outcome => recordMatrixSweepConfirmed(host, outcome),
  })
  const { result, confirm } = out
  const stopReason = result.stopReason ?? (result.aborted ? 'aborted' : 'completed')
  deps.onEvent?.(
    'v10.matrix_sweep.lane_summary',
    `Matrix sweep lane: ${result.anomaliesFound} anomaly(ies), ${confirm.attempted} kernel attempt(s), ` +
      `${confirm.confirmed.length} confirmed (${stopReason})`,
    {
      slotsPlanned: result.slotsPlanned,
      slotsExecuted: result.slotsExecuted,
      anomaliesFound: result.anomaliesFound,
      stopReason,
      prepassCeilingTripped: stopReason === PREPASS_REQUEST_CEILING_STOP_REASON,
      laneRequests: lane.laneRequests(),
      spentAtLaneStart: lane.spentAtStart,
      confirmAttempted: confirm.attempted,
      confirmRejected: confirm.rejected,
      confirmed: confirm.confirmed.length,
      rejectedReasons: countReasons(confirm.rejectedReasons),
      helperFaults: confirm.helperFaults?.length ?? 0,
    },
  )
  return out
}

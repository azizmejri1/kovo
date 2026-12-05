/**
 * Live Option 7 matrix-sweep stage (split from `option7-coordinator.ts`): runs the shared $0-LLM matrix-sweep pipeline
 * under the run's pre-investigator request ceiling (`withPrepassRequestCeiling`), so the deterministic sweep can never
 * exhaust `budgetRequests` before the agentic investigator takes a turn, and records every kernel-confirmed outcome on
 * the coordinator's confirmed-finding / confirmed-endpoint ledgers and evidence bus.
 */
import { withPrepassRequestCeiling } from '../run-safety-budgets.ts'
import type { SecurityInvariantKind } from './engine-types.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { runOption7MatrixSweepPipeline } from './matrix-sweep-confirm.ts'
import type { MatrixTenancyCorroborationOutcome } from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { Option7ToolContext } from './option7-tools.ts'
import type { GridRoute } from './proxy-grid.ts'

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

/** Run the shared pipeline (enrich -> seed baselines -> sweep -> kernel confirm) under the pre-investigator ceiling. */
export function runCoordinatorMatrixSweep(
  host: MatrixSweepStageHost,
  routes: readonly GridRoute[],
  authXRay: AuthXRayReport | null,
): ReturnType<typeof runOption7MatrixSweepPipeline> {
  const { deps } = host
  const precomputedAuthXRay = authXRay ?? deps.precomputedAuthXRay
  return runOption7MatrixSweepPipeline({
    allowedOrigins: host.allowedOrigins,
    routes,
    principals: deps.principals,
    transport: deps.transport,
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
      spentRequests: deps.spentRequests,
      shouldStop: deps.shouldStop,
      onEvent: deps.onEvent,
    }),
    now: host.now,
    canaryRunId: deps.runId,
    ...(deps.onEvent ? { onEvent: deps.onEvent } : {}),
    onConfirmed: outcome => recordMatrixSweepConfirmed(host, outcome),
  })
}

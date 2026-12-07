// Run-scoped funnel-ledger row ceilings (`static_surface_rows`, `swarm_unit_ledger`).

/**
 * Funnel-ledger row ceilings, scaled to the run workload: a lane persists at most
 * `max(floorRows, workload * rowsPerWorkloadUnit)` rows, bounded by the finite `hardCeilingRows` OOM / disk guard.
 * The static-surface lane's workload is its projected row count (route IR records + sink hypotheses, each already
 * bounded by its own extraction ceiling); the swarm lane's is the planned unit count at swarm launch (frontier-minted,
 * streamed and blueprint units grow past it). Never silent: an overflow row is counted (`dropped`) and reported with
 * `truncated: true` on `session.static_surface.index_persisted` / `swarm.unit_ledger.flushed`.
 */
export const FUNNEL_LEDGER_ROW_BUDGETS = Object.freeze({
  floorRows: 2_048,
  rowsPerWorkloadUnit: 4,
  hardCeilingRows: 100_000,
} as const)

/** Workload-scaled funnel-ledger row cap (see {@link FUNNEL_LEDGER_ROW_BUDGETS}). */
export function resolveFunnelLedgerRowCap(workload: number): number {
  const units = Number.isFinite(workload) ? Math.max(0, Math.trunc(workload)) : 0
  const scaled = Math.max(
    FUNNEL_LEDGER_ROW_BUDGETS.floorRows,
    units * FUNNEL_LEDGER_ROW_BUDGETS.rowsPerWorkloadUnit,
  )
  return Math.min(FUNNEL_LEDGER_ROW_BUDGETS.hardCeilingRows, scaled)
}

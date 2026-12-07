/**
 * Coverage-loop Stage-1 funnel ledger observer for the swarm coordinator (`swarm_unit_ledger`).
 *
 * The coordinator reports each work unit's lifecycle transitions — `planned` (launch plan, streamed pre-swarm units,
 * Pass-2 frontier mints, Code Auditor blueprints), `claimed` (blackboard claim won by a hunter), `completed` (its worker
 * finished; turns accumulate across lease recoveries) and `dropped` (still queued when a stop discarded the queue). At
 * flush, every unit still `planned` is `starved`: admitted but never reached a worker before the swarm drained (e.g.
 * skipped on a quarantined origin). One `swarm.unit_ledger.flushed` event reports counts by status, the workload-scaled row cap and truncation.
 * Rows hold hashes, enums, counts and route modules only (no origin, brief, or source text).
 */
import { structuralDigest } from '../discovery/audit/sink-digest.ts'
import { resolveFunnelLedgerRowCap } from '../core/budgets/run-safety-budgets-storage.ts'
import {
  funnelWriteTelemetry,
  runFunnelLedger,
  type SwarmUnitLedgerRow,
  type SwarmUnitStatus,
} from '../storage/repos/run-funnel-ledger.ts'
import {
  isHypothesisUnitModule,
  SWARM_BLUEPRINT_UNIT_PREFIX,
  swarmClaimKey,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
import { SWARM_AUTORIZE_UNIT_PREFIX } from './autorize-handoff.ts'
import { SWARM_PROTOCOL_UNIT_PREFIX } from './swarm-unit-planning.ts'
import type { BlueprintUnitQueue, SwarmWindDownState } from './swarm-wind-down.ts'

type UnitEntry = { -readonly [K in keyof SwarmUnitLedgerRow]: SwarmUnitLedgerRow[K] }
export type SwarmUnitTelemetryEmit = (kind: string, detail: Record<string, unknown>) => void

const NON_ROUTE_PREFIXES = [SWARM_AUTORIZE_UNIT_PREFIX, SWARM_PROTOCOL_UNIT_PREFIX]

/** Route module a unit hunts: blueprint endpoint module, `hyp/<family>/<cluster>` cluster, or a plain route module. */
function routeModuleKey(unit: SwarmWorkUnit): string | null {
  if (unit.routeModule) return unit.routeModule
  if (isHypothesisUnitModule(unit.module)) {
    const cluster = unit.module.split('/').slice(2).join('/')
    return cluster === 'root' ? '/' : cluster || null
  }
  if (unit.module.startsWith(SWARM_BLUEPRINT_UNIT_PREFIX)) return null
  return NON_ROUTE_PREFIXES.some(p => unit.module.startsWith(p)) ? null : unit.module
}

/** Queue state a stop would discard: planned vs. unverified blueprint units, pending spawns, wind-down state. */
export function swarmDropAccounting(
  units: readonly SwarmWorkUnit[],
  blueprints: Pick<BlueprintUnitQueue, 'length' | 'stats'>,
  pending: number,
  windDown: SwarmWindDownState | null,
) {
  return {
    unitsDropped: units.length + blueprints.length,
    plannedUnitsDropped: units.length,
    blueprintUnitsDropped: blueprints.length,
    pendingDropped: pending,
    windDown: windDown !== null,
    windDownTrigger: windDown?.trigger ?? null,
    blueprintVerification: blueprints.stats(),
  }
}

export class SwarmUnitTelemetry {
  private readonly emit: SwarmUnitTelemetryEmit
  private readonly entries = new Map<string, UnitEntry>()
  private runId = ''
  private workload = 0
  private rowCap = resolveFunnelLedgerRowCap(0)
  private untracked = 0
  private flushed = false

  constructor(emit: SwarmUnitTelemetryEmit) {
    this.emit = emit
  }

  /** Bind the run and record the launch plan as `planned`; its size scales the row cap (`resolveFunnelLedgerRowCap`). */
  launch(runId: string, units: readonly SwarmWorkUnit[]): void {
    this.runId = runId
    this.workload = units.length
    this.rowCap = resolveFunnelLedgerRowCap(this.workload)
    this.planned(units)
  }

  private entry(unit: SwarmWorkUnit): UnitEntry | null {
    const key = unit.claimKey || swarmClaimKey(unit.origin, unit.module)
    const hit = this.entries.get(key)
    if (hit) return hit
    if (this.entries.size >= this.rowCap) {
      this.untracked += 1
      return null
    }
    const hyp = isHypothesisUnitModule(unit.module)
    const fresh: UnitEntry = {
      unitId: structuralDigest('kovo.swarm_unit', [key]),
      hypKey: hyp ? structuralDigest('kovo.hyp_unit', [unit.module]) : null,
      track: unit.track ?? 'rest',
      module: unit.module,
      tier: unit.structuralPriorityTier ?? null,
      operationKey: routeModuleKey(unit),
      status: 'planned',
      workerId: null,
      turnsSpent: 0,
      updatedAt: Date.now(),
    }
    this.entries.set(key, fresh)
    return fresh
  }

  private mark(unit: SwarmWorkUnit, status: SwarmUnitStatus, workerId?: string): UnitEntry | null {
    const e = this.entry(unit)
    if (!e) return null
    e.status = status
    if (workerId !== undefined) e.workerId = workerId
    e.updatedAt = Date.now()
    return e
  }

  /** Units entering the queue (never downgrades a claimed / finished unit). Returns its input for inline use. */
  planned<T extends SwarmWorkUnit | readonly SwarmWorkUnit[]>(units: T): T {
    const list: readonly SwarmWorkUnit[] = Array.isArray(units) ? units : [units as SwarmWorkUnit]
    for (const u of list) {
      const e = this.entry(u)
      if (e && (e.status === 'dropped' || e.status === 'starved')) this.mark(u, 'planned')
    }
    return units
  }

  /** A hunter won the unit's blackboard claim. Returns the unit for inline use. */
  claimed(unit: SwarmWorkUnit, workerId: string): SwarmWorkUnit {
    this.mark(unit, 'claimed', workerId)
    return unit
  }

  /** The claiming worker finished: its turns accumulate onto the unit. */
  completed(
    unit: SwarmWorkUnit,
    summary: { readonly workerId: string; readonly turnsUsed: number },
  ): void {
    const e = this.mark(unit, 'completed', summary.workerId)
    if (e) e.turnsSpent += Math.max(0, summary.turnsUsed)
  }

  /** A stop discards every queued unit (planned, streamed, blueprint): each still-`planned` unit is `dropped`. */
  dropped(): void {
    const now = Date.now()
    for (const e of this.entries.values()) {
      if (e.status !== 'planned') continue
      e.status = 'dropped'
      e.updatedAt = now
    }
  }

  /** Close the ledger once: unclaimed `planned` units become `starved`; persist and emit `swarm.unit_ledger.flushed`. */
  flush(): void {
    if (this.flushed) return
    this.flushed = true
    const byStatus: Record<SwarmUnitStatus, number> = {
      planned: 0,
      claimed: 0,
      completed: 0,
      dropped: 0,
      starved: 0,
    }
    for (const e of this.entries.values()) {
      if (e.status === 'planned') e.status = 'starved'
      byStatus[e.status] += 1
    }
    const rows = [...this.entries.values()]
    const ledger = runFunnelLedger(this.runId)
    const write = funnelWriteTelemetry('swarm.unit_ledger', () =>
      ledger ? ledger.upsertSwarmUnits(this.runId, rows, this.workload) : null,
    )
    this.emit('swarm.unit_ledger.flushed', {
      units: rows.length,
      byStatus,
      turnsSpent: rows.reduce((n, e) => n + e.turnsSpent, 0),
      untracked: this.untracked,
      rowCap: this.rowCap,
      ...write,
      truncated: write.truncated === true || this.untracked > 0,
    })
  }
}

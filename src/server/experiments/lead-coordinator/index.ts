/**
 * Experiment #5 `lead-coordinator` engine entry: bootstraps the route map, launches one investigator slice per route
 * family, and lets the event-driven Lead Coordinator steer (chain slices, variant sweeps, reprioritize, retire cold
 * areas, stop early) under the operator's USD / turn budget. Registers itself in the quarantined experiment registry
 * on import; only `scripts/arena-race.ts` and tests import this module (1-way fence).
 */
import { readFileSync } from 'node:fs'
import type { ExperimentManifest, KovoEngine } from '../../core/ports/kovo-scan-runtime.ts'
import type {
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { registerExperimentEngine } from '../registry.ts'
import { areaOf, FactsLeadsBoard } from './facts-leads-board.ts'
import {
  bootstrapOps,
  createSliceContext,
  executeSlice,
  LeadCoordinator,
  sliceTotals,
} from './lead-coordinator.ts'
import type { Slice, SliceKind, SliceOp, SteeringDirective } from './lead-coordinator.ts'

const LEAD_COORDINATOR_ID = 'lead-coordinator'

async function runLeadCoordinator(
  rt: KovoScanRuntime,
  cfg: KovoEngineConfig,
): Promise<KovoEngineResult> {
  const board = new FactsLeadsBoard()
  const coordinator = new LeadCoordinator(board, { budgetUsd: cfg.budgetUsd })
  const ctx = createSliceContext(rt, board, cfg.target)
  const retired = new Set<string>()
  let queue: Slice[] = []
  let launched = 0
  let turns = 0
  const launch = (kind: SliceKind, area: string, ops: readonly SliceOp[], via?: string): Slice => {
    launched += 1
    return {
      id: `${kind}-${launched}`,
      kind,
      area,
      ops,
      turn0Digest: board.digest(),
      ...(via ? { via } : {}),
    }
  }
  try {
    const ops = await bootstrapOps(ctx)
    const areaOps = (area: string): SliceOp[] =>
      [...ops.values()].filter(o => areaOf(o.pathTemplate) === area)
    for (const area of [...new Set([...ops.values()].map(o => areaOf(o.pathTemplate)))].sort()) {
      queue.push(launch('investigate', area, areaOps(area)))
    }
    coordinator.markBootstrapped()
    /** Apply one directive to the slice queue; `true` means stop. */
    const apply = (d: SteeringDirective): boolean => {
      rt.telemetry.recordCounter(`lead_coordinator.directive.${d.kind}`)
      if (d.kind === 'stop_early') return true
      if (d.kind === 'retire_cold_area') {
        retired.add(d.area)
        queue = queue.filter(s => s.area !== d.area)
      } else if (d.kind === 'reprioritize') {
        queue = [...queue.filter(s => s.area === d.area), ...queue.filter(s => s.area !== d.area)]
      } else if (d.kind === 'spawn_variant_sweep') {
        queue.unshift(launch('variant_sweep', d.area, areaOps(d.area)))
      } else {
        const pair = [ops.get(d.producerOp), ops.get(d.consumerOp)].filter(o => o !== undefined)
        if (pair.length === 2) queue.unshift(launch('chain', d.area, pair, d.via))
      }
      return false
    }
    for (;;) {
      if (coordinator.pump(rt.telemetry.spendUsd()).map(apply).some(Boolean) || queue.length === 0)
        break
      if (cfg.maxTurns !== undefined && turns >= cfg.maxTurns) {
        rt.telemetry.recordCounter('lead_coordinator.stop.turn_budget')
        break
      }
      const slice = queue.shift()!
      if (retired.has(slice.area) && slice.kind === 'investigate') continue
      await executeSlice(ctx, slice)
      turns += 1
    }
  } finally {
    rt.telemetry.recordCounter('lead_coordinator.wakes', coordinator.wakes)
    rt.telemetry.recordCounter('lead_coordinator.slices_launched', launched)
    coordinator.dispose()
    board.dispose()
  }
  return {
    engineId: LEAD_COORDINATOR_ID,
    target: cfg.target,
    ...sliceTotals(ctx),
    turnsUsed: turns,
    spendUsd: rt.telemetry.spendUsd(),
    elapsedSec: rt.telemetry.elapsedSec(),
  }
}

const leadCoordinatorEngine: KovoEngine = Object.freeze({
  id: LEAD_COORDINATOR_ID,
  experimental: true,
  run: runLeadCoordinator,
})

const manifestUrl = new URL('./EXPERIMENT.json', import.meta.url)
registerExperimentEngine(
  JSON.parse(readFileSync(manifestUrl, 'utf8')) as ExperimentManifest,
  leadCoordinatorEngine,
)

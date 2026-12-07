/**
 * C27 W0B impact-first swarm scheduling + Code Auditor reasoning-pool budget math (pure; no I/O).
 *
 *   - Impact tracks: route-bound `hyp/*` sink-hypothesis units are high-impact work (`high_impact_sink` when the unit is
 *     crawled-space live-bound, else `blueprint`); `autorize` / `policy-lead` / `proto` / `rest` units are CRUD sweeps.
 *   - `mergeImpactFirst` keeps >= `SWARM_HIGH_IMPACT_MIN_SHARE` of every scheduled prefix on high-impact work while any
 *     remains, so first-wave CRUD origin coverage never preempts Tier-0 `hyp/*` units (it rides the CRUD share).
 *   - `crudScaledLease` lifts a CRUD sweep unit's finite work-class lease base to the workload-scaled
 *     `resolveSwarmCrudUnitTurnCap` turns on large surfaces (never below the work-class base).
 *   - `cvssPotentialTier` / `rankBlueprintByImpact` order streamed `bp/*` blueprints by CVSS potential (severity band of
 *     the vulnerability class via the shared `deriveSeverityBandForClass`, then pre-auth reach) ahead of novelty.
 *   - `ReasoningPoolGovernor` routes Code Auditor shard turns to a distinct `reasoning` profile pool under a per-shard
 *     turn cap (`resolveCodeAuditorReasoningShardTurnCap`: shard size x run window) and a run-USD fraction, demoting
 *     to the tactical (Flash) pool past either ceiling.
 */
import type { Finding } from '../../domain.ts'
import {
  CODE_AUDITOR_REASONING_USD_FRACTION,
  resolveCodeAuditorReasoningShardTurnCap,
  type CodeAuditorReasoningShardTurnCap,
} from '../core/budgets/run-safety-budgets-llm.ts'
import {
  SWARM_FAIR_SCHEDULING_BUDGETS,
  SWARM_HIGH_IMPACT_MIN_SHARE,
  type SwarmCrudUnitTurnCap,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { WorkClassLease } from './swarm-turn-leases.ts'
import { deriveSeverityBandForClass } from '../verify/inline/exec-verify-finding-identity.ts'

/** High-impact scheduling tracks (Crit/High sink work); every other track is a CRUD sweep. */
export type HighImpactTrack = 'high_impact_sink' | 'blueprint'
export type CrudSweepTrack = 'autorize' | 'policy-lead' | 'proto' | 'rest'
export type ImpactTrack = HighImpactTrack | CrudSweepTrack

export const isHighImpactTrack = (track: string | undefined): track is HighImpactTrack =>
  track === 'high_impact_sink' || track === 'blueprint'

const CRUD_TRACKS: ReadonlySet<string> = new Set<CrudSweepTrack>([
  'autorize',
  'policy-lead',
  'proto',
  'rest',
])

/** A planned CRUD sweep unit (tracked `autorize` / `policy-lead` / `proto` / `rest`); untracked `bp/*` units are not. */
export const isCrudSweepUnit = (unit: { readonly track?: string }): boolean =>
  unit.track !== undefined && CRUD_TRACKS.has(unit.track)

/** Track of a `hyp/*` unit: crawled-space live-bound (`structuralPriorityTier >= liveBoundHypMinSpt`) sinks first. */
export const hypothesisImpactTrack = (
  structuralPriorityTier: number | undefined,
): HighImpactTrack =>
  (structuralPriorityTier ?? 0) >= SWARM_FAIR_SCHEDULING_BUDGETS.liveBoundHypMinSpt
    ? 'high_impact_sink'
    : 'blueprint'

/** Split `hyp/*` units into their high-impact tracks (planned order kept within each track). */
export function hypothesisImpactTracks<U extends { readonly structuralPriorityTier?: number }>(
  units: readonly U[],
): Record<HighImpactTrack, Array<U & { readonly track: HighImpactTrack }>> {
  const out: Record<HighImpactTrack, Array<U & { readonly track: HighImpactTrack }>> = {
    high_impact_sink: [],
    blueprint: [],
  }
  for (const u of units) {
    const track = hypothesisImpactTrack(u.structuralPriorityTier)
    out[track].push({ ...u, track })
  }
  return out
}

/**
 * Merge a high-impact stream with a CRUD stream (order kept within each): a CRUD item takes a slot only while the
 * running CRUD share stays <= `1 - minShare`, so >= `minShare` of every prefix is high-impact until it runs dry; then the
 * CRUD remainder follows. With no high-impact work the CRUD stream is returned unchanged.
 */
export function mergeImpactFirst<T>(
  high: readonly T[],
  crud: readonly T[],
  minShare: number = SWARM_HIGH_IMPACT_MIN_SHARE,
): T[] {
  const out: T[] = []
  let h = 0
  let c = 0
  while (h < high.length || c < crud.length) {
    const crudFits = (c + 1) / (out.length + 1) <= 1 - minShare
    if (c < crud.length && (h >= high.length || crudFits)) out.push(crud[c++]!)
    else out.push(high[h++]!)
  }
  return out
}

/**
 * Finite work-class lease of one planned unit: a CRUD sweep's base lifts to the workload-scaled `crud.cap` when the
 * discovered surface outgrows the work-class base (the single renewal rides on top); every other unit keeps its lease.
 */
export function crudScaledLease(
  lease: WorkClassLease,
  unit: { readonly track?: string },
  crud: SwarmCrudUnitTurnCap,
): WorkClassLease {
  if (!isCrudSweepUnit(unit) || crud.cap <= lease.baseTurns) return lease
  return { ...lease, baseTurns: crud.cap, maxTurns: crud.cap + lease.renewalTurns }
}

/** Structured `swarm.scheduler.*` admission detail of a claimed planned unit (counts only; no briefs or paths). */
export interface SwarmImpactAdmission {
  readonly track: string
  readonly highImpact: boolean
  readonly highImpactAdmitted: number
  readonly crudAdmitted: number
  /** Running high-impact share of claimed planned units. */
  readonly share: number
}

/** Running high-impact / CRUD admission counter (one per coordinator via `SwarmFrontierLedger`). */
export class SwarmImpactAdmissionCounter {
  private high = 0
  private crud = 0

  admit(unit: { readonly track?: string }): SwarmImpactAdmission {
    const highImpact = isHighImpactTrack(unit.track)
    if (highImpact) this.high += 1
    else if (isCrudSweepUnit(unit)) this.crud += 1
    const total = this.high + this.crud
    return {
      track: unit.track ?? 'untracked',
      highImpact,
      highImpactAdmitted: this.high,
      crudAdmitted: this.crud,
      share: total > 0 ? Math.round((this.high / total) * 1000) / 1000 : 0,
    }
  }
}

const SEVERITY_BAND_RANK: Readonly<Record<Finding['severity'], number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
}

/**
 * CVSS potential tier of a blueprint (0 = best): `2 * severityBand + (preAuthReach ? 0 : 1)`. The band comes from the
 * shared vulnerability-class severity table (unknown classes rank `medium`); an `authGap` marks pre-auth reach (PR:N).
 */
export function cvssPotentialTier(bp: {
  readonly vulnClass: string
  readonly oracleId?: string
  readonly authGap?: string
}): number {
  const band = deriveSeverityBandForClass({
    receiptVulnClass: bp.vulnClass,
    evidenceClass: bp.oracleId?.split(':')[0] ?? null,
    fallback: 'medium',
  })
  return SEVERITY_BAND_RANK[band] * 2 + (bp.authGap?.trim() ? 0 : 1)
}

/** Ranking key of one queued blueprint: signal-density novelty rank (0..5), CVSS potential tier, FIFO seq. */
export interface BlueprintImpactKey {
  readonly novelty: number
  readonly tier: number
  readonly seq: number
}

/** Novelty ranks at or above this are settled endpoints (already confirmed / refuted): they always rank last. */
export const BLUEPRINT_SETTLED_NOVELTY_RANK = 4

/** Comparator: unsettled before settled endpoints, then CVSS potential tier, then novelty, then emission order. */
export function rankBlueprintByImpact(a: BlueprintImpactKey, b: BlueprintImpactKey): number {
  const settled = (k: BlueprintImpactKey): number =>
    k.novelty >= BLUEPRINT_SETTLED_NOVELTY_RANK ? k.novelty : 0
  return settled(a) - settled(b) || a.tier - b.tier || a.novelty - b.novelty || a.seq - b.seq
}

/** Distinct reasoning profiles: enabled `reasoning`-affinity profiles not already serving the tactical pool. */
export function resolveDistinctReasoningPool(
  profiles: readonly ResolvedModelProfile[],
  tacticalPool: readonly ResolvedModelProfile[],
): ResolvedModelProfile[] {
  const tactical = new Set(tacticalPool.map(p => p.id))
  return profiles
    .filter(p => p.enabled && p.roleAffinity === 'reasoning' && !tactical.has(p.id))
    .sort((a, b) => b.priority - a.priority)
}

export type ReasoningTruncationReason = 'turn_cap' | 'usd_fraction'

export interface ReasoningTruncation {
  readonly shardId: string
  readonly reason: ReasoningTruncationReason
  readonly shardTurns: number
  readonly maxTurnsPerShard: number
  /** Shard size the cap scaled with (`null` when the request carried none). */
  readonly shardOps: number | null
  /** Unclamped workload-scaled shard turns, and which ceiling bound them. */
  readonly capScaled: number
  readonly capClampedBy: CodeAuditorReasoningShardTurnCap['clampedBy']
  readonly reasoningSpendUsd: number
  readonly usdCeiling: number | null
}

/** Structured run-event sink (`kind`, human message, secret-free detail). */
export type ReasoningPoolEmit = (
  kind: string,
  message: string,
  detail: Record<string, unknown>,
) => void

/** A turn request the governor routes (`shardOps`: the Code Auditor shard's size, scaling its turn cap). */
export interface GovernedTurnRequest {
  readonly role?: 'tactical' | 'reasoning'
  readonly branchId: string
  readonly shardOps?: number
}

export const REASONING_POOL_BOUND_EVENT = 'swarm.code_auditor.reasoning_pool_bound'
export const REASONING_POOL_TRUNCATED_EVENT = 'swarm.code_auditor.reasoning_pool_truncated'

export interface ReasoningPoolGovernorOptions {
  /** The distinct reasoning pool (empty => every turn rides the tactical pool untouched). */
  readonly reasoningPool: readonly ResolvedModelProfile[]
  readonly tacticalProfiles: number
  /** Run USD budget (`null` / non-positive => only the per-shard turn cap applies). */
  readonly budgetUsd: number | null
  /** Live run spend (USD) so far. */
  readonly spentUsd: () => number
  readonly usdFraction?: number
  /** Run wall-clock window: scales every shard's reasoning turn cap (`resolveCodeAuditorReasoningShardTurnCap`). */
  readonly runDurationMs?: number
  /** Explicit per-shard turn override (tests / operators); default: workload-scaled per shard. */
  readonly maxTurnsPerShard?: number
}

/**
 * Per-run reasoning-pool ceilings. Reasoning spend is an upper bound: all run spend observed while at least one
 * reasoning turn is in flight (overlapping reasoning turns count once), so the USD fraction never under-counts.
 */
export class ReasoningPoolGovernor {
  readonly usdCeiling: number | null
  /** Cap of a shard whose size is unknown (reported on the binding event). */
  readonly maxTurnsPerShard: number
  private readonly opts: ReasoningPoolGovernorOptions
  private readonly shardTurns = new Map<string, number>()
  private readonly shardCaps = new Map<string, CodeAuditorReasoningShardTurnCap>()
  private readonly reported = new Set<string>()
  private boundReported = false
  private inFlight = 0
  private windowStart = 0
  private settledSpend = 0
  reasoningTurns = 0
  demotedTurns = 0

  constructor(opts: ReasoningPoolGovernorOptions) {
    this.opts = opts
    const fraction = opts.usdFraction ?? CODE_AUDITOR_REASONING_USD_FRACTION
    const budget = opts.budgetUsd
    this.usdCeiling =
      budget !== null && Number.isFinite(budget) && budget > 0 ? budget * fraction : null
    this.maxTurnsPerShard = this.resolveCap().cap
  }

  private resolveCap(shardOps?: number): CodeAuditorReasoningShardTurnCap {
    const fixed = this.opts.maxTurnsPerShard
    if (fixed !== undefined) return { cap: fixed, scaled: fixed, clampedBy: null }
    const { runDurationMs } = this.opts
    return resolveCodeAuditorReasoningShardTurnCap({
      ...(shardOps !== undefined ? { shardOps } : {}),
      ...(runDurationMs !== undefined ? { runDurationMs } : {}),
    })
  }

  /** A shard's workload-scaled cap, resolved on its first turn (`shardOps` from the shard's turn requests). */
  shardCap(shardId: string, shardOps?: number): CodeAuditorReasoningShardTurnCap {
    let cap = this.shardCaps.get(shardId)
    if (!cap) this.shardCaps.set(shardId, (cap = this.resolveCap(shardOps)))
    return cap
  }

  get bound(): boolean {
    return this.opts.reasoningPool.length > 0
  }

  /** `createV9TurnDriver` deps: the distinct reasoning pool when bound (absent => the driver's tactical fallback). */
  get driverDeps(): { readonly reasoningPool?: readonly ResolvedModelProfile[] } {
    return this.bound ? { reasoningPool: this.opts.reasoningPool } : {}
  }

  /** Reasoning spend so far (upper bound, including the open in-flight window). */
  reasoningSpendUsd(): number {
    const open = this.inFlight > 0 ? Math.max(0, this.opts.spentUsd() - this.windowStart) : 0
    return this.settledSpend + open
  }

  /** Route one turn: `reasoning` while under both ceilings, else `tactical` (reporting each shard demotion once). */
  admit(shardId: string, emit?: ReasoningPoolEmit, shardOps?: number): 'reasoning' | 'tactical' {
    if (!this.bound) return 'tactical'
    const turns = this.shardTurns.get(shardId) ?? 0
    const spend = this.reasoningSpendUsd()
    const shardCap = this.shardCap(shardId, shardOps)
    const reason: ReasoningTruncationReason | null =
      turns >= shardCap.cap
        ? 'turn_cap'
        : this.usdCeiling !== null && spend >= this.usdCeiling
          ? 'usd_fraction'
          : null
    if (reason !== null) {
      this.demotedTurns += 1
      const key = `${shardId}\u0000${reason}`
      if (!this.reported.has(key)) {
        this.reported.add(key)
        const detail: ReasoningTruncation = {
          shardId,
          reason,
          shardTurns: turns,
          maxTurnsPerShard: shardCap.cap,
          shardOps: shardOps ?? null,
          capScaled: shardCap.scaled,
          capClampedBy: shardCap.clampedBy,
          reasoningSpendUsd: spend,
          usdCeiling: this.usdCeiling,
        }
        const note = `Code Auditor shard ${shardId} demoted to the tactical pool (${reason}).`
        emit?.(REASONING_POOL_TRUNCATED_EVENT, note, { ...detail })
      }
      return 'tactical'
    }
    this.shardTurns.set(shardId, turns + 1)
    this.reasoningTurns += 1
    if (this.inFlight === 0) this.windowStart = this.opts.spentUsd()
    this.inFlight += 1
    return 'reasoning'
  }

  /** A reasoning turn admitted by `admit` finished (served, failed, or aborted). */
  settle(): void {
    if (this.inFlight === 0) return
    this.inFlight -= 1
    if (this.inFlight === 0)
      this.settledSpend += Math.max(0, this.opts.spentUsd() - this.windowStart)
  }

  /** One-shot binding report on the first Code Auditor turn (bound pool, or the clean tactical fallback). */
  private reportBinding(emit: ReasoningPoolEmit | undefined): void {
    if (this.boundReported || !emit) return
    this.boundReported = true
    const reasoningProfiles = this.opts.reasoningPool.length
    const note = this.bound
      ? `Code Auditor reasoning pool bound (${reasoningProfiles} profile(s)).`
      : 'No distinct reasoning profile; the Code Auditor rides the tactical pool.'
    emit(REASONING_POOL_BOUND_EVENT, note, {
      bound: this.bound,
      reasoningProfiles,
      tacticalProfiles: this.opts.tacticalProfiles,
      usdCeiling: this.usdCeiling,
      maxTurnsPerShard: this.maxTurnsPerShard,
    })
  }

  /**
   * Drive one turn request through the governor: only `role: 'reasoning'` (Code Auditor shard) turns are governed; a
   * demoted turn is re-sent as `tactical` so it rides the Flash pool. `emit` receives the binding / truncation events.
   */
  async drive<R extends GovernedTurnRequest, T>(
    req: R,
    driver: (req: R) => Promise<T>,
    emit?: ReasoningPoolEmit,
  ): Promise<T> {
    if (req.role !== 'reasoning') return driver(req)
    this.reportBinding(emit)
    if (!this.bound) return driver(req)
    if (this.admit(req.branchId, emit, req.shardOps) === 'tactical')
      return driver({ ...req, role: 'tactical' })
    try {
      return await driver(req)
    } finally {
      this.settle()
    }
  }

  /** `driver` behind the governor (`emit` is resolved per call, so it may close over a sink declared later). */
  wrap<R extends GovernedTurnRequest, T>(
    emit: ReasoningPoolEmit,
    driver: (req: R) => Promise<T>,
  ): (req: R) => Promise<T> {
    return req => this.drive(req, driver, emit)
  }
}

/** Structured event: a free hunter slot went to a high-impact planned unit (`SwarmImpactAdmission`). */
export const SWARM_HIGH_IMPACT_SLOT_ADMITTED_EVENT = 'swarm.scheduler.high_impact_slot_admitted'
/** Structured truncation event: a CRUD sweep unit launched under its finite (workload-scaled) work-class lease. */
export const SWARM_CRUD_UNIT_TURN_CAPPED_EVENT = 'swarm.scheduler.crud_unit_turn_capped'

/** One structured scheduler event of a claimed planned unit (counts / ids only; no briefs). */
export interface SwarmImpactAdmissionEvent {
  readonly kind:
    | typeof SWARM_HIGH_IMPACT_SLOT_ADMITTED_EVENT
    | typeof SWARM_CRUD_UNIT_TURN_CAPPED_EVENT
  readonly detail: Record<string, unknown>
}

/** High-impact admission event, or the CRUD truncation event (with its finite lease) for a CRUD sweep unit. */
export function impactAdmissionEvent(
  unit: { readonly origin: string; readonly module: string; readonly track?: string },
  admission: SwarmImpactAdmission,
  lease: WorkClassLease,
  crud: SwarmCrudUnitTurnCap,
): SwarmImpactAdmissionEvent | null {
  const { origin, module } = unit
  if (admission.highImpact)
    return { kind: SWARM_HIGH_IMPACT_SLOT_ADMITTED_EVENT, detail: { origin, module, ...admission } }
  if (!isCrudSweepUnit(unit)) return null
  const { cap, scaled, clampedBy } = crud
  const { workClass, baseTurns: maxTurns, renewalTurns } = lease
  return {
    kind: SWARM_CRUD_UNIT_TURN_CAPPED_EVENT,
    detail: {
      origin,
      module,
      ...admission,
      workClass,
      maxTurns,
      renewalTurns,
      cap,
      scaled,
      clampedBy,
    },
  }
}

/**
 * Impact-first sink-hypothesis order (stable): pre-auth reach (`missing_authentication`) first, then structural sink
 * risk descending (`risk`, e.g. `sinkHypothesisRisk`), so high-impact entrypoints lead routine handlers.
 */
export function orderSinkHypothesesByImpact<H extends { readonly kind: string }>(
  hypotheses: readonly H[],
  risk: (h: H) => number,
): H[] {
  return hypotheses
    .map((h, i) => ({ h, i, preAuth: h.kind === 'missing_authentication' ? 0 : 1, risk: risk(h) }))
    .sort((a, b) => a.preAuth - b.preAuth || b.risk - a.risk || a.i - b.i)
    .map(x => x.h)
}

/**
 * The run's tactical pool plus its Code Auditor reasoning governor (`buildV9LiveSeam`). `resolvePool` is the shared
 * role resolver (`resolveProfilePoolForRole`); the reasoning pool is the distinct reasoning profiles only.
 */
export function bindCodeAuditorReasoningPool(
  profiles: readonly ResolvedModelProfile[],
  run: { readonly budgetUsd?: unknown },
  runDurationMs: number | undefined,
  metrics: { readonly costUsd: number },
  resolvePool: (
    role: 'tactical',
    profiles: readonly ResolvedModelProfile[],
  ) => ResolvedModelProfile[],
): { readonly pool: ResolvedModelProfile[]; readonly reasoningGov: ReasoningPoolGovernor } {
  const pool = resolvePool('tactical', profiles)
  const budget = Number(run.budgetUsd)
  const reasoningGov = new ReasoningPoolGovernor({
    reasoningPool: resolveDistinctReasoningPool(profiles, pool),
    tacticalProfiles: pool.length,
    budgetUsd: Number.isFinite(budget) ? budget : null,
    spentUsd: () => metrics.costUsd,
    ...(runDurationMs !== undefined ? { runDurationMs } : {}),
  })
  return { pool, reasoningGov }
}

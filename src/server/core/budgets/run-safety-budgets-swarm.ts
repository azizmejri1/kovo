// Swarm pool / hunter render / blueprint / work-unit sharding count ceilings (re-exported by the
// `run-safety-budgets.ts` facade, which keeps the public surface).

/**
 * Swarm pool stall circuit: consecutive hunter workers that end `stalled` with zero executed actions before the
 * coordinator opens the circuit and stops spawning (a dead model / broken tool seam would otherwise burn the whole
 * worker budget on inert sessions).
 */
export const SWARM_ZERO_ACTION_STALL_CIRCUIT_WORKERS = 3

/**
 * Hunter focus kickoff prompt-render display cap: at most this many of the focus module's high-signal leads are listed
 * in the Turn-1 briefing. Display-only — never silent: the overflow renders an explicit `…+N more (repo_search)` line and
 * the full lead set stays searchable via `repo_search`.
 */
export const SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX = 24

/**
 * Streaming Code Auditor OOM ceiling: distinct (deduped) Exploit Blueprint units one run's `SwarmBlackboard` admits.
 * Never silent: an overflow blueprint is refused with a structured `BLUEPRINT_CEILING` tool error, counted under the
 * board's `truncated.blueprints`, and reported on the `v9.option7.completed` event.
 */
export const SWARM_MAX_BLUEPRINT_UNITS = 1_000

/**
 * Swarm work-unit sharding: a multiplexed protocol family module (GraphQL family, tRPC router, one page's Server
 * Actions) with more operations than this splits into op-domain chunk units, and post-param resource sharding keeps
 * at most `SWARM_MAX_RESOURCE_SHARD_DEPTH` child-resource families past the mount. Never silent: every op lands in
 * exactly one chunk (the chunk count scales with the op count).
 */
export const SWARM_MAX_OPS_PER_PROTOCOL_UNIT = 16
export const SWARM_MAX_RESOURCE_SHARD_DEPTH = 2

/**
 * Streaming Code Auditor emission-steering display caps: unread host seeds cited in one dry-streak checkpoint nudge
 * (`swarm.code_auditor.emission_nudge`) and unread sink-hypothesis targets cited in the one-shot premature `complete()`
 * refusal. Display-only — never silent: both report the full unread count (`totalUnreadSeeds` /
 * `unauditedHypotheses`) plus a `truncated` flag / overflow count, and the full seed set stays in `repo_search`.
 */
export const AUDITOR_NUDGE_SEED_LIMIT = 3
export const AUDITOR_REFUSAL_TARGET_LIMIT = 5

/**
 * Streaming Code Auditor per-family coverage steering: at most `AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX` untouched
 * live-bound sink families are named in one live-turn coverage reminder, which activates only once the auditor has
 * streamed `AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS` blueprints. Display-only — never silent: overflow renders `…+N more`
 * and is reported on `swarm.code_auditor.family_coverage_nudge` (`untouchedFamilies`, `overflow`, `truncated`).
 */
export const AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX = 3
export const AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS = 2

/**
 * Streaming Code Auditor residual guarded-sink steering: at most this many unread, un-emitted crawled-space concrete
 * `k=v` dispatch-guarded sink hypotheses are named per already-touched family (one unguarded blueprint never satisfies
 * a family's guarded branches). Display-only — never silent: the hidden remainder adds to the reminder's `overflow`
 * (`…+N more via repo_search`) and sets `truncated` on `swarm.code_auditor.family_coverage_nudge`.
 */
export const AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY = 2

/**
 * Exploit Blueprint unit brief: char ceiling of the rendered `Request shape:` line (dispatch guards + alternate routes).
 * Never silent: a longer shape renders an explicit `…[truncated]` suffix.
 */
export const SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS = 640

/**
 * Witness replay Plane-1 captured readback fallback: newest captured read templates scored when the logged trace offers
 * no same-family readback. Never silent: a clip emits `verify.witness_replay.captured_readback_candidates_truncated`.
 * Captured frames are only request templates — the replayer re-executes the winner live in each isolated round.
 */
export const WITNESS_CAPTURED_READBACK_MAX_CANDIDATES = 128

/**
 * Template sink hypothesis code-slice header line ceilings (`renderHypothesisCodeSlice`): own declared prolog (XML lead
 * lines + trailing pre-body lines, or the first non-empty lines of a plain template), the nearest enclosing block opener
 * and the multi-hop entry document's prolog. Never silent: a clipped header is counted per hypothesis under
 * `sliceHeadersTruncated` and reported on `session.sink_compiler.hypotheses_bound`.
 */
export const TEMPLATE_SLICE_HEADER_BUDGETS = {
  prolog: 6,
  prologLead: 2,
  plainProlog: 4,
  opener: 1,
  entry: 3,
} as const

/**
 * Fair hunter-slot scheduling between streamed `bp/*` blueprints and compiled Tier-0 `hyp/*` units
 * (`swarm-unit-admission.ts` `admitNextSwarmWorker`). Never silent: every slot handed to a `hyp/*` unit ahead of a
 * queued blueprint emits `swarm.scheduler.fair_hyp_interleaved` (reason, unit tier, queued blueprints, best rank).
 *   - `maxConsecutiveBlueprintPreempts`: consecutive `bp/*` launches allowed while a live-bound `hyp/*` unit waits.
 *   - `highPriorityHypMinSpt`: `structuralPriorityTier` floor of crawled-space concrete `k=v` guarded `hyp/*` units
 *     (`same_space` 14..15, `exact` 16..17), which outrank repeat-class / repeat-endpoint blueprints (rank >= 1).
 *   - `liveBoundHypMinSpt`: `structuralPriorityTier` floor of crawled-space `hyp/*` units (8..17); speculative
 *     cross-space projections (4..7) and offline unrouted leads (0..3) never throttle blueprints.
 */
export const SWARM_FAIR_SCHEDULING_BUDGETS = Object.freeze({
  maxConsecutiveBlueprintPreempts: 1,
  highPriorityHypMinSpt: 14,
  liveBoundHypMinSpt: 8,
})

/**
 * C27 W0B impact-first scheduling (`swarm-impact-rank.ts`): at least `SWARM_HIGH_IMPACT_MIN_SHARE` of every planned /
 * re-queued unit prefix goes to high-impact work (`high_impact_sink` + `blueprint` `hyp/*` tracks) while any remains,
 * and a CRUD sweep unit (`autorize` / `policy-lead` / `proto` / `rest`) runs at most `resolveSwarmCrudUnitTurnCap`
 * turns. Never silent: each capped CRUD launch emits `swarm.scheduler.crud_unit_turn_capped` (with the cap resolution)
 * and every high-impact launch emits `swarm.scheduler.high_impact_slot_admitted` (track, running share).
 */
export const SWARM_HIGH_IMPACT_MIN_SHARE = 0.75

/**
 * Workload-scaled CRUD sweep unit turn cap (`resolveSwarmCrudUnitTurnCap`). `defaultTurns` holds up to the surface at
 * which the single-origin hunter pool saturates (`(singleOriginMax - base) * opsPerSlot` discovered ops = 720); past it
 * each CRUD unit covers proportionally more surface, so the cap grows linearly with `discoveredOps`. A single CRUD unit
 * never takes more than `runTurnFraction` of the run's global turn budget, floored at `min` (the global budget still
 * governs) and bounded by the finite `max` runaway ceiling. A standard 15m run (1080 turns, <= 720 ops) resolves 12.
 */
export const SWARM_CRUD_UNIT_TURN_BUDGET = Object.freeze({
  min: 8,
  defaultTurns: 12,
  max: 36, // kovo-cap: physical:SWARM_CRUD_UNIT_TURN_CEILING (per CRUD sweep worker; clamps report crud_unit_turn_capped)
  runTurnFraction: 0.04,
})

export interface SwarmCrudUnitTurnCapInput {
  /** The swarm's shared global turn budget (`maxTotalTurns`). */
  readonly runMaxTurns?: number
  /** Discovered operations on the app knowledge index. */
  readonly discoveredOps?: number
}

export interface SwarmCrudUnitTurnCap {
  readonly cap: number
  /** Unclamped surface-scaled turns. */
  readonly scaled: number
  /** Which ceiling bound the cap (`null` when the scaled value fit). */
  readonly clampedBy: 'run_fraction' | 'max' | null
}

/**
 * C26 W0: surface-density-scaled swarm worker slots. `base + floor(effectiveOps / opsPerSlot)` where
 * `effectiveOps = endpoints + sdlOperations + serverActions`, capped at `singleOriginMax` for single-origin loopback /
 * local-lab runs and `multiOriginMax` for multi-origin or explicitly overridden runs. `hardMax` is the absolute pool
 * ceiling; the result is further clamped by the caller's engine ceiling and the clamp is reported (`clampedBy`).
 */
export const SWARM_SURFACE_SCALED_CONCURRENCY = Object.freeze({
  base: 6,
  opsPerSlot: 40,
  singleOriginMax: 24,
  multiOriginMax: 32,
  hardMax: 32,
} as const)

export interface SurfaceScaledConcurrencyInput {
  readonly endpoints: number
  readonly sdlOperations: number
  readonly serverActions: number
  /** Distinct approved origins the run may reach. */
  readonly origins: number
  /** Operator explicitly asked for a wider pool (lifts the single-origin cap to `multiOriginMax`). */
  readonly explicitOverride?: boolean
  /** Engine-side hard ceiling (e.g. `maxWorkerConcurrency`); defaults to `hardMax`. */
  readonly engineCeiling?: number
}

export interface SurfaceScaledConcurrency {
  readonly slots: number
  /** Uncapped `base + floor(effectiveOps / opsPerSlot)`. */
  readonly scaled: number
  readonly effectiveOps: number
  readonly cap: number
  /** Which ceiling bound the result (`null` when the scaled value fit). */
  readonly clampedBy: 'surface_cap' | 'engine_ceiling' | null
}

const nonNegInt = (n: number): number => (Number.isFinite(n) && n > 0 ? Math.floor(n) : 0)

/** Surface-density-scaled worker slots (see `SWARM_SURFACE_SCALED_CONCURRENCY`). Pure. */
export function resolveSurfaceScaledConcurrency(
  input: SurfaceScaledConcurrencyInput,
): SurfaceScaledConcurrency {
  const b = SWARM_SURFACE_SCALED_CONCURRENCY
  const effectiveOps =
    nonNegInt(input.endpoints) + nonNegInt(input.sdlOperations) + nonNegInt(input.serverActions)
  const scaled = b.base + Math.floor(effectiveOps / b.opsPerSlot)
  const surfaceCap =
    input.explicitOverride === true || nonNegInt(input.origins) > 1
      ? b.multiOriginMax
      : b.singleOriginMax
  const engine = Math.max(
    1,
    Math.min(b.hardMax, nonNegInt(input.engineCeiling ?? b.hardMax) || b.hardMax),
  )
  const cap = Math.min(surfaceCap, engine)
  const slots = Math.max(1, Math.min(scaled, cap))
  const clampedBy = scaled <= cap ? null : engine < surfaceCap ? 'engine_ceiling' : 'surface_cap'
  return { slots, scaled, effectiveOps, cap, clampedBy }
}

/** Workload-scaled CRUD sweep unit turn cap (see `SWARM_CRUD_UNIT_TURN_BUDGET`). Pure. */
export function resolveSwarmCrudUnitTurnCap(
  input: SwarmCrudUnitTurnCapInput = {},
): SwarmCrudUnitTurnCap {
  const b = SWARM_CRUD_UNIT_TURN_BUDGET
  const s = SWARM_SURFACE_SCALED_CONCURRENCY
  const saturationOps = (s.singleOriginMax - s.base) * s.opsPerSlot
  const ops = nonNegInt(input.discoveredOps ?? 0)
  const scaled = Math.round(b.defaultTurns * Math.max(1, ops / saturationOps))
  const runTurns = nonNegInt(input.runMaxTurns ?? 0)
  const runShare = runTurns > 0 ? Math.floor(runTurns * b.runTurnFraction) : b.max
  const ceiling = Math.max(b.min, Math.min(b.max, runShare))
  if (scaled <= ceiling) return { cap: scaled, scaled, clampedBy: null }
  return { cap: ceiling, scaled, clampedBy: runShare < b.max ? 'run_fraction' : 'max' }
}

/**
 * C27 W1: agentic runs launch the swarm at `T=0` and stream the `$0` pre-swarm Autorize stage CONCURRENTLY
 * (`startAsyncPreSwarmStream`). Its sweep/replay slot stop trips once it has spent this fraction of the run window
 * that remained at launch; kernel confirmation of already-found anomalies honours only the run stop. Never silent: the
 * trip emits `pre_swarm.wallclock_ceiling_reached` (ceiling, window, elapsed) and the stage reports
 * `PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON` as its `stopReason`. `--no-llm` (sole driver) never applies it.
 */
export const PRE_SWARM_MAX_WALLCLOCK_FRACTION = 0.2
export const PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON = 'pre_swarm_wallclock_ceiling'

export interface PreSwarmWallclockCeiling {
  /** Wall-clock ms the concurrent pre-swarm sweep/replay may spend (`Infinity` for an unbounded run window). */
  readonly ceilingMs: number
  /** Run window (ms to the run deadline) the ceiling was scaled from. */
  readonly windowMs: number
}

/** Concurrent pre-swarm wall-clock ceiling scaled to the remaining run window (see above). Pure. */
export function resolvePreSwarmWallclockCeiling(windowMs: number): PreSwarmWallclockCeiling {
  if (!Number.isFinite(windowMs)) return { ceilingMs: Number.POSITIVE_INFINITY, windowMs }
  const window = Math.max(0, Math.floor(windowMs))
  return { ceilingMs: Math.floor(window * PRE_SWARM_MAX_WALLCLOCK_FRACTION), windowMs: window }
}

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
export const SWARM_HIGH_IMPACT_MIN_SHARE = 0.45

/**
 * Workload-scaled CRUD sweep unit turn cap (`resolveSwarmCrudUnitTurnCap`). `defaultTurns` holds up to the surface at
 * which the single-origin hunter pool saturates (`(singleOriginMax - base) * opsPerSlot` discovered ops = 720); past it
 * each CRUD unit covers proportionally more surface, so the cap grows linearly with `discoveredOps`. A single CRUD unit
 * never takes more than `runTurnFraction` of the run's global turn budget, floored at `min` (the global budget still
 * governs) and bounded by the finite `max` runaway ceiling (C30: 20, so one early read-only lead cannot burn the turns of
 * the downstream units). A standard 15m run (1080 turns, <= 720 ops) resolves 12.
 */
export const SWARM_CRUD_UNIT_TURN_BUDGET = Object.freeze({
  min: 8,
  defaultTurns: 12,
  max: 20, // kovo-cap: physical:SWARM_CRUD_UNIT_TURN_CEILING (per CRUD sweep worker; clamps report crud_unit_turn_capped)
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

/**
 * C32 W1: hard Plane-1 pre-swarm deadlines, enforced by a real child `AbortSignal` (never only a polled slot stop), so
 * a tarpit / slow origin can never hold the concurrent stage (sweep, replay AND kernel confirmation) past
 * `stageMaxMs`; the coverage-gap seed sweep gets its own shorter child signal. On a trip the stage reports
 * `PRE_SWARM_STAGE_DEADLINE_STOP_REASON`; a clean settle emits `pre_swarm.stage_settled_within_ceiling`.
 */
export const PRE_SWARM_STAGE_DEADLINES = Object.freeze({
  stageMaxMs: 120_000, // kovo-cap: physical:PRE_SWARM_STAGE_HARD_DEADLINE (stopReason pre_swarm_stage_deadline)
  seedSweepMaxMs: 45_000, // kovo-cap: physical:PRE_SWARM_SEED_SWEEP_DEADLINE (stopReason pre_swarm_stage_deadline)
} as const)
export const PRE_SWARM_STAGE_DEADLINE_STOP_REASON = 'pre_swarm_stage_deadline'

export interface PreSwarmStageDeadlines {
  /** Hard stage deadline (ms from stage start; `Infinity` = only the run signal bounds it). */
  readonly stageMs: number
  /** Seed-sweep child deadline (ms from stage start, never above `stageMs`). */
  readonly seedSweepMs: number
}

/**
 * Stage + seed-sweep deadlines from the stage's wall-clock ceiling: the concurrent (agentic) stage is clamped to
 * `stageMaxMs`; the `--no-llm` sole-driver stage keeps its run window (`ceilingMs` = ms to the run deadline). Pure.
 */
export function resolvePreSwarmStageDeadlines(
  ceilingMs: number,
  concurrent: boolean,
): PreSwarmStageDeadlines {
  const base = Number.isFinite(ceilingMs)
    ? Math.max(0, Math.floor(ceilingMs))
    : Number.POSITIVE_INFINITY
  const stageMs = concurrent ? Math.min(base, PRE_SWARM_STAGE_DEADLINES.stageMaxMs) : base
  return { stageMs, seedSweepMs: Math.min(stageMs, PRE_SWARM_STAGE_DEADLINES.seedSweepMaxMs) }
}

/**
 * C32 2-lane fair-share hunter scheduler (`engine/swarm-lane-scheduler.ts`): weighted deficit round-robin shares of the
 * `leads` lane (Code Auditor `bp/*` blueprints + Plane-1 differential leads) and the `surface` lane (unprobed mutations
 * first, then high-impact `0`-hop sinks and the rest). An empty lane's share is redistributed to the other (work
 * stealing). Shares sum to 1. Pass-1 units always run before any Pass-2 lead retry.
 */
export const SWARM_LANE_SHARES = Object.freeze({
  leads: 0.6,
  surface: 0.4,
} as const)

/**
 * C29 W0A finite work-class turn leases (`engine/swarm-turn-leases.ts`, replacing the CRUD-only unit turn cap and the
 * open-ended hunter lease). Every unit gets its work class's base lease plus at most ONE `progressRenewalTurns` renewal
 * (on the first kernel confirmation); `maxConsecutiveNonConfirmingVerify` non-confirming
 * `verify_finding` verdicts in a row trip the unit-wide circuit breaker. C30 tightens the `hyp` / `scout` leases so one
 * speculative unit cannot hold a hunter slot for long. Never silent: every yield is counted on
 * `swarm.worker.lease_yielded`.
 */
export const SWARM_WORK_CLASS_LEASES = Object.freeze({
  hypHighSpt: 22,
  hyp: 16,
  bp: 20,
  scout: 16,
  autorize: 16,
  proto: 18,
  rest: 14,
  siblingSweep: 12,
  progressRenewalTurns: 10,
  maxConsecutiveNonConfirmingVerify: 5,
} as const)

/** Run-window fraction past which active hunters receive the wind-down preemption signal (finish, never start). */
export const SWARM_HUNTER_WIND_DOWN_RUN_FRACTION = 0.8

/**
 * C29 W0A burn-rate pacer (`resolveBurnRatePoolWidth`): while observed spend lags the paced target burn (`targetUsd`,
 * capped by the run budget, spread linearly over the run window) by more than `lagRatio` and the provider 429 rate is
 * `0`, the active pool widens by `stepSlots` up to `maxWidth`, never past the `LlmConcurrencyGovernor` limit.
 */
export const SWARM_BURN_RATE_PACER = Object.freeze({
  targetUsd: 8,
  maxWidth: 32,
  stepSlots: 4,
  lagRatio: 0.85,
} as const)

/**
 * C30 Code Auditor mission pool (THE registry the CAM scheduler `code-auditor-scheduler.ts` and Gate A
 * `swarm-blueprint-gate.ts` read): `governorShare` of the LLM governor limit, clamped to `maxSlots` (`minSlots` when no
 * governor is wired). Each mission runs at most `missionMaxTurns` turns and passes the Coverage Gate once it checked
 * `missionMinReadFraction` of its targets; one root cause holds at most `maxBlueprintsPerRootCause` unconfirmed
 * blueprints. A Tier-D variant seed packs its call sites into at most `maxVariantMissionsPerSeed` missions (sites past
 * that ceiling are reported as `overflowCallSites` on `swarm.code_auditor.variant_truncated`). Mission leasing pauses
 * once the hunter blueprint queue reaches `max(blueprintQueueHighFloor, blueprintQueueHighPerSlot * poolCap)` and
 * resumes at `max(blueprintQueueLowFloor, poolCap)` (hysteresis; each flip emits `mission_paused` / `mission_resumed`).
 * Mission turns share the run's global `maxTotalTurns`: the pool may spend at most `runTurnFraction` of it (matching the
 * 40% USD share, so >= 60% stays reserved for live hunters), floored at one full mission (`missionMaxTurns`) and never
 * above `maxTotalTurns` (`resolveCodeAuditorTurnCeiling`; the scheduler stops with `turn_budget`). A mission kickoff
 * (targets + contracts + paired Server Actions) renders within `kickoffBytes`; dropped lines are counted as
 * `kickoffOmitted` / `actionsOmitted` on `swarm.code_auditor.mission_started`.
 */
export const CODE_AUDITOR_POOL_BOUNDS = Object.freeze({
  minSlots: 2,
  maxSlots: 8,
  governorShare: 0.3,
  missionMaxTurns: 24,
  missionMinReadFraction: 0.75,
  maxBlueprintsPerRootCause: 3,
  maxVariantMissionsPerSeed: 8,
  blueprintQueueHighFloor: 16,
  blueprintQueueHighPerSlot: 2,
  blueprintQueueLowFloor: 8,
  runTurnFraction: 0.4,
  kickoffBytes: 12 * 1024, // kovo-cap: physical:CAM_MISSION_CONTEXT_WINDOW
} as const)

/** CAM mission turn ceiling for a run's global turn budget (`Infinity` when the run has no finite turn budget). Pure. */
export function resolveCodeAuditorTurnCeiling(maxTotalTurns: number | undefined): number {
  const total =
    typeof maxTotalTurns === 'number' && Number.isFinite(maxTotalTurns)
      ? Math.floor(maxTotalTurns)
      : 0
  if (total <= 0) return Number.POSITIVE_INFINITY
  const b = CODE_AUDITOR_POOL_BOUNDS
  return Math.min(total, Math.max(b.missionMaxTurns, Math.floor(total * b.runTurnFraction)))
}

/**
 * C30 Gate-B Flash skeptic (`engine/code-auditor-skeptic.ts`): at most `sliceBudgetBytes` of jailed source around the
 * cited chain (`sliceRadiusLines` either side of each location; cited locations the budget could not show are counted on
 * the decision as `omittedLocations` and on `swarm.code_auditor.blueprint_skeptic`), one `maxOutputTokens` turn within
 * `timeoutMs`, a `reasonChars` reason and an `errorChars` failure note.
 */
export const CODE_AUDITOR_SKEPTIC_BOUNDS = Object.freeze({
  sliceBudgetBytes: 8 * 1024,
  sliceRadiusLines: 12,
  timeoutMs: 20_000,
  maxOutputTokens: 300,
  reasonChars: 240,
  errorChars: 200,
} as const)

/**
 * C30 `read_call_chain` import-closure walk: each call indexes the repo through the bounded, secret-free
 * `policy-source-walk` (server-first order) to build the anchor file's import closure. A walk these ceilings cut is
 * reported on the pack as `closureTruncated` (never a silently partial graph); `read_source` / `grep_source` page on.
 */
export const CODE_AUDITOR_CALLCHAIN_CLOSURE_WALK = Object.freeze({
  maxFiles: 4_000,
  maxFileBytes: 256 * 1024,
  maxTotalBytes: 24 * 1024 * 1024,
  maxDepth: 16,
} as const)

/**
 * C30 `read_call_chain` pack ceilings (OOM + model-context guards; the tool-result byte fit trims further). Every cut is
 * counted on the pack as `packTruncated` (dropped items per bound) and on `swarm.code_auditor.callchain_truncated`:
 * `maxSliceLines` lines per returned slice (`read_source` pages the rest), `maxHopFanout` resolved callees / callers
 * per frontier function, `maxHopNodes` hop nodes per direction, `maxArgTextChars` display chars per call argument
 * (taint is judged on the full text), `maxClosureFiles` files parsed into the import-closure graph,
 * `maxDefinitionsPerSymbol` definitions resolved per called name, and `maxCallSitesPerSymbol` call sites scanned per
 * callee when walking callers.
 */
export const CODE_AUDITOR_CALLCHAIN_PACK_BOUNDS = Object.freeze({
  maxSliceLines: 160,
  maxHopFanout: 8,
  maxHopNodes: 32,
  maxArgTextChars: 80,
  maxClosureFiles: 96,
  maxDefinitionsPerSymbol: 64,
  maxCallSitesPerSymbol: 256,
} as const)

/**
 * C30 on-demand `Next-Action` pairing chunk cache (`engine/next-action-on-demand.ts`): one per CAM run (owned by the
 * run's blueprint admission, cleared at run end), so later pairings reuse chunk bodies earlier ones fetched. OOM guard:
 * at most `maxEntries` bodies and `maxBytes` chars in total; a body the bounds refuse is counted as `cacheRefused` on
 * `swarm.code_auditor.next_action_paired` (it is still searched, just re-fetched by a later pairing).
 */
export const CODE_AUDITOR_PAIR_CHUNK_CACHE = Object.freeze({
  maxEntries: 64,
  maxBytes: 16 * 1024 * 1024,
} as const)

/**
 * C30 on-demand `Next-Action` pairing fetch bounds (`engine/next-action-on-demand.ts`): one page `GET` of at most
 * `maxPageBytes`, then at most `maxChunkFetches` uncached client chunks of at most `maxChunkBytes` each, every fetch
 * aborted after `timeoutMs`. Never silent: a body that reaches its byte bound sets `truncatedBytes` and a fetch-budget
 * cut reports `chunk_budget_exhausted` + `unsearchedChunks`, both on `swarm.code_auditor.next_action_paired`.
 */
export const NEXT_ACTION_ON_DEMAND_BOUNDS = Object.freeze({
  maxPageBytes: 512 * 1024, // kovo-cap: physical:NEXT_ACTION_ON_DEMAND_PAGE_BYTES (reports truncatedBytes)
  maxChunkBytes: 2 * 1024 * 1024, // kovo-cap: physical:NEXT_ACTION_ON_DEMAND_CHUNK_BYTES (reports truncatedBytes)
  maxChunkFetches: 12, // kovo-cap: physical:NEXT_ACTION_ON_DEMAND_REQUESTS
  timeoutMs: 8_000, // kovo-cap: physical:NEXT_ACTION_ON_DEMAND_TIMEOUT
} as const)

/**
 * C29 W0A resource-grouped Autorize unit coalescing (`planAutorizeWorkUnits`): single-op Tier-0 dossiers group by
 * `(origin, transport, resourcePrefix)` (the first `resourcePrefixDepth` static path segments) into units of
 * `[minOpsPerUnit, maxOpsPerUnit]` operations; sparse resource groups of one origin x transport pool together. Never
 * lossy: every operation keeps its full dossier block in exactly one unit brief.
 */
export const SWARM_AUTORIZE_COALESCE = Object.freeze({
  minOpsPerUnit: 4,
  maxOpsPerUnit: 8,
  resourcePrefixDepth: 2,
} as const)

/**
 * C34 Turn-0 CAM verification recipe compile (`engine/code-auditor-recipe.ts`): at most `TURN0_RECIPE_CONCURRENCY`
 * recipe compiles in flight, each aborted after `TURN0_RECIPE_TIMEOUT_MS`; a canonical recipe carries at most
 * `TURN0_RECIPE_MAX_STEPS` prereq steps (`canonicalizeRecipeDraft` refuses a longer draft with `TOO_MANY_STEPS`, never
 * a silent clip). A CLI-bridge mission whose JSON output fails the recipe contract gets at most
 * `BRIDGE_REPAIR_MAX_TURNS` repair turns before it is reported failed.
 */
export const TURN0_RECIPE_CONCURRENCY = 4
export const TURN0_RECIPE_TIMEOUT_MS = 15_000 // kovo-cap: physical:TURN0_RECIPE_TIMEOUT
export const TURN0_RECIPE_MAX_STEPS = 12
export const BRIDGE_REPAIR_MAX_TURNS = 4

/**
 * C34 CAM GraphQL dependency-injection ops one mission brief may pair with resolver targets, and the Gate-B skeptic's
 * source slice: `CAM_SKEPTIC_SLICE_RADIUS_LINES` lines around the cited sink, at most `CAM_SKEPTIC_BUDGET_BYTES` bytes
 * in total. Never silent: overflow ops / clipped slices are counted on the mission's completion event.
 */
export const CAM_GRAPHQL_DI_OPS_PER_MISSION = 8
export const CAM_SKEPTIC_SLICE_RADIUS_LINES = 24
export const CAM_SKEPTIC_BUDGET_BYTES = 16_384

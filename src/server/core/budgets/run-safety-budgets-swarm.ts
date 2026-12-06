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

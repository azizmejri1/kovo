/**
 * Witness-replay recovery and RSC Flight projection ceilings (split from `run-safety-budgets.ts`, re-exported there).
 *
 * Every ceiling is a finite physical DoS/OOM bound. Hitting one emits a secret-free
 * `verify.witness_replay.*` telemetry counter and fails closed — never a silent clip.
 */

/**
 * Bounded witness-replay recovery per round:
 * - `maxSetupConflictRetriesPerRound`: conflict/validation-reactive victim setup re-sends
 *   (`verify.witness_replay.setup_conflict_retry_exhausted`, fails closed `victim_setup_failed`);
 * - `maxMutatedSiblingSlotsPerRetry`: sibling body slots salted per retry (`setup_conflict_slot_cap_hit`);
 * - `maxAuxCredMintStepsPerRound`: per-persona auxiliary `x-*` credential mint replays
 *   (`aux_cred_mint_limit_exceeded`, fails closed `capability_unbound`);
 * - `maxRscUpgradeProbesPerRound`: `RSC: 1` readback upgrade probes (`rsc_readback_upgrade_rejected`);
 * - `maxSecondaryFkVictimMintsPerRound`: pre-anchor fresh victim FK entity mints per round
 *   (`secondary_fk_victim_minted`);
 * - `maxSecondaryFkCleanupDeletesPerReplay`: attacker-owned created-record cleanup deletes per replay
 *   (`secondary_fk_cleanup_executed`, `secondary_fk_cleanup_cap_hit`).
 */
export const WITNESS_REPLAY_RECOVERY_BUDGETS = Object.freeze({
  maxSetupConflictRetriesPerRound: 2,
  maxMutatedSiblingSlotsPerRetry: 4,
  maxAuxCredMintStepsPerRound: 4,
  maxRscUpgradeProbesPerRound: 1,
  maxSecondaryFkVictimMintsPerRound: 1,
  maxSecondaryFkCleanupDeletesPerReplay: 4,
} as const)

/**
 * `text/x-component` RSC page Flight props projection: body bytes, framed rows, React element nesting walked, and
 * collected props objects. Exceeding any emits `verify.witness_replay.rsc_flight_projection_truncated` and the
 * projection fails closed (no `responseJson`).
 *
 * Canary-guided retention: a projection given host anchors (minted canaries / target entity ids) may scan up to
 * `maxAnchorScanProps` props objects, then keeps only the anchor-bearing subtrees (anchor props, their ancestors and
 * descendants) capped at `maxCollectedProps` and reported as `rsc_flight_projection_anchor_retained`;
 * `maxAnchorScanValues` bounds the anchor search walk. No anchor-bearing subtree within those ceilings still fails
 * closed with the truncation counter.
 */
export const RSC_FLIGHT_PROJECTION_BUDGETS = Object.freeze({
  maxBodyBytes: 512 * 1024,
  maxRows: 2_048,
  maxPropsDepth: 40,
  maxCollectedProps: 1_024,
  maxAnchorScanProps: 4_096,
  maxAnchorScanValues: 512 * 1024,
} as const)

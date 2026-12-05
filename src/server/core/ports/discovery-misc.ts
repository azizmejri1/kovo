/**
 * Pure primitives shared by the `discovery` layer and its orchestration consumers (C15 Phase 2B).
 *
 * Hosting them in `core` lets `discovery` read the same values the orchestration schedulers use
 * without a `discovery -> orchestration` upward import. `frontier-scheduler.ts` re-exports them for
 * its existing importers.
 */

/** Dead-end strikes (terminal attempts with no progress) before a frontier node / open chain hypothesis is exhausted. */
export const DEAD_END_STRIKE_LIMIT = 2

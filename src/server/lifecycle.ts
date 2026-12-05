/**
 * Persisted lifecycle facade plus the Always-On Emit-Only Liveness Checker (`R3-20`).
 *
 * The persisted state machine lives below `app` so the storage layer enforces it without an upward
 * import: transition tables/validator + startup stash in `core/ports/lifecycle.ts`, SQL co-transitions
 * + startup crash recovery in `storage/repos/lifecycle-persistence.ts`. Both are re-exported here.
 * The always-on, emit-only `checkRunLiveness()` invoked in the scheduler wake loop lives in
 * `orchestration/execution-liveness.ts` (the scheduler's own layer) and is re-exported here too.
 */
export * from './core/ports/lifecycle.ts'
export * from './storage/repos/lifecycle-persistence.ts'
export * from './orchestration/execution-liveness.ts'

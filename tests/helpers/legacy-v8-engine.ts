/**
 * Kill-v8 Stage 1 (pure Option 7 v9 cutover): legacy v8 investigation-mechanics suites pin their whole
 * test process to the `KOVO_V9_ENGINE=0` rollback switch.
 *
 * Pure v9 owns every live (non-`--no-llm`) run by default, so a run placed directly into the
 * `investigation` phase is resumed by the v9 engine and NEVER reaches v8 `driveInvestigation`
 * (scheduler dispatch, slot rotation, chain planner, v8 specialist approvals/lifecycle). Suites that
 * assert those v8 mechanics import this module (side effect only) so they keep exercising v8 until
 * Kill-v8 Stage 2 deletes the v8 path together with every suite that imports this file
 * (`grep -rl "helpers/legacy-v8-engine.ts" tests`).
 *
 * Each `node --test` file runs in its own process, so the pin never leaks into v9 suites.
 */
process.env.KOVO_V9_ENGINE = '0'

export const LEGACY_V8_ENGINE_ROLLBACK = '0'

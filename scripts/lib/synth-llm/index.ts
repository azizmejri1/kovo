/** Synth-LLM public barrel: only the symbols the sim suites (and future CLI) consume. */
export { runSynthExecution, type SynthHermeticTarget } from './execution-harness.ts'
export { checkSynthRunInvariants } from './invariants.ts'
export {
  adversarialLiarPolicy,
  chaosFuzzerPolicy,
  idealOraclePolicy,
  schemaExplorerPolicy,
  type SynthPolicy,
} from './policies.ts'
export { replayCassettePolicy, scriptedPolicy } from './replay-policies.ts'
export { createSynthLlmServer, type SynthLlmServer } from './server.ts'
export { synthesizeArgsFromSchema } from './schema-synth.ts'
export { forcedFromRepro, MAX_REPRO_BYTES, shrinkSynthFailure } from './shrink.ts'
export type { SynthTargetManifest, SynthTelemetry } from './types.ts'

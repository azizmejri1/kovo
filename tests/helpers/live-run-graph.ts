/**
 * Test helpers over the production composition root: compose a run's `RunGraph` (`composeRun`) and open its shared
 * `RunSession` (`openRunSession`) exactly as `Execution` does, then build the live Option 7 seam over it.
 */
import { composeRun, type RunComposeDeps } from '../../src/server/app/compose/compose-run.ts'
import { buildV9LiveSeam, type V9Option7ExecutionSeam } from '../../src/server/engine/index.ts'
import {
  openRunSession,
  runRunSession,
  type RunSession,
} from '../../src/server/orchestration/run-session.ts'
import {
  createLlmTurnSource,
  createNullTurnSource,
} from '../../src/server/orchestration/run-session-turn-sources.ts'
import type { Run } from '../../src/server/store.ts'

/** The agentic (`LlmTurnSource`) session for `run` over a freshly composed `RunGraph`. */
export function openLiveTestSession(deps: RunComposeDeps, run: Run): RunSession {
  return openRunSession(composeRun(deps, run), run, createLlmTurnSource())
}

/** The live Option 7 seam for `run` (replaces the retired `buildV9LiveSeam(host, run)` two-argument form). */
export function buildLiveTestSeam(deps: RunComposeDeps, run: Run): V9Option7ExecutionSeam {
  return buildV9LiveSeam(openLiveTestSession(deps, run))
}

/** The `--no-llm` (`NullTurnSource`) run over a freshly composed `RunGraph` (replaces `runV10MatrixSweepNoLlm`). */
export function runNullTestSession(deps: RunComposeDeps, run: Run) {
  return runRunSession(composeRun(deps, run), run, createNullTurnSource())
}

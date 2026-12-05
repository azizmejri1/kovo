/**
 * Class-level contract for the retired certified default-ON feature flags (Plan M1-M3): the v10 Lead Market, matrix
 * sweep, policy leads and browser discovery, and the v11 control choreography and World Builder, are unconditional
 * pipeline stages. No `src/server` / `worker` source reads any of them (zero env read), and the shared default-ON
 * parser is gone with them. The pipeline-flag ratchet (`scripts/check-seam-reachability.ts`) is at `[]`, so a
 * re-introduced flag read fails closed.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { BASELINE_REL, checkSeamReachability, isPipelineFlag, readBaseline } from '../scripts/check-seam-reachability.ts'

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..')

const RETIRED_DEFAULT_ON_FLAGS = [
  'KOVO_V10_LEAD_MARKET', 'KOVO_V10_MATRIX_SWEEP', 'KOVO_V10_POLICY_LEADS', 'KOVO_V9_BROWSER_DISCOVERY',
  'KOVO_V11_CONTROL_CHOREOGRAPHY', 'KOVO_V11_WORLD_BUILDER',
] as const

test('every retired default-ON flag is a pipeline flag the seam ratchet guards', () => {
  for (const name of RETIRED_DEFAULT_ON_FLAGS) assert.equal(isPipelineFlag(name), true, name)
})

test('zero pipeline flags remain: no source reads one and the committed baseline is empty', () => {
  const report = checkSeamReachability(REPO)
  assert.deepEqual(report.violations, [])
  assert.deepEqual(report.current.pipelineFlags, [], 'no src/server or worker source reads a pipeline flag')
  assert.deepEqual(readBaseline(join(REPO, BASELINE_REL)).pipelineFlags, [], 'the down-only ratchet is at []')
})

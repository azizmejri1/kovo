/**
 * Systemic Quality Move Q2 Regression Tests (live subset) — `just-bash` Timeout Alignment.
 *
 * Verifies (Docker-free, zero benchmark contamination):
 *  - `worker/bridge.ts` `just-bash` timeout alignment: `executionLimits.maxExecutionTimeMs` aligns
 *    with bounded `timeoutMs` (clamped `[1_000, 120_000]`) instead of silently killing at 30s;
 *  - `agent-session.ts` carries no raw dynamic `new RegExp()`;
 *  - zero benchmark contamination across `src/server/` and `worker/`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { scanSourceTreeForContamination } from '../scripts/check-v8-contamination.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// ---------------------------------------------------------------------------
// worker/bridge.ts just-bash timeout alignment + anti-contamination + zero raw dynamic RegExp
// ---------------------------------------------------------------------------
test('Q2.6: worker/bridge.ts aligns just-bash maxExecutionTimeMs with bounded timeoutMs and preserves safety invariants', () => {
  const bridgeSrc = readFileSync(join(REPO_ROOT, 'worker/bridge.ts'), 'utf8')
  assert.match(bridgeSrc, /MAX_EXEC_TIMEOUT_MS\s*=\s*120_000/)
  assert.match(bridgeSrc, /function clampExecTimeoutMs/)
  assert.match(bridgeSrc, /executionLimitProfile:\s*'hardened'/)
  assert.match(bridgeSrc, /executionLimits:\s*\{\s*maxExecutionTimeMs:\s*boundedExecutionTimeMs\s*,?\s*\}/)
  assert.match(bridgeSrc, /createSandbox\(effectiveTimeoutMs\)/)
  assert.match(bridgeSrc, /createSandbox\(MAX_EXEC_TIMEOUT_MS\)/)

  // Verify zero unguarded `new RegExp(` in agent-session.ts.
  const sessionSrc = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-session.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
  assert.equal(/\bnew\s+RegExp\s*\(/.test(sessionSrc), false, 'agent-session.ts must not use raw dynamic new RegExp()')

  // Zero benchmark contamination across src/server/ and worker/.
  const scan = scanSourceTreeForContamination(REPO_ROOT)
  assert.equal(scan.ok, true, `v8 contamination detected: ${JSON.stringify(scan.hits)}`)
})

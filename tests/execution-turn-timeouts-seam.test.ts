/**
 * Seam contract: `ExecutionOptions.turnTimeouts` (constructor option, never an env flag) reaches the `composeRun`
 * composition-root deps, which feed `createV9TurnDriver` via the live adapters; omitting it composes no override.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { Execution } from '../src/server/execution.ts'

type ComposeDepsFn = (
  this: unknown,
  run: unknown,
  profiles: readonly unknown[],
  signal: AbortSignal,
) => Record<string, unknown>
const runComposeDeps = (Execution.prototype as unknown as { runComposeDeps: ComposeDepsFn })
  .runComposeDeps

function composeDepsWith(turnTimeouts: unknown): Record<string, unknown> {
  const host = { turnTimeouts, runMaxDurationMs: () => 60_000, permitted: () => true }
  return runComposeDeps.call(
    host,
    { id: 'run_turn_timeouts_seam' },
    [],
    new AbortController().signal,
  )
}

test('Execution turnTimeouts option threads into composeRun deps (and is absent when unset)', () => {
  const overrides = { firstEventTimeoutMs: 1_234, idleTimeoutMs: 2_345, totalTimeoutMs: 9_876 }
  assert.deepEqual(composeDepsWith(overrides).turnTimeouts, overrides)
  assert.equal('turnTimeouts' in composeDepsWith(undefined), false)
})

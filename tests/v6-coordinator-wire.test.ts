/**
 * v6 Phase 4 coordinator wiring tests (plans/better-architecture.md §3.3), updated for Track B Cut 2.
 *
 * The tool-equipped paginated coordinator session and heuristic chain-round synthesizer are retired
 * in favour of the World Graph + single-turn planner; what remains verified here: the lossy
 * `ColdGraphCompactor` / `CrossHostSynthesizer` stay deleted and the deterministic `decideNext()`
 * primitive keeps K=2 empty-round termination (its v8 planner caller was deleted in Kill-v8 Stage 2).
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  EMPTY_PLANNER_ROUND_LIMIT,
  decideNext,
} from '../src/server/graph-coordinator.ts'
import { collectAllPages } from '../src/server/execution.ts'

test('K=6 halt semantics are preserved by decideNext diminishing returns (K=2), not an in-LLM stop', () => {
  assert.equal(EMPTY_PLANNER_ROUND_LIMIT, 2)
  assert.equal(decideNext({ consecutiveEmptyPlannerRounds: 1 }).decision, 'continue')
  assert.equal(decideNext({ consecutiveEmptyPlannerRounds: 2 }).reason, 'diminishing_returns')
  const source = readFileSync(new URL('../src/server/execution.ts', import.meta.url), 'utf8')
  assert.ok(!/consecutiveDrySteps\s*>=/.test(source), 'no duplicated in-LLM dry-streak stop')
})

test('ColdGraphCompactor, CrossHostSynthesizer and the heuristic chain-round synthesizer are deleted from the tree', () => {
  assert.equal(existsSync(new URL('../src/server/compactor.ts', import.meta.url)), false)
  const source = readFileSync(new URL('../src/server/execution.ts', import.meta.url), 'utf8')
  assert.ok(!source.includes('ColdGraphCompactor'), 'compactor symbol removed')
  assert.ok(!source.includes('CrossHostSynthesizer'), 'cross-host synthesizer removed')
  assert.ok(!source.includes('runCrossHostSynthesizer'), 'cross-host call site removed')
  assert.ok(!source.includes('chainHypothesisDispatchSteps'), 'legacy chain-round dispatch is retired')
  assert.ok(!source.includes('dispatchChainRound'), 'legacy chain-round wrapper is retired')
  const collect = collectAllPages((offset, limit) => Array.from({ length: Math.max(0, 1200 - offset) }, (_, i) => offset + i).slice(0, limit), 500)
  assert.equal(collect.length, 1200)
})

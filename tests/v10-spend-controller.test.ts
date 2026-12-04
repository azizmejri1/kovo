/**
 * Wave 3 budget / turn governance (Formbricks + Documenso Wave 2 KVM forensics):
 *   1. The v9 global turn ceiling scales with the run's USD budget and window (a $8 / 30m Flash run is no longer
 *      paused at 1200 turns / ~$0.60), stays backward-compatible without a budget, and is bounded by a finite ceiling.
 *   2. `SpendController` honors the run's request budget once forwarded.
 *   3. The host stop seam is composed with the turn driver's terminal signal so engine loops stop on exhaustion.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { resolveV9GlobalTurnBudget, V9_GLOBAL_TURN_BUDGET_DEFAULTS, V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS } from '../src/server/run-safety-budgets.ts'
import { composeV9ShouldStop } from '../src/server/engine/index.ts'
import { computeV9MaxGlobalTurns } from '../src/server/engine/live-turn-driver.ts'
import { SpendController } from '../src/server/engine/spend-controller.ts'

const MIN = 60_000

test('turn ceiling: omitting budgetUsd keeps the legacy duration-only curve', () => {
  assert.equal(computeV9MaxGlobalTurns(10 * MIN), 720)
  assert.equal(computeV9MaxGlobalTurns(30 * MIN), 1200)
  assert.equal(computeV9MaxGlobalTurns(5 * MIN), 480)
  assert.equal(computeV9MaxGlobalTurns(), 1200, 'missing window defaults to 30m')
  assert.equal(computeV9MaxGlobalTurns(Number.NaN, Number.NaN), 1200)
  assert.equal(resolveV9GlobalTurnBudget({ maxDurationMs: 30 * MIN }).source, 'duration')
})

test('turn ceiling: an $8 / 30m Flash run gets 6000 turns so USD budget and wall clock govern termination', () => {
  const r = resolveV9GlobalTurnBudget({ maxDurationMs: 30 * MIN, budgetUsd: 8 })
  assert.equal(r.maxTurns, 6000)
  assert.equal(r.source, 'budget_scaled')
  assert.equal(r.durationScaled, 1200)
  assert.equal(r.truncated, true, '8000 requested turns are clamped to the 6000 hard ceiling (surfaced, never silent)')
  assert.equal(computeV9MaxGlobalTurns(30 * MIN, 8), 6000)
  // ~$0.60 of Flash spend at 1200 turns was 7.5% of the budget; the new ceiling clears >= 5x that headroom.
  assert.ok(r.maxTurns >= 5 * V9_GLOBAL_TURN_BUDGET_DEFAULTS.baseMaxTurns)
})

test('turn ceiling: budget scaling is bounded by the run window, the hard ceiling, and never drops below the legacy base', () => {
  assert.equal(computeV9MaxGlobalTurns(30 * MIN, 1), 1200, '$1 never lowers the duration base')
  assert.equal(computeV9MaxGlobalTurns(30 * MIN, 0.25), 1200)
  assert.equal(computeV9MaxGlobalTurns(30 * MIN, 3), 3000)
  assert.equal(computeV9MaxGlobalTurns(5 * MIN, 8), 1200, 'a 5m window bounds budget scaling at 4 turns/s')
  assert.equal(computeV9MaxGlobalTurns(240 * MIN, 1_000), V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS.maxTurns, 'finite OOM ceiling')
  assert.equal(V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS.maxTurns, 6000)
  for (const usd of [0, 0.5, 2, 8, 25, 1e9]) {
    for (const mins of [1, 5, 10, 30, 120]) {
      const turns = computeV9MaxGlobalTurns(mins * MIN, usd)
      assert.ok(turns >= computeV9MaxGlobalTurns(mins * MIN), `budget never lowers the ceiling (${usd}$, ${mins}m)`)
      assert.ok(turns <= V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS.maxTurns && Number.isInteger(turns), `bounded integer (${usd}$, ${mins}m)`)
    }
  }
})

test('SpendController stops on a forwarded request budget', () => {
  const spend = new SpendController({ requestBudget: 3 })
  assert.equal(spend.requestBudget, 3)
  spend.recordRequests(2)
  assert.equal(spend.evaluateStop().shouldStop, false)
  spend.recordRequests(1)
  assert.equal(spend.evaluateStop().reason, 'request_budget_reached')
  assert.equal(new SpendController({ requestBudget: 0 }).requestBudget, 0, '0 = unlimited')
})

test('composeV9ShouldStop: the host reason wins, then the turn driver terminal signal; completed runs keep going', () => {
  let host: string | null = null
  let reason = 'completed'
  const stop = composeV9ShouldStop({ shouldStop: () => host, getMetrics: () => ({ probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, elapsedMs: 0, terminationReason: reason }) })!
  assert.equal(stop(), null)
  reason = 'budget_exhausted'
  assert.equal(stop(), 'turn_driver_budget_exhausted', 'global turn ceiling / budget exhaustion stops every engine loop')
  host = 'timed_out'
  assert.equal(stop(), 'timed_out')
  assert.equal(composeV9ShouldStop({}), undefined, 'no seam -> no stop predicate (unchanged engine default)')
  const metricsOnly = composeV9ShouldStop({ getMetrics: () => ({ probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, elapsedMs: 0, terminationReason: 'timed_out' }) })!
  assert.equal(metricsOnly(), 'turn_driver_timed_out')
})

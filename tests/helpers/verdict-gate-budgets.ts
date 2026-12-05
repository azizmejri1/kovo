/**
 * The VerdictGate ends a branch at its 2nd identical zero-evidence reject (and at the branch's total reject budget), which
 * shadows the inner per-verify layers (identical-structural cap, control-less cap, non-recoverable reject cache,
 * direct-oracle structural cap) for immediate identical retry loops. Tests that exercise one of those inner layers
 * through the engine lift the gate's reject budgets (tunables, not pipeline flags) for their scope:
 *
 *   using _gate = liftVerdictGateRejectBudgets()
 */
import {
  BRANCH_ECONOMY_ENV_KEYS,
  BRANCH_ECONOMY_HARD_CEILINGS,
} from '../../src/server/run-safety-budgets.ts'
import { withEnv } from './with-env.ts'

export function liftVerdictGateRejectBudgets(): Disposable {
  return withEnv({
    [BRANCH_ECONOMY_ENV_KEYS.maxIdenticalRejects]: String(
      BRANCH_ECONOMY_HARD_CEILINGS.maxIdenticalRejects,
    ),
    [BRANCH_ECONOMY_ENV_KEYS.maxTotalRejects]: String(BRANCH_ECONOMY_HARD_CEILINGS.maxTotalRejects),
  })
}

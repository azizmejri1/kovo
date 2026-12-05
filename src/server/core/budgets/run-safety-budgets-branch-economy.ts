/**
 * Council 12 Wave 1A branch turn economics (VerdictGate strikes, finite branch turns, C11 proof-compiler ceilings), split
 * from `run-safety-budgets.ts`. Every default, hard ceiling, and env key is read from the tables that file owns.
 */
import type * as Policy from '../../run-safety-budgets.ts'
import type { BranchEconomyBudgets } from '../../run-safety-budgets.ts'
import { finiteWorkload, resolveBoundedBudgetCap } from './run-safety-budgets-bounds.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'

/** Branch-economy budget tables owned by `run-safety-budgets.ts`. */
export type BranchEconomyBudgetTables = Pick<
  typeof Policy,
  | 'BRANCH_ECONOMY_DEFAULTS'
  | 'BRANCH_ECONOMY_HARD_CEILINGS'
  | 'BRANCH_ECONOMY_ENV_KEYS'
  | 'MAX_IDENTICAL_REJECTS_PER_BRANCH'
  | 'MAX_TOTAL_REJECTS_PER_BRANCH'
  | 'MAX_PLAN_EXCHANGES'
  | 'MAX_ECHO_LEAVES'
  | 'MAX_FK_DEPTH'
  | 'MAX_PROOF_MINTS_PER_RUN'
>

export interface BranchEconomyBudgetInput {
  /** Branch workload: in-scope operations / leads the branch owns (non-finite or < 1 => 1). */
  readonly workload?: number
  /** Run workload: in-scope operations for the whole run (scales the per-run proof-mint ceiling). */
  readonly runWorkload?: number
  /** Explicit caller overrides (beat env vars; still clamped to `[1, hardCeiling]`). */
  readonly overrides?: Partial<BranchEconomyBudgets>
  readonly env?: Readonly<Record<string, string | undefined>>
}

/**
 * Finite, workload-scaled per-branch turn ceiling (never `Infinity`): `baseTurns + turnsPerWorkloadUnit * workload`
 * clamped to `[1, BRANCH_ECONOMY_HARD_CEILINGS.maxTurns]`; explicit / `KOVO_BRANCH_MAX_TURNS` overrides are clamped too.
 */
export function resolveBranchMaxTurnsWith(
  tables: BranchEconomyBudgetTables,
  workload: number | Omit<BranchEconomyBudgetInput, 'runWorkload'> = 1,
): number {
  const { BRANCH_ECONOMY_DEFAULTS, BRANCH_ECONOMY_ENV_KEYS, BRANCH_ECONOMY_HARD_CEILINGS } = tables
  const input = typeof workload === 'number' ? { workload } : workload
  const d = BRANCH_ECONOMY_DEFAULTS
  const scaled = d.baseTurns + d.turnsPerWorkloadUnit * finiteWorkload(input.workload)
  return resolveBoundedBudgetCap(
    input.overrides?.maxTurns,
    BRANCH_ECONOMY_ENV_KEYS.maxTurns,
    scaled,
    BRANCH_ECONOMY_HARD_CEILINGS.maxTurns,
    input.env ?? defaultRuntimeEnv().env,
  )
}

/** Resolve every branch-economy ceiling (VerdictGate strikes, branch turns, C11 plan / leaf / FK / mint ceilings). */
export function resolveBranchEconomyBudgetsWith(
  tables: BranchEconomyBudgetTables,
  input: BranchEconomyBudgetInput = {},
): BranchEconomyBudgets {
  const {
    BRANCH_ECONOMY_DEFAULTS,
    BRANCH_ECONOMY_ENV_KEYS,
    BRANCH_ECONOMY_HARD_CEILINGS,
    MAX_PROOF_MINTS_PER_RUN,
  } = tables
  const {
    MAX_IDENTICAL_REJECTS_PER_BRANCH,
    MAX_TOTAL_REJECTS_PER_BRANCH,
    MAX_PLAN_EXCHANGES,
    MAX_ECHO_LEAVES,
    MAX_FK_DEPTH,
  } = tables
  const env = input.env ?? defaultRuntimeEnv().env
  const o = input.overrides ?? {}
  const hard = BRANCH_ECONOMY_HARD_CEILINGS
  const keys = BRANCH_ECONOMY_ENV_KEYS
  const mintFloor = Math.max(
    MAX_PROOF_MINTS_PER_RUN,
    BRANCH_ECONOMY_DEFAULTS.proofMintsPerRunWorkloadUnit * finiteWorkload(input.runWorkload),
  )
  return {
    maxTurns: resolveBranchMaxTurnsWith(tables, { workload: input.workload, overrides: o, env }),
    maxIdenticalRejects: resolveBoundedBudgetCap(
      o.maxIdenticalRejects,
      keys.maxIdenticalRejects,
      MAX_IDENTICAL_REJECTS_PER_BRANCH,
      hard.maxIdenticalRejects,
      env,
    ),
    maxTotalRejects: resolveBoundedBudgetCap(
      o.maxTotalRejects,
      keys.maxTotalRejects,
      MAX_TOTAL_REJECTS_PER_BRANCH,
      hard.maxTotalRejects,
      env,
    ),
    maxPlanExchanges: resolveBoundedBudgetCap(
      o.maxPlanExchanges,
      keys.maxPlanExchanges,
      MAX_PLAN_EXCHANGES,
      hard.maxPlanExchanges,
      env,
    ),
    maxEchoLeaves: resolveBoundedBudgetCap(
      o.maxEchoLeaves,
      keys.maxEchoLeaves,
      MAX_ECHO_LEAVES,
      hard.maxEchoLeaves,
      env,
    ),
    maxFkDepth: resolveBoundedBudgetCap(
      o.maxFkDepth,
      keys.maxFkDepth,
      MAX_FK_DEPTH,
      hard.maxFkDepth,
      env,
    ),
    maxProofMints: resolveBoundedBudgetCap(
      o.maxProofMints,
      keys.maxProofMints,
      mintFloor,
      hard.maxProofMints,
      env,
    ),
  }
}

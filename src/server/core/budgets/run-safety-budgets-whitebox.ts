/**
 * White-box planner hypothesis caps and polyglot repo-walk ceilings (C2-B / v10 / v10 P3), split from
 * `run-safety-budgets.ts`. Every default, hard ceiling, and env key is read from the tables that file owns.
 */
import type * as Policy from '../../run-safety-budgets.ts'
import {
  clampBoundedInt,
  finiteNonNegative,
  parseBoundedBudgetEnv,
  resolveBoundedBudgetCap,
} from './run-safety-budgets-bounds.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'

/** White-box / repo-walk budget tables owned by `run-safety-budgets.ts`. */
export type WhiteBoxBudgetTables = Pick<
  typeof Policy,
  | 'WHITEBOX_HYPOTHESIS_CAP_DEFAULTS'
  | 'WHITEBOX_HYPOTHESIS_CAP_HARD_CEILINGS'
  | 'WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS'
  | 'WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_DEFAULTS'
  | 'WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_HARD_CEILINGS'
  | 'WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_ENV_KEYS'
  | 'DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS'
  | 'DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS'
  | 'DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS'
  | 'POLICY_MODEL_SCAN_DEFAULTS'
  | 'POLICY_MODEL_SCAN_HARD_CEILINGS'
  | 'POLICY_MODEL_SCAN_ENV_KEYS'
>

type BudgetEnv = Readonly<Record<string, string | undefined>>

export type WhiteBoxHypothesisCapInput = {
  repoCount?: number
  budgetUsd?: number
  explicit?: number
  env?: BudgetEnv
}

export type ObligationScaledHypothesisCapInput = {
  readonly baseCap: number
  readonly obligationCount: number
  readonly budgetUsd?: number
  readonly explicit?: number
  readonly env?: BudgetEnv
}

export type DataAccessObligationScanInput = {
  readonly overrides?: Partial<DataAccessObligationScanBudgets>
  readonly env?: BudgetEnv
}

export type PolicyModelScanInput = {
  readonly overrides?: PolicyModelScanOverrides
  readonly env?: BudgetEnv
}

/**
 * Resolve the white-box planner hypothesis cap: `max(10, repoCount * 2)`, bounded by
 * `max(10, budgetUsd * 2)` when a run budget is known, and hard-capped at 30. Explicit caller
 * values and `KOVO_WB_MAX_HYPOTHESES` take precedence (still clamped to `[1, 30]`).
 */
export function resolveWhiteBoxHypothesisCapWith(
  tables: WhiteBoxBudgetTables,
  input: WhiteBoxHypothesisCapInput = {},
): number {
  const {
    WHITEBOX_HYPOTHESIS_CAP_DEFAULTS,
    WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS,
    WHITEBOX_HYPOTHESIS_CAP_HARD_CEILINGS,
  } = tables
  const d = WHITEBOX_HYPOTHESIS_CAP_DEFAULTS
  const repos = Math.max(1, Math.floor(finiteNonNegative(input.repoCount)))
  const usd = finiteNonNegative(input.budgetUsd)
  const repoScaled = Math.max(d.base, repos * d.perRepo)
  const budgetBound =
    usd > 0 ? Math.max(d.base, Math.floor(usd * d.perUsd)) : Number.POSITIVE_INFINITY
  return resolveBoundedBudgetCap(
    input.explicit,
    WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS.maxHypotheses,
    Math.min(repoScaled, budgetBound),
    WHITEBOX_HYPOTHESIS_CAP_HARD_CEILINGS.maxHypotheses,
    input.env ?? defaultRuntimeEnv().env,
  )
}

export interface ObligationScaledHypothesisCap {
  readonly cap: number
  readonly requested: number
  readonly truncated: boolean
  readonly source: 'base' | 'obligation_scaled'
}

export function resolveObligationScaledHypothesisCapWith(
  tables: WhiteBoxBudgetTables,
  input: ObligationScaledHypothesisCapInput,
): ObligationScaledHypothesisCap {
  const { WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS, WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_DEFAULTS } = tables
  const {
    WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_ENV_KEYS,
    WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_HARD_CEILINGS,
  } = tables
  const env = input.env ?? defaultRuntimeEnv().env,
    d = WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_DEFAULTS
  const base = Math.max(1, Math.floor(finiteNonNegative(input.baseCap)))
  const obligations = Math.floor(finiteNonNegative(input.obligationCount))
  const requested = base + obligations * d.perObligation
  const operatorCap =
    input.explicit !== undefined ||
    parseBoundedBudgetEnv(WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS.maxHypotheses, env) !== undefined
  if (obligations === 0 || operatorCap)
    return { cap: base, requested, truncated: obligations > 0 && requested > base, source: 'base' }
  const ceiling = resolveBoundedBudgetCap(
    undefined,
    WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_ENV_KEYS.ceiling,
    d.ceiling,
    WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_HARD_CEILINGS.maxHypotheses,
    env,
  )
  const cap = Math.max(base, Math.min(requested, ceiling))
  return { cap, requested, truncated: requested > cap, source: 'obligation_scaled' }
}

export interface DataAccessObligationScanBudgets {
  readonly maxFiles: number
  readonly maxFileBytes: number
  readonly maxTotalBytes: number
  readonly maxDepth: number
  readonly maxObligations: number
  readonly maxSitesPerFile: number
}

/** Resolve the obligation scan ceilings: explicit > `KOVO_DAO_*` env > default, each clamped to its hard ceiling. */
export function resolveDataAccessObligationScanBudgetsWith(
  tables: WhiteBoxBudgetTables,
  input: DataAccessObligationScanInput = {},
): DataAccessObligationScanBudgets {
  const {
    DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS,
    DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS,
    DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS,
  } = tables
  const env = input.env ?? defaultRuntimeEnv().env,
    o = input.overrides ?? {},
    d = DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS,
    h = DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS
  const k = DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS
  return {
    maxFiles: resolveBoundedBudgetCap(o.maxFiles, k.maxFiles, d.maxFiles, h.maxFiles, env),
    maxFileBytes: clampBoundedInt(o.maxFileBytes ?? d.maxFileBytes, h.maxFileBytes),
    maxTotalBytes: resolveBoundedBudgetCap(
      o.maxTotalBytes,
      k.maxTotalBytes,
      d.maxTotalBytes,
      h.maxTotalBytes,
      env,
    ),
    maxDepth: clampBoundedInt(o.maxDepth ?? d.maxDepth, h.maxDepth),
    maxObligations: resolveBoundedBudgetCap(
      o.maxObligations,
      k.maxObligations,
      d.maxObligations,
      h.maxObligations,
      env,
    ),
    maxSitesPerFile: clampBoundedInt(o.maxSitesPerFile ?? d.maxSitesPerFile, h.maxSitesPerFile),
  }
}

export interface PolicyModelScanBudget {
  /** Repo source walk ceilings handed to `buildRepoSourceIndex` (shared shape with the obligation scan). */
  readonly walk: DataAccessObligationScanBudgets
  readonly maxRules: number
  readonly maxLeads: number
  readonly maxPremises: number
  readonly maxResources: number
}
export type PolicyModelScanOverrides = Partial<
  Pick<PolicyModelScanBudget, 'maxRules' | 'maxLeads' | 'maxPremises' | 'maxResources'> &
    Pick<DataAccessObligationScanBudgets, 'maxFiles' | 'maxTotalBytes'>
>

/**
 * Resolve the policy-model ceilings: explicit > `KOVO_POLICY_*` env > fallback, each clamped to `[1, hardCeiling]`.
 * Walk fallbacks are the resolved `KOVO_DAO_*` caps; model-cap fallbacks are `POLICY_MODEL_SCAN_DEFAULTS`.
 */
export function resolvePolicyModelScanBudgetWith(
  tables: WhiteBoxBudgetTables,
  input: PolicyModelScanInput = {},
): PolicyModelScanBudget {
  const {
    POLICY_MODEL_SCAN_DEFAULTS,
    POLICY_MODEL_SCAN_ENV_KEYS,
    POLICY_MODEL_SCAN_HARD_CEILINGS,
  } = tables
  const env = input.env ?? defaultRuntimeEnv().env,
    o = input.overrides ?? {},
    d = POLICY_MODEL_SCAN_DEFAULTS,
    h = POLICY_MODEL_SCAN_HARD_CEILINGS
  const k = POLICY_MODEL_SCAN_ENV_KEYS,
    dao = resolveDataAccessObligationScanBudgetsWith(tables, { env })
  return {
    walk: {
      ...dao,
      maxFiles: resolveBoundedBudgetCap(o.maxFiles, k.maxFiles, dao.maxFiles, h.maxFiles, env),
      maxTotalBytes: resolveBoundedBudgetCap(
        o.maxTotalBytes,
        k.maxTotalBytes,
        dao.maxTotalBytes,
        h.maxTotalBytes,
        env,
      ),
    },
    maxRules: resolveBoundedBudgetCap(o.maxRules, k.maxRules, d.maxRules, h.maxRules, env),
    maxLeads: resolveBoundedBudgetCap(o.maxLeads, k.maxLeads, d.maxLeads, h.maxLeads, env),
    maxPremises: resolveBoundedBudgetCap(
      o.maxPremises,
      k.maxPremises,
      d.maxPremises,
      h.maxPremises,
      env,
    ),
    maxResources: resolveBoundedBudgetCap(
      o.maxResources,
      k.maxResources,
      d.maxResources,
      h.maxResources,
      env,
    ),
  }
}

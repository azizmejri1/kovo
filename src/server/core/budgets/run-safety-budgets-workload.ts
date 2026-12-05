/**
 * Workload-scaled run wall clock, worker concurrency, global turn ceiling, Tier-2 verify-script cap, Stage 0.5 World
 * Builder cap, and the pre-investigator request share (C2-B / SPEEDUP-DYAD(d) / v9 / v10 Wave 5), split from
 * `run-safety-budgets.ts`. Every default, hard ceiling, and env key is read from the tables that file owns.
 */
import type * as Policy from '../../run-safety-budgets.ts'
import {
  clampBoundedInt,
  finiteNonNegative,
  parseBoundedBudgetEnv,
} from './run-safety-budgets-bounds.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'

/** Workload budget tables owned by `run-safety-budgets.ts`. */
export type WorkloadBudgetTables = Pick<
  typeof Policy,
  | 'RUN_WALL_CLOCK_BUDGET_DEFAULTS'
  | 'RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS'
  | 'RUN_WALL_CLOCK_BUDGET_ENV_KEYS'
  | 'RUN_WORKER_CONCURRENCY_DEFAULTS'
  | 'RUN_WORKER_CONCURRENCY_HARD_CEILINGS'
  | 'RUN_WORKER_CONCURRENCY_ENV_KEYS'
  | 'V9_GLOBAL_TURN_BUDGET_DEFAULTS'
  | 'V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS'
  | 'VERIFY_SCRIPT_CAP_DEFAULTS'
  | 'VERIFY_SCRIPT_CAP_HARD_CEILINGS'
  | 'VERIFY_SCRIPT_CAP_ENV_KEYS'
  | 'WORLD_BUILDER_WALL_CLOCK_DEFAULTS'
  | 'WORLD_BUILDER_WALL_CLOCK_HARD_CEILINGS'
  | 'PREPASS_REQUEST_SHARE_DEFAULTS'
  | 'PREPASS_REQUEST_CEILING_STOP_REASON'
>

export type RunWorkerConcurrencyInput = {
  approvedHosts?: number
  mountedRepos?: number
  budgetUsd?: number
  explicit?: number
  env?: Readonly<Record<string, string | undefined>>
}

export type V9GlobalTurnBudgetInput = {
  readonly maxDurationMs?: number
  readonly budgetUsd?: number
}

export type VerifyScriptSubmissionCapInput = {
  readonly budgetUsd?: number
  readonly explicit?: number
  readonly env?: Readonly<Record<string, string | undefined>>
}

export type WorldBuilderWallClockCapInput = {
  readonly remainingRunMs?: number
  readonly explicitCapMs?: number
}

export type PrepassRequestCeilingInput = {
  readonly runBudgetRequests?: number | undefined
}

export type RunWallClockBudgetSource = 'explicit' | 'env' | 'scaled' | 'operator'

export interface RunWallClockBudgetInput {
  /** Run USD ceiling (`run.budgetUsd`). */
  budgetUsd?: number
  /** Number of approved in-scope hosts/origins. */
  approvedHosts?: number
  /** Number of mounted source repositories. */
  mountedRepos?: number
  /** Explicit caller/run duration; takes precedence over env and scaling (clamped to the hard ceiling). */
  explicitMs?: number
  /**
   * Operator-requested run duration (e.g. CLI `--timeout-sec` for a deep single-origin audit). Acts as a floor over
   * the env/workload-scaled value — `max(computed, requested)` clamped to
   * `RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.requestedMaxDurationMs` — so a 40-minute request is never collapsed to the
   * ~11-minute scaled default. Ignored when `explicitMs` is set (an explicit host override stays authoritative).
   */
  requestedMaxDurationMs?: number
  /** Environment map to read `KOVO_MAX_DURATION_MS` from (defaults to `process.env`). */
  env?: Readonly<Record<string, string | undefined>>
}

export interface ResolvedRunWallClockBudget {
  readonly ms: number
  readonly source: RunWallClockBudgetSource
  readonly hardMaxMs: number
  /** True when the requested/scaled value exceeded the hard ceiling and was clamped. */
  readonly clamped: boolean
  /** Unclamped scaled value (always computed for telemetry, even when an override wins). */
  readonly scaledMs: number
}

/**
 * Resolve the run wall-clock budget with precedence:
 *   explicit `explicitMs` > positive integer `KOVO_MAX_DURATION_MS` > workload-scaled default
 * always clamped to `[1, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.maxDurationMs]`.
 */
export function resolveRunWallClockBudgetWith(
  tables: WorkloadBudgetTables,
  input: RunWallClockBudgetInput = {},
): ResolvedRunWallClockBudget {
  const {
    RUN_WALL_CLOCK_BUDGET_DEFAULTS,
    RUN_WALL_CLOCK_BUDGET_ENV_KEYS,
    RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS,
  } = tables
  const env = input.env ?? defaultRuntimeEnv().env
  const d = RUN_WALL_CLOCK_BUDGET_DEFAULTS
  const hardMaxMs = RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.maxDurationMs
  const hosts = Math.floor(finiteNonNegative(input.approvedHosts))
  const repos = Math.floor(finiteNonNegative(input.mountedRepos))
  const usd = finiteNonNegative(input.budgetUsd)
  const scaledMs = Math.floor(
    d.baseMs +
      Math.max(0, hosts - 1) * d.perExtraHostMs +
      repos * d.perRepoMs +
      Math.max(0, usd - 1) * d.perUsdAboveOneMs,
  )
  const explicit =
    input.explicitMs !== undefined && Number.isFinite(input.explicitMs) && input.explicitMs > 0
      ? Math.floor(input.explicitMs)
      : undefined
  const fromEnv =
    explicit === undefined
      ? parseBoundedBudgetEnv(RUN_WALL_CLOCK_BUDGET_ENV_KEYS.maxDurationMs, env)
      : undefined
  const operatorFloor =
    explicit === undefined &&
    input.requestedMaxDurationMs !== undefined &&
    Number.isFinite(input.requestedMaxDurationMs) &&
    input.requestedMaxDurationMs > 0
      ? Math.floor(input.requestedMaxDurationMs)
      : undefined
  const computed = explicit ?? fromEnv ?? scaledMs
  if (operatorFloor !== undefined) {
    const floorMs = clampBoundedInt(
      operatorFloor,
      RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.requestedMaxDurationMs,
    )
    const computedMs = clampBoundedInt(computed, hardMaxMs)
    if (floorMs > computedMs)
      return {
        ms: floorMs,
        source: 'operator',
        hardMaxMs,
        clamped: floorMs !== operatorFloor,
        scaledMs,
      }
  }
  const source: RunWallClockBudgetSource =
    explicit !== undefined ? 'explicit' : fromEnv !== undefined ? 'env' : 'scaled'
  const ms = clampBoundedInt(computed, hardMaxMs)
  return { ms, source, hardMaxMs, clamped: ms !== computed, scaledMs }
}

export type RunWorkerConcurrencySource = 'explicit' | 'env' | 'scaled'

export interface ResolvedRunWorkerConcurrency {
  readonly concurrency: number
  readonly source: RunWorkerConcurrencySource
  /** Workload-scaled value (always computed for telemetry, even when an override wins). */
  readonly scaled: number
  readonly hardMax: number
}

/**
 * Resolve the run's worker concurrency with precedence:
 *   explicit option > positive integer `KOVO_WORKER_CONCURRENCY` > workload-scaled default
 * always clamped to `[1, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency]`.
 */
export function resolveRunWorkerConcurrencyWith(
  tables: WorkloadBudgetTables,
  input: RunWorkerConcurrencyInput = {},
): ResolvedRunWorkerConcurrency {
  const {
    RUN_WORKER_CONCURRENCY_DEFAULTS,
    RUN_WORKER_CONCURRENCY_ENV_KEYS,
    RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  } = tables
  const d = RUN_WORKER_CONCURRENCY_DEFAULTS
  const hardMax = RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency
  const hosts = Math.floor(finiteNonNegative(input.approvedHosts))
  const repos = Math.floor(finiteNonNegative(input.mountedRepos))
  const usd = finiteNonNegative(input.budgetUsd)
  const workload =
    d.base +
    Math.floor(Math.max(0, hosts - d.freeHosts) / d.hostsPerSlot) +
    Math.floor(repos / d.reposPerSlot)
  const budgetBound =
    usd > 0 ? Math.max(d.base, Math.floor(usd / d.usdPerSlot)) : Number.POSITIVE_INFINITY
  const scaled = Math.max(d.base, Math.min(d.maxScaled, hardMax, workload, budgetBound))
  const explicit =
    input.explicit !== undefined && Number.isFinite(input.explicit) && input.explicit > 0
      ? input.explicit
      : undefined
  const fromEnv =
    explicit === undefined
      ? parseBoundedBudgetEnv(
          RUN_WORKER_CONCURRENCY_ENV_KEYS.workerConcurrency,
          input.env ?? defaultRuntimeEnv().env,
        )
      : undefined
  const source: RunWorkerConcurrencySource =
    explicit !== undefined ? 'explicit' : fromEnv !== undefined ? 'env' : 'scaled'
  return {
    concurrency: clampBoundedInt(explicit ?? fromEnv ?? scaled, hardMax),
    source,
    scaled,
    hardMax,
  }
}

export interface ResolvedV9GlobalTurnBudget {
  readonly maxTurns: number
  readonly source: 'duration' | 'budget_scaled'
  /** Duration-only ceiling (the pre-budget-scaling value, always computed for telemetry). */
  readonly durationScaled: number
  /** True when the budget-scaled request exceeded a duration bound or the hard ceiling. */
  readonly truncated: boolean
}

/** Resolve the v9 global turn ceiling from the run window and (optional) USD budget; omitting `budgetUsd` is the legacy curve. */
export function resolveV9GlobalTurnBudgetWith(
  tables: WorkloadBudgetTables,
  input: V9GlobalTurnBudgetInput = {},
): ResolvedV9GlobalTurnBudget {
  const { V9_GLOBAL_TURN_BUDGET_DEFAULTS, V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS } = tables
  const d = V9_GLOBAL_TURN_BUDGET_DEFAULTS
  const hardMax = V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS.maxTurns
  const durationMs =
    finiteNonNegative(input.maxDurationMs) > 0
      ? finiteNonNegative(input.maxDurationMs)
      : d.defaultDurationMs
  const seconds = durationMs / 1000
  const durationScaled = Math.max(
    d.minTurns,
    Math.min(d.baseMaxTurns, Math.floor(seconds * d.turnsPerSecond)),
  )
  const usd = finiteNonNegative(input.budgetUsd)
  if (usd <= 0)
    return { maxTurns: durationScaled, source: 'duration', durationScaled, truncated: false }
  const requested = Math.floor(usd * d.turnsPerUsd)
  const bound = Math.min(hardMax, Math.floor(seconds * d.budgetedTurnsPerSecond))
  const maxTurns = Math.max(durationScaled, Math.min(bound, requested))
  return {
    maxTurns,
    source: maxTurns > durationScaled ? 'budget_scaled' : 'duration',
    durationScaled,
    truncated: requested > bound && requested > durationScaled,
  }
}

export type VerifyScriptCapSource = 'explicit' | 'env' | 'budget_scaled' | 'default'

export interface ResolvedVerifyScriptSubmissionCap {
  readonly cap: number
  readonly source: VerifyScriptCapSource
  readonly hardMax: number
  readonly minOverride: number
  /** Budget-scaled cap (always computed for telemetry, even when an override wins). */
  readonly scaled: number
  readonly clamped: boolean
}

/**
 * Resolve the per-run `submit_verify_script` submission cap:
 *   - Default: `16`
 *   - Budget-scaled (`budgetUsd > 0`): `Math.round(budgetUsd * 8)` clamped to `[16, 64]`
 *   - Override (`explicit` or `KOVO_VERIFY_SCRIPT_CAP`): clamped to `[4, 128]`
 */
export function resolveVerifyScriptSubmissionCapWith(
  tables: WorkloadBudgetTables,
  input: VerifyScriptSubmissionCapInput = {},
): ResolvedVerifyScriptSubmissionCap {
  const {
    VERIFY_SCRIPT_CAP_DEFAULTS,
    VERIFY_SCRIPT_CAP_ENV_KEYS,
    VERIFY_SCRIPT_CAP_HARD_CEILINGS,
  } = tables
  const d = VERIFY_SCRIPT_CAP_DEFAULTS
  const hardMax = VERIFY_SCRIPT_CAP_HARD_CEILINGS.maxSubmissions
  const env = input.env ?? defaultRuntimeEnv().env
  const usd = finiteNonNegative(input.budgetUsd)
  const rawScaled = usd > 0 ? Math.round(usd * d.perUsd) : d.base
  const scaled = Math.max(d.base, Math.min(d.maxScaled, rawScaled))
  const explicit =
    input.explicit !== undefined && Number.isFinite(input.explicit) && input.explicit > 0
      ? Math.floor(input.explicit)
      : undefined
  const fromEnv =
    explicit === undefined
      ? parseBoundedBudgetEnv(VERIFY_SCRIPT_CAP_ENV_KEYS.maxSubmissions, env)
      : undefined
  if (explicit !== undefined) {
    const cap = Math.max(d.minOverride, Math.min(hardMax, explicit))
    return {
      cap,
      source: 'explicit',
      hardMax,
      minOverride: d.minOverride,
      scaled,
      clamped: cap !== explicit,
    }
  }
  if (fromEnv !== undefined) {
    const cap = Math.max(d.minOverride, Math.min(hardMax, fromEnv))
    return {
      cap,
      source: 'env',
      hardMax,
      minOverride: d.minOverride,
      scaled,
      clamped: cap !== fromEnv,
    }
  }
  const source: VerifyScriptCapSource = usd > 0 && scaled > d.base ? 'budget_scaled' : 'default'
  return {
    cap: scaled,
    source,
    hardMax,
    minOverride: d.minOverride,
    scaled,
    clamped: usd > 0 && rawScaled !== scaled,
  }
}

export interface ResolvedWorldBuilderWallClockCap {
  readonly capMs: number
  readonly seederTurnTimeoutMs: number
  readonly seederMaxTurns: number
  readonly graceMs: number
  readonly source: 'explicit' | 'remaining_run' | 'default'
}

/** `capMs = min(45s, max(10s, floor(remainingRunMs * 0.12)))`; no known run deadline => `maxCapMs`; `explicit` wins, clamped to `[1, 120s]`. */
export function resolveWorldBuilderWallClockCapWith(
  tables: WorkloadBudgetTables,
  input: WorldBuilderWallClockCapInput = {},
): ResolvedWorldBuilderWallClockCap {
  const { WORLD_BUILDER_WALL_CLOCK_DEFAULTS, WORLD_BUILDER_WALL_CLOCK_HARD_CEILINGS } = tables
  const d = WORLD_BUILDER_WALL_CLOCK_DEFAULTS
  const explicit =
    input.explicitCapMs !== undefined &&
    Number.isFinite(input.explicitCapMs) &&
    input.explicitCapMs > 0
      ? Math.max(
          1,
          Math.min(
            WORLD_BUILDER_WALL_CLOCK_HARD_CEILINGS.maxCapMs,
            Math.floor(input.explicitCapMs),
          ),
        )
      : undefined
  const remaining =
    input.remainingRunMs !== undefined && Number.isFinite(input.remainingRunMs)
      ? Math.max(0, input.remainingRunMs)
      : undefined
  const capMs =
    explicit ??
    (remaining === undefined
      ? d.maxCapMs
      : Math.min(d.maxCapMs, Math.max(d.minCapMs, Math.floor(remaining * d.remainingRunShare))))
  const source =
    explicit !== undefined ? 'explicit' : remaining === undefined ? 'default' : 'remaining_run'
  return {
    capMs,
    seederTurnTimeoutMs: Math.min(d.seederTurnTimeoutMs, capMs),
    seederMaxTurns: d.seederMaxTurns,
    graceMs: d.graceMs,
    source,
  }
}

export interface ResolvedPrepassRequestCeiling {
  /** Run-total `spentRequests` at which pre-investigator stages stop. */
  readonly ceiling: number
  readonly runBudgetRequests: number
  readonly share: number
  /** Requests always left for agentic investigation + kernel verification. */
  readonly reservedForAgent: number
}

/** `ceiling = floor(budgetRequests * share)`; `null` for unlimited / unknown budgets. */
export function resolvePrepassRequestCeilingWith(
  tables: WorkloadBudgetTables,
  input: PrepassRequestCeilingInput,
): ResolvedPrepassRequestCeiling | null {
  const { PREPASS_REQUEST_SHARE_DEFAULTS } = tables
  const budget = Number(input.runBudgetRequests)
  if (!Number.isFinite(budget) || budget <= 0) return null
  const runBudgetRequests = Math.floor(budget),
    share = PREPASS_REQUEST_SHARE_DEFAULTS.share
  const ceiling = Math.floor(runBudgetRequests * share)
  return { ceiling, runBudgetRequests, share, reservedForAgent: runBudgetRequests - ceiling }
}

export interface PrepassRequestStopInput {
  /** Stage label for telemetry (`matrix_sweep`, ...). */
  readonly stage: string
  readonly runBudgetRequests?: number | undefined
  /** Live run-total request counter (includes Phase-0 and every earlier stage). */
  readonly spentRequests?: (() => number) | undefined
  /** Host stop seam; an upstream stop always wins. */
  readonly shouldStop?: (() => string | null) | undefined
  readonly onEvent?:
    | ((kind: string, message: string, detail: Record<string, unknown>) => void)
    | undefined
}

/**
 * Compose a stage's `shouldStop` with the pre-investigator run-share ceiling. Spreadable: returns `{}` when there is
 * neither a host stop seam nor a ceiling. Emits ONE structured `run.prepass_request_ceiling` event when it trips.
 */
export function withPrepassRequestCeilingWith(
  tables: WorkloadBudgetTables,
  input: PrepassRequestStopInput,
): { readonly shouldStop?: () => string | null } {
  const { PREPASS_REQUEST_CEILING_STOP_REASON } = tables
  const resolved = resolvePrepassRequestCeilingWith(tables, {
    runBudgetRequests: input.runBudgetRequests,
  })
  const spent = input.spentRequests,
    upstream = input.shouldStop
  if (!resolved || !spent) return upstream ? { shouldStop: upstream } : {}
  let reported = false
  return {
    shouldStop: () => {
      const hostStop = upstream?.() ?? null
      if (hostStop !== null) return hostStop
      const used = spent()
      if (!Number.isFinite(used) || used < resolved.ceiling) return null
      if (!reported) {
        reported = true
        input.onEvent?.(
          'run.prepass_request_ceiling',
          `${input.stage} stopped at ${used}/${resolved.runBudgetRequests} run requests; ${resolved.reservedForAgent} reserved for agentic investigation.`,
          {
            stage: input.stage,
            spentRequests: used,
            ceiling: resolved.ceiling,
            runBudgetRequests: resolved.runBudgetRequests,
            share: resolved.share,
            reservedForAgent: resolved.reservedForAgent,
          },
        )
      }
      return PREPASS_REQUEST_CEILING_STOP_REASON
    },
  }
}

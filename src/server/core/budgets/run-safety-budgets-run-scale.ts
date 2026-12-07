/**
 * Unified run-scaled DoS safety budgets and assignment claim leases (Systemic Stream B / R3-07 / R3-17), split from
 * `run-safety-budgets.ts`. Every default, hard ceiling, and env key is read from the tables that file owns.
 */
import type * as Policy from '../../run-safety-budgets.ts'
import { parseBoundedBudgetEnv, resolveBoundedBudgetCap } from './run-safety-budgets-bounds.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'

/** Run-scale budget tables owned by `run-safety-budgets.ts`. */
export type RunScaleBudgetTables = Pick<
  typeof Policy,
  | 'RUN_SAFETY_BUDGET_DEFAULTS'
  | 'RUN_SAFETY_BUDGET_HARD_CEILINGS'
  | 'RUN_SAFETY_BUDGET_ENV_KEYS'
  | 'DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN'
  | 'DEFAULT_MAX_SEALS_PER_RUN'
  | 'DEFAULT_MAX_SEALS_PER_ENDPOINT'
  | 'DEFAULT_MAX_VAULT_ENTRIES'
  | 'DEFAULT_MAX_SEAL_ATTEMPTS'
  | 'HARD_MAX_COMPOSITE_VERIFIES_PER_RUN'
  | 'HARD_MAX_SEALS_PER_RUN'
  | 'HARD_MAX_SEALS_PER_ENDPOINT'
  | 'HARD_MAX_VAULT_ENTRIES'
  | 'HARD_MAX_SEAL_ATTEMPTS'
>

export interface RunSafetyBudgets {
  readonly maxCompositeVerifiesPerRun: number
  readonly maxSealsPerRun: number
  readonly maxSealsPerEndpoint: number
  readonly maxVaultEntries: number
  readonly maxSealAttempts: number
  readonly maxRedactedSecretsPerRun: number
  readonly originQuarantineMin52xCount: number
  readonly originQuarantineMin401Count: number
  readonly originQuarantineMinDistinctPaths: number
  readonly originQuarantineWindowMs: number
  readonly searchRepoDeadlineMs: number
  readonly searchRepoMaxBytes: number
  readonly oobMaxCallbacksPerToken: number
  readonly oobMaxCallbacksPerRun: number
  readonly oobMaxProtectedCallbacks: number
  readonly oobMaxCallbacksPerIpWindow: number
  readonly assignmentLeaseMs: number
  readonly investigationLeaseMs: number
  readonly patchRetestLeaseMs: number
  readonly assignmentReaperGraceMs: number
  readonly maxPublicnessReplaysPerRun: number
  readonly maxPublicnessReplaysPerRoute: number
}

export interface RunSafetyBudgetOverrides {
  maxCompositeVerifiesPerRun?: number
  maxSealsPerRun?: number
  maxSealsPerEndpoint?: number
  maxVaultEntries?: number
  maxSealAttempts?: number
  maxRedactedSecretsPerRun?: number
  originQuarantineMin52xCount?: number
  originQuarantineMin401Count?: number
  originQuarantineMinDistinctPaths?: number
  originQuarantineWindowMs?: number
  searchRepoDeadlineMs?: number
  searchRepoMaxBytes?: number
  oobMaxCallbacksPerToken?: number
  oobMaxCallbacksPerRun?: number
  oobMaxProtectedCallbacks?: number
  oobMaxCallbacksPerIpWindow?: number
  assignmentLeaseMs?: number
  investigationLeaseMs?: number
  patchRetestLeaseMs?: number
  assignmentReaperGraceMs?: number
  maxPublicnessReplaysPerRun?: number
  maxPublicnessReplaysPerRoute?: number
}

export interface RunSafetyBudgetOptions {
  /** Planned/configured assignment count for the run; scales above defaults for large runs while bounded by hard OOM ceilings. */
  maxAssignments?: number
  /** Whether dual-replay verification is active (default true; accounts for 2x fresh replay attempts per assignment). */
  dualReplay?: boolean
  /** Environment map to read `KOVO_MAX_*` overrides from (defaults to `process.env`). */
  env?: Readonly<Record<string, string | undefined>>
  /** Explicit caller overrides (take precedence over env vars, still strictly clamped to `[1, hardCeiling]`). */
  overrides?: RunSafetyBudgetOverrides
}

function resolvePublicnessReplayBudgets(
  tables: RunScaleBudgetTables,
  overrides: RunSafetyBudgetOverrides,
  env: Readonly<Record<string, string | undefined>>,
  scaledAssignments?: number,
): Pick<RunSafetyBudgets, 'maxPublicnessReplaysPerRun' | 'maxPublicnessReplaysPerRoute'> {
  const {
    RUN_SAFETY_BUDGET_DEFAULTS,
    RUN_SAFETY_BUDGET_ENV_KEYS,
    RUN_SAFETY_BUDGET_HARD_CEILINGS,
  } = tables
  const baseRunCap =
    scaledAssignments !== undefined
      ? Math.max(RUN_SAFETY_BUDGET_DEFAULTS.maxPublicnessReplaysPerRun, scaledAssignments * 2)
      : RUN_SAFETY_BUDGET_DEFAULTS.maxPublicnessReplaysPerRun
  return {
    maxPublicnessReplaysPerRun: resolveBoundedBudgetCap(
      overrides.maxPublicnessReplaysPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxPublicnessReplaysPerRun,
      baseRunCap,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxPublicnessReplaysPerRun,
      env,
    ),
    maxPublicnessReplaysPerRoute: resolveBoundedBudgetCap(
      overrides.maxPublicnessReplaysPerRoute,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxPublicnessReplaysPerRoute,
      RUN_SAFETY_BUDGET_DEFAULTS.maxPublicnessReplaysPerRoute,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxPublicnessReplaysPerRoute,
      env,
    ),
  }
}

function resolveAssignmentLeaseBudgets(
  tables: RunScaleBudgetTables,
  overrides: RunSafetyBudgetOverrides,
  env: Readonly<Record<string, string | undefined>>,
): Pick<
  RunSafetyBudgets,
  'assignmentLeaseMs' | 'investigationLeaseMs' | 'patchRetestLeaseMs' | 'assignmentReaperGraceMs'
> {
  const {
    RUN_SAFETY_BUDGET_DEFAULTS,
    RUN_SAFETY_BUDGET_ENV_KEYS,
    RUN_SAFETY_BUDGET_HARD_CEILINGS,
  } = tables
  return {
    assignmentLeaseMs: resolveBoundedBudgetCap(
      overrides.assignmentLeaseMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.assignmentLeaseMs,
      RUN_SAFETY_BUDGET_DEFAULTS.assignmentLeaseMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.assignmentLeaseMs,
      env,
    ),
    investigationLeaseMs: resolveBoundedBudgetCap(
      overrides.investigationLeaseMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.investigationLeaseMs,
      RUN_SAFETY_BUDGET_DEFAULTS.investigationLeaseMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.investigationLeaseMs,
      env,
    ),
    patchRetestLeaseMs: resolveBoundedBudgetCap(
      overrides.patchRetestLeaseMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.patchRetestLeaseMs,
      RUN_SAFETY_BUDGET_DEFAULTS.patchRetestLeaseMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.patchRetestLeaseMs,
      env,
    ),
    assignmentReaperGraceMs: resolveBoundedBudgetCap(
      overrides.assignmentReaperGraceMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.assignmentReaperGraceMs,
      RUN_SAFETY_BUDGET_DEFAULTS.assignmentReaperGraceMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.assignmentReaperGraceMs,
      env,
    ),
  }
}

/**
 * Compute unified run-scaled DoS safety budgets bounded by strict finite OOM ceilings.
 *
 * Baseline defaults (`1024` composite verifies / `4096` seals / `256` per-endpoint seals /
 * `4096` vault entries / `8192` seal attempts) easily accommodate 50+ dual-replay 4-hop
 * chains without starvation and scale smoothly if a larger `maxAssignments` budget is passed,
 * while clamping unconditionally at `RUN_SAFETY_BUDGET_HARD_CEILINGS`.
 */
export function resolveRunSafetyBudgetsWith(
  tables: RunScaleBudgetTables,
  options: RunSafetyBudgetOptions = {},
): RunSafetyBudgets {
  const {
    RUN_SAFETY_BUDGET_DEFAULTS,
    RUN_SAFETY_BUDGET_ENV_KEYS,
    RUN_SAFETY_BUDGET_HARD_CEILINGS,
  } = tables
  const {
    DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN,
    DEFAULT_MAX_SEALS_PER_RUN,
    DEFAULT_MAX_SEALS_PER_ENDPOINT,
  } = tables
  const {
    DEFAULT_MAX_VAULT_ENTRIES,
    DEFAULT_MAX_SEAL_ATTEMPTS,
    HARD_MAX_COMPOSITE_VERIFIES_PER_RUN,
  } = tables
  const {
    HARD_MAX_SEALS_PER_RUN,
    HARD_MAX_SEALS_PER_ENDPOINT,
    HARD_MAX_VAULT_ENTRIES,
    HARD_MAX_SEAL_ATTEMPTS,
  } = tables
  const env = options.env ?? defaultRuntimeEnv().env
  const overrides = options.overrides ?? {}
  const replayFactor = options.dualReplay === false ? 1 : 2
  const scaledAssignments =
    options.maxAssignments !== undefined &&
    Number.isFinite(options.maxAssignments) &&
    options.maxAssignments > 0
      ? Math.max(1, Math.floor(options.maxAssignments))
      : undefined

  const baseComposite =
    scaledAssignments !== undefined
      ? Math.max(DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN, scaledAssignments * replayFactor * 4)
      : DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN
  const baseSealsPerRun =
    scaledAssignments !== undefined
      ? Math.max(DEFAULT_MAX_SEALS_PER_RUN, scaledAssignments * replayFactor * 16)
      : DEFAULT_MAX_SEALS_PER_RUN
  const baseSealsPerEndpoint =
    scaledAssignments !== undefined
      ? Math.max(DEFAULT_MAX_SEALS_PER_ENDPOINT, scaledAssignments * replayFactor * 2)
      : DEFAULT_MAX_SEALS_PER_ENDPOINT
  const baseVaultEntries = Math.max(DEFAULT_MAX_VAULT_ENTRIES, baseSealsPerRun)
  const baseSealAttempts = Math.max(DEFAULT_MAX_SEAL_ATTEMPTS, baseSealsPerRun * 2)
  const baseRedactedSecrets =
    scaledAssignments !== undefined
      ? Math.max(
          RUN_SAFETY_BUDGET_DEFAULTS.maxRedactedSecretsPerRun,
          scaledAssignments * replayFactor * 32,
        )
      : RUN_SAFETY_BUDGET_DEFAULTS.maxRedactedSecretsPerRun
  const baseOobCallbacksPerRun =
    scaledAssignments !== undefined
      ? Math.max(
          RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerRun,
          scaledAssignments * replayFactor * 8,
        )
      : RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerRun
  const baseOobProtectedCallbacks =
    scaledAssignments !== undefined
      ? Math.max(
          RUN_SAFETY_BUDGET_DEFAULTS.oobMaxProtectedCallbacks,
          scaledAssignments * replayFactor * 4,
        )
      : RUN_SAFETY_BUDGET_DEFAULTS.oobMaxProtectedCallbacks

  return {
    maxCompositeVerifiesPerRun: resolveBoundedBudgetCap(
      overrides.maxCompositeVerifiesPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxCompositeVerifiesPerRun,
      baseComposite,
      HARD_MAX_COMPOSITE_VERIFIES_PER_RUN,
      env,
    ),
    maxSealsPerRun: resolveBoundedBudgetCap(
      overrides.maxSealsPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxSealsPerRun,
      baseSealsPerRun,
      HARD_MAX_SEALS_PER_RUN,
      env,
    ),
    maxSealsPerEndpoint: resolveBoundedBudgetCap(
      overrides.maxSealsPerEndpoint,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxSealsPerEndpoint,
      baseSealsPerEndpoint,
      HARD_MAX_SEALS_PER_ENDPOINT,
      env,
    ),
    maxVaultEntries: resolveBoundedBudgetCap(
      overrides.maxVaultEntries,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxVaultEntries,
      baseVaultEntries,
      HARD_MAX_VAULT_ENTRIES,
      env,
    ),
    maxSealAttempts: resolveBoundedBudgetCap(
      overrides.maxSealAttempts,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxSealAttempts,
      baseSealAttempts,
      HARD_MAX_SEAL_ATTEMPTS,
      env,
    ),
    maxRedactedSecretsPerRun: resolveBoundedBudgetCap(
      overrides.maxRedactedSecretsPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxRedactedSecretsPerRun,
      baseRedactedSecrets,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxRedactedSecretsPerRun,
      env,
    ),
    originQuarantineMin52xCount: resolveBoundedBudgetCap(
      overrides.originQuarantineMin52xCount,
      RUN_SAFETY_BUDGET_ENV_KEYS.originQuarantineMin52xCount,
      RUN_SAFETY_BUDGET_DEFAULTS.originQuarantineMin52xCount,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.originQuarantineMin52xCount,
      env,
    ),
    originQuarantineMin401Count: resolveBoundedBudgetCap(
      overrides.originQuarantineMin401Count,
      RUN_SAFETY_BUDGET_ENV_KEYS.originQuarantineMin401Count,
      RUN_SAFETY_BUDGET_DEFAULTS.originQuarantineMin401Count,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.originQuarantineMin401Count,
      env,
    ),
    originQuarantineMinDistinctPaths: resolveBoundedBudgetCap(
      overrides.originQuarantineMinDistinctPaths,
      RUN_SAFETY_BUDGET_ENV_KEYS.originQuarantineMinDistinctPaths,
      RUN_SAFETY_BUDGET_DEFAULTS.originQuarantineMinDistinctPaths,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.originQuarantineMinDistinctPaths,
      env,
    ),
    originQuarantineWindowMs: resolveBoundedBudgetCap(
      overrides.originQuarantineWindowMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.originQuarantineWindowMs,
      RUN_SAFETY_BUDGET_DEFAULTS.originQuarantineWindowMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.originQuarantineWindowMs,
      env,
    ),
    searchRepoDeadlineMs: resolveBoundedBudgetCap(
      overrides.searchRepoDeadlineMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.searchRepoDeadlineMs,
      RUN_SAFETY_BUDGET_DEFAULTS.searchRepoDeadlineMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoDeadlineMs,
      env,
    ),
    searchRepoMaxBytes: resolveBoundedBudgetCap(
      overrides.searchRepoMaxBytes,
      RUN_SAFETY_BUDGET_ENV_KEYS.searchRepoMaxBytes,
      RUN_SAFETY_BUDGET_DEFAULTS.searchRepoMaxBytes,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoMaxBytes,
      env,
    ),
    oobMaxCallbacksPerToken: resolveBoundedBudgetCap(
      overrides.oobMaxCallbacksPerToken,
      RUN_SAFETY_BUDGET_ENV_KEYS.oobMaxCallbacksPerToken,
      RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerToken,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxCallbacksPerToken,
      env,
    ),
    oobMaxCallbacksPerRun: resolveBoundedBudgetCap(
      overrides.oobMaxCallbacksPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.oobMaxCallbacksPerRun,
      baseOobCallbacksPerRun,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxCallbacksPerRun,
      env,
    ),
    oobMaxProtectedCallbacks: resolveBoundedBudgetCap(
      overrides.oobMaxProtectedCallbacks,
      RUN_SAFETY_BUDGET_ENV_KEYS.oobMaxProtectedCallbacks,
      baseOobProtectedCallbacks,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxProtectedCallbacks,
      env,
    ),
    oobMaxCallbacksPerIpWindow: resolveBoundedBudgetCap(
      overrides.oobMaxCallbacksPerIpWindow,
      RUN_SAFETY_BUDGET_ENV_KEYS.oobMaxCallbacksPerIpWindow,
      RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerIpWindow,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxCallbacksPerIpWindow,
      env,
    ),
    ...resolveAssignmentLeaseBudgets(tables, overrides, env),
    ...resolvePublicnessReplayBudgets(tables, overrides, env, scaledAssignments),
  }
}

export type AssignmentLeaseKind =
  | 'default'
  | 'code_audit'
  | 'investigation'
  | 'verification'
  | 'retest'
  | 'patch_retest'
  | 'resume_parked'

export type AssignmentLeaseBudgetInput = {
  requestedMs?: number
  env?: Readonly<Record<string, string | undefined>>
}

export interface ResolvedAssignmentLeaseBudget {
  readonly kind: AssignmentLeaseKind
  readonly leaseMs: number
  readonly hardMaxMs: number
  readonly clamped: boolean
  readonly requestedMs?: number
}

/**
 * Resolve a bounded assignment claim lease duration from `RunSafetyBudgets` (`R3-07`),
 * returning clamping telemetry whenever a caller or env override exceeds `[1, hardMaxMs]`.
 */
export function resolveAssignmentLeaseBudgetWith(
  tables: RunScaleBudgetTables,
  kind: AssignmentLeaseKind = 'default',
  options: AssignmentLeaseBudgetInput = {},
): ResolvedAssignmentLeaseBudget {
  const {
    RUN_SAFETY_BUDGET_DEFAULTS,
    RUN_SAFETY_BUDGET_ENV_KEYS,
    RUN_SAFETY_BUDGET_HARD_CEILINGS,
  } = tables
  const env = options.env ?? defaultRuntimeEnv().env
  const key: 'investigationLeaseMs' | 'patchRetestLeaseMs' | 'assignmentLeaseMs' =
    kind === 'investigation'
      ? 'investigationLeaseMs'
      : kind === 'patch_retest'
        ? 'patchRetestLeaseMs'
        : 'assignmentLeaseMs'
  const fallback = RUN_SAFETY_BUDGET_DEFAULTS[key]
  const hardMaxMs = RUN_SAFETY_BUDGET_HARD_CEILINGS[key]
  const envKey = RUN_SAFETY_BUDGET_ENV_KEYS[key]
  const rawRequested =
    options.requestedMs !== undefined && Number.isFinite(options.requestedMs)
      ? Math.floor(options.requestedMs)
      : parseBoundedBudgetEnv(envKey, env)
  const leaseMs = resolveBoundedBudgetCap(options.requestedMs, envKey, fallback, hardMaxMs, env)
  const clamped = rawRequested !== undefined && rawRequested !== leaseMs
  return {
    kind,
    leaseMs,
    hardMaxMs,
    clamped,
    ...(rawRequested !== undefined ? { requestedMs: rawRequested } : {}),
  }
}

// kovo-cap: physical:durability ceilings — overflow is counted and emitted (fold `evicted`, continuation `stored:false`)
/** Lossless compactor anchors pinned across folds (LRU-evicted oldest first; `evicted` rides every fold event). */
export const LOSSLESS_ANCHOR_CEILINGS = Object.freeze({
  handles: 64,
  victims: 32,
  rejections: 12,
  readFiles: 64,
  rangesPerFile: 6,
})
// kovo-cap: physical:anchor scan recursion — tool results nest handles shallowly; deeper subtrees are counted
/** Max nesting depth the lossless anchor scan walks per tool result (`depthTruncated` rides every fold event). */
export const COMPACTOR_ANCHOR_SCAN_DEPTH = 4
/** Rows of one run's continuation ledger (a refused pair emits `stored: false` on its seam event). */
export const CONTINUATION_LEDGER_MAX_ROWS = 4_000

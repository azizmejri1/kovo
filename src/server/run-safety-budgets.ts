/**
 * Unified Run-Scale Safety Budgets (Systemic Stream B).
 *
 * Centralizes every finite DoS / OOM ceiling for multi-hop capability custody and
 * composite proof verification in a single typed policy module so runtime components
 * (`derived-custody.ts`, `verify-rpc.ts`, and callers) never drift onto hardcoded
 * micro-caps while still enforcing strict finite memory/CPU bounds.
 */

export const RUN_SAFETY_BUDGET_DEFAULTS = {
  maxCompositeVerifiesPerRun: 1_024,
  maxSealsPerRun: 4_096,
  maxSealsPerEndpoint: 256,
  maxVaultEntries: 4_096,
  maxSealAttempts: 8_192,
  /** R4-H-19: per-run active redaction registry capacity (lifecycle-aware; scales with run workload). */
  maxRedactedSecretsPerRun: 5_000,
  /** R4-H-11 (WS-10): per-origin quarantine thresholds replacing the global 240-row hair-trigger. */
  originQuarantineMin52xCount: 3,
  originQuarantineMin401Count: 3,
  originQuarantineMinDistinctPaths: 2,
  originQuarantineWindowMs: 300_000,
  /** R4-H-15 (WS-11): per-call host `search_repo` wall-clock deadline and byte budget. */
  searchRepoDeadlineMs: 2_500,
  searchRepoMaxBytes: 8 * 1024 * 1024,
  /** R4-H-20 (WS-14): OOB callback retention & ingest quotas. */
  oobMaxCallbacksPerToken: 64,
  oobMaxCallbacksPerRun: 2_048,
  oobMaxProtectedCallbacks: 1_024,
  oobMaxCallbacksPerIpWindow: 120,
  /** R3-07: Centralized assignment claim lease & orphan-reaper budgets. */
  assignmentLeaseMs: 10 * 60_000,
  investigationLeaseMs: 30 * 60_000,
  patchRetestLeaseMs: 15 * 60_000,
  assignmentReaperGraceMs: 5_000,
  /** R3-17: Bounded publicness replay request budgets (strictly read-only GET/HEAD; respects prod_readonly). */
  maxPublicnessReplaysPerRun: 64,
  maxPublicnessReplaysPerRoute: 2,
} as const

/** Hard finite OOM ceilings that neither run-scaling nor env/caller overrides may exceed. */
export const RUN_SAFETY_BUDGET_HARD_CEILINGS = {
  maxCompositeVerifiesPerRun: 10_000,
  maxSealsPerRun: 16_384,
  maxSealsPerEndpoint: 4_096,
  maxVaultEntries: 10_000,
  maxSealAttempts: 100_000,
  maxRedactedSecretsPerRun: 50_000,
  originQuarantineMin52xCount: 32,
  originQuarantineMin401Count: 32,
  originQuarantineMinDistinctPaths: 16,
  originQuarantineWindowMs: 3_600_000,
  searchRepoDeadlineMs: 15_000,
  searchRepoMaxBytes: 32 * 1024 * 1024,
  oobMaxCallbacksPerToken: 512,
  oobMaxCallbacksPerRun: 16_384,
  oobMaxProtectedCallbacks: 8_192,
  oobMaxCallbacksPerIpWindow: 2_048,
  assignmentLeaseMs: 60 * 60_000,
  investigationLeaseMs: 120 * 60_000,
  patchRetestLeaseMs: 60 * 60_000,
  assignmentReaperGraceMs: 5 * 60_000,
  maxPublicnessReplaysPerRun: 512,
  maxPublicnessReplaysPerRoute: 8,
} as const

export const RUN_SAFETY_BUDGET_ENV_KEYS = {
  maxCompositeVerifiesPerRun: 'KOVO_MAX_COMPOSITE_VERIFIES_PER_RUN',
  maxSealsPerRun: 'KOVO_MAX_SEALS_PER_RUN',
  maxSealsPerEndpoint: 'KOVO_MAX_SEALS_PER_ENDPOINT',
  maxVaultEntries: 'KOVO_MAX_VAULT_ENTRIES',
  maxSealAttempts: 'KOVO_MAX_SEAL_ATTEMPTS',
  maxRedactedSecretsPerRun: 'KOVO_MAX_REDACTED_SECRETS_PER_RUN',
  originQuarantineMin52xCount: 'KOVO_ORIGIN_QUARANTINE_MIN_52X_COUNT',
  originQuarantineMin401Count: 'KOVO_ORIGIN_QUARANTINE_MIN_401_COUNT',
  originQuarantineMinDistinctPaths: 'KOVO_ORIGIN_QUARANTINE_MIN_DISTINCT_PATHS',
  originQuarantineWindowMs: 'KOVO_ORIGIN_QUARANTINE_WINDOW_MS',
  searchRepoDeadlineMs: 'KOVO_SEARCH_REPO_DEADLINE_MS',
  searchRepoMaxBytes: 'KOVO_SEARCH_REPO_MAX_BYTES',
  oobMaxCallbacksPerToken: 'KOVO_OOB_MAX_CALLBACKS_PER_TOKEN',
  oobMaxCallbacksPerRun: 'KOVO_OOB_MAX_CALLBACKS_PER_RUN',
  oobMaxProtectedCallbacks: 'KOVO_OOB_MAX_PROTECTED_CALLBACKS',
  oobMaxCallbacksPerIpWindow: 'KOVO_OOB_MAX_CALLBACKS_PER_IP_WINDOW',
  assignmentLeaseMs: 'KOVO_ASSIGNMENT_LEASE_MS',
  investigationLeaseMs: 'KOVO_INVESTIGATION_LEASE_MS',
  patchRetestLeaseMs: 'KOVO_PATCH_RETEST_LEASE_MS',
  assignmentReaperGraceMs: 'KOVO_ASSIGNMENT_REAPER_GRACE_MS',
  maxPublicnessReplaysPerRun: 'KOVO_MAX_PUBLICNESS_REPLAYS_PER_RUN',
  maxPublicnessReplaysPerRoute: 'KOVO_MAX_PUBLICNESS_REPLAYS_PER_ROUTE',
} as const

export const DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN = RUN_SAFETY_BUDGET_DEFAULTS.maxCompositeVerifiesPerRun
export const DEFAULT_MAX_SEALS_PER_RUN = RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerRun
export const DEFAULT_MAX_SEALS_PER_ENDPOINT = RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerEndpoint
export const DEFAULT_MAX_VAULT_ENTRIES = RUN_SAFETY_BUDGET_DEFAULTS.maxVaultEntries
export const DEFAULT_MAX_SEAL_ATTEMPTS = RUN_SAFETY_BUDGET_DEFAULTS.maxSealAttempts

export const HARD_MAX_COMPOSITE_VERIFIES_PER_RUN = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxCompositeVerifiesPerRun
export const HARD_MAX_SEALS_PER_RUN = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealsPerRun
export const HARD_MAX_SEALS_PER_ENDPOINT = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealsPerEndpoint
export const HARD_MAX_VAULT_ENTRIES = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxVaultEntries
export const HARD_MAX_SEAL_ATTEMPTS = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealAttempts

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

const POSITIVE_INT_RE = /^\d+$/

function clampBoundedInt(value: number, hardMax: number): number {
  const safeMax = Math.max(1, Math.floor(hardMax))
  return Math.max(1, Math.min(safeMax, Math.floor(value)))
}

/** Parse a positive integer env override (`KOVO_MAX_*`), ignoring empty, malformed, zero, or non-finite values. */
export function parseBoundedBudgetEnv(
  envKey: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): number | undefined {
  const raw = env[envKey]?.trim()
  if (!raw || !POSITIVE_INT_RE.test(raw)) return undefined
  const parsed = Number(raw)
  return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : undefined
}

/**
 * Resolve a single finite budget cap with precedence:
 *   explicit override > positive integer env var > fallback default
 * always strictly clamped to `[1, hardMax]`.
 */
export function resolveBoundedBudgetCap(
  explicit: number | undefined,
  envKey: string,
  fallback: number,
  hardMax: number,
  env: Readonly<Record<string, string | undefined>> = process.env,
): number {
  if (explicit !== undefined && Number.isFinite(explicit)) {
    return clampBoundedInt(explicit, hardMax)
  }
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  if (fromEnv !== undefined) {
    return clampBoundedInt(fromEnv, hardMax)
  }
  return clampBoundedInt(fallback, hardMax)
}

function resolvePublicnessReplayBudgets(
  overrides: RunSafetyBudgetOverrides,
  env: Readonly<Record<string, string | undefined>>,
  scaledAssignments?: number,
): Pick<RunSafetyBudgets, 'maxPublicnessReplaysPerRun' | 'maxPublicnessReplaysPerRoute'> {
  const baseRunCap = scaledAssignments !== undefined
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
  overrides: RunSafetyBudgetOverrides,
  env: Readonly<Record<string, string | undefined>>,
): Pick<RunSafetyBudgets, 'assignmentLeaseMs' | 'investigationLeaseMs' | 'patchRetestLeaseMs' | 'assignmentReaperGraceMs'> {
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
export function resolveRunSafetyBudgets(options: RunSafetyBudgetOptions = {}): RunSafetyBudgets {
  const env = options.env ?? process.env
  const overrides = options.overrides ?? {}
  const replayFactor = options.dualReplay === false ? 1 : 2
  const scaledAssignments =
    options.maxAssignments !== undefined && Number.isFinite(options.maxAssignments) && options.maxAssignments > 0
      ? Math.max(1, Math.floor(options.maxAssignments))
      : undefined

  const baseComposite = scaledAssignments !== undefined
    ? Math.max(DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN, scaledAssignments * replayFactor * 4)
    : DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN
  const baseSealsPerRun = scaledAssignments !== undefined
    ? Math.max(DEFAULT_MAX_SEALS_PER_RUN, scaledAssignments * replayFactor * 16)
    : DEFAULT_MAX_SEALS_PER_RUN
  const baseSealsPerEndpoint = scaledAssignments !== undefined
    ? Math.max(DEFAULT_MAX_SEALS_PER_ENDPOINT, scaledAssignments * replayFactor * 2)
    : DEFAULT_MAX_SEALS_PER_ENDPOINT
  const baseVaultEntries = Math.max(DEFAULT_MAX_VAULT_ENTRIES, baseSealsPerRun)
  const baseSealAttempts = Math.max(DEFAULT_MAX_SEAL_ATTEMPTS, baseSealsPerRun * 2)
  const baseRedactedSecrets = scaledAssignments !== undefined
    ? Math.max(RUN_SAFETY_BUDGET_DEFAULTS.maxRedactedSecretsPerRun, scaledAssignments * replayFactor * 32)
    : RUN_SAFETY_BUDGET_DEFAULTS.maxRedactedSecretsPerRun
  const baseOobCallbacksPerRun = scaledAssignments !== undefined
    ? Math.max(RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerRun, scaledAssignments * replayFactor * 8)
    : RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerRun
  const baseOobProtectedCallbacks = scaledAssignments !== undefined
    ? Math.max(RUN_SAFETY_BUDGET_DEFAULTS.oobMaxProtectedCallbacks, scaledAssignments * replayFactor * 4)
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
    ...resolveAssignmentLeaseBudgets(overrides, env),
    ...resolvePublicnessReplayBudgets(overrides, env, scaledAssignments),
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
export function resolveAssignmentLeaseBudget(
  kind: AssignmentLeaseKind = 'default',
  options: {
    requestedMs?: number
    env?: Readonly<Record<string, string | undefined>>
  } = {},
): ResolvedAssignmentLeaseBudget {
  const env = options.env ?? process.env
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

// ---------------------------------------------------------------------------
// C2-B: Workload-scaled run wall-clock budget (replaces the unscaled 600s fallback)
// ---------------------------------------------------------------------------

/**
 * Scaling coefficients for the run wall-clock budget. A 1-host / 0-repo / `$1` scan keeps the
 * historical 10-minute window; each extra approved host, mounted repo, and USD of run budget
 * adds bounded time so a 21-host / 15-repo / `$25` autonomous scan gets ~36 minutes instead of
 * being aborted at 10 minutes with most of its budget unspent.
 */
export const RUN_WALL_CLOCK_BUDGET_DEFAULTS = {
  baseMs: 600_000,
  perExtraHostMs: 45_000,
  perRepoMs: 30_000,
  perUsdAboveOneMs: 10_000,
} as const

/** Hard finite ceiling that neither scaling nor env/caller overrides may exceed (4h). */
export const RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS = {
  maxDurationMs: 4 * 3_600_000,
  /** Finite ceiling for an operator-requested duration floor (`requestedMaxDurationMs`, e.g. CLI `--timeout-sec`): 3h. */
  requestedMaxDurationMs: 180 * 60_000,
} as const

export const RUN_WALL_CLOCK_BUDGET_ENV_KEYS = {
  maxDurationMs: 'KOVO_MAX_DURATION_MS',
} as const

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

const finiteNonNegative = (value: number | undefined): number =>
  value !== undefined && Number.isFinite(value) && value > 0 ? value : 0

/**
 * Resolve the run wall-clock budget with precedence:
 *   explicit `explicitMs` > positive integer `KOVO_MAX_DURATION_MS` > workload-scaled default
 * always clamped to `[1, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.maxDurationMs]`.
 */
export function resolveRunWallClockBudget(input: RunWallClockBudgetInput = {}): ResolvedRunWallClockBudget {
  const env = input.env ?? process.env
  const d = RUN_WALL_CLOCK_BUDGET_DEFAULTS
  const hardMaxMs = RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.maxDurationMs
  const hosts = Math.floor(finiteNonNegative(input.approvedHosts))
  const repos = Math.floor(finiteNonNegative(input.mountedRepos))
  const usd = finiteNonNegative(input.budgetUsd)
  const scaledMs = Math.floor(
    d.baseMs
      + Math.max(0, hosts - 1) * d.perExtraHostMs
      + repos * d.perRepoMs
      + Math.max(0, usd - 1) * d.perUsdAboveOneMs,
  )
  const explicit = input.explicitMs !== undefined && Number.isFinite(input.explicitMs) && input.explicitMs > 0
    ? Math.floor(input.explicitMs)
    : undefined
  const fromEnv = explicit === undefined ? parseBoundedBudgetEnv(RUN_WALL_CLOCK_BUDGET_ENV_KEYS.maxDurationMs, env) : undefined
  const operatorFloor = explicit === undefined && input.requestedMaxDurationMs !== undefined
    && Number.isFinite(input.requestedMaxDurationMs) && input.requestedMaxDurationMs > 0
    ? Math.floor(input.requestedMaxDurationMs)
    : undefined
  const computed = explicit ?? fromEnv ?? scaledMs
  if (operatorFloor !== undefined) {
    const floorMs = clampBoundedInt(operatorFloor, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.requestedMaxDurationMs)
    const computedMs = clampBoundedInt(computed, hardMaxMs)
    if (floorMs > computedMs) return { ms: floorMs, source: 'operator', hardMaxMs, clamped: floorMs !== operatorFloor, scaledMs }
  }
  const source: RunWallClockBudgetSource = explicit !== undefined ? 'explicit' : fromEnv !== undefined ? 'env' : 'scaled'
  const ms = clampBoundedInt(computed, hardMaxMs)
  return { ms, source, hardMaxMs, clamped: ms !== computed, scaledMs }
}

// ---------------------------------------------------------------------------
// C2-B: Multi-repo white-box hypothesis cap (scales with mounted repos, bounded by run budget)
// ---------------------------------------------------------------------------

export const WHITEBOX_HYPOTHESIS_CAP_DEFAULTS = {
  /** Single-repo / unknown-repo runs keep the historical 10-hypothesis cap. */
  base: 10,
  perRepo: 2,
  /** USD -> hypotheses bound so a tiny-budget run never fans out 30 Wave-1 leads. */
  perUsd: 2,
  /** Multi-app fairness: one app holds at most this share of the total cap while other apps still have leads waiting. */
  maxAppShare: 0.3,
} as const

export const WHITEBOX_HYPOTHESIS_CAP_HARD_CEILINGS = {
  maxHypotheses: 30,
} as const

export const WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS = {
  maxHypotheses: 'KOVO_WB_MAX_HYPOTHESES',
} as const

/**
 * Resolve the white-box planner hypothesis cap: `max(10, repoCount * 2)`, bounded by
 * `max(10, budgetUsd * 2)` when a run budget is known, and hard-capped at 30. Explicit caller
 * values and `KOVO_WB_MAX_HYPOTHESES` take precedence (still clamped to `[1, 30]`).
 */
export function resolveWhiteBoxHypothesisCap(input: {
  repoCount?: number
  budgetUsd?: number
  explicit?: number
  env?: Readonly<Record<string, string | undefined>>
} = {}): number {
  const d = WHITEBOX_HYPOTHESIS_CAP_DEFAULTS
  const repos = Math.max(1, Math.floor(finiteNonNegative(input.repoCount)))
  const usd = finiteNonNegative(input.budgetUsd)
  const repoScaled = Math.max(d.base, repos * d.perRepo)
  const budgetBound = usd > 0 ? Math.max(d.base, Math.floor(usd * d.perUsd)) : Number.POSITIVE_INFINITY
  return resolveBoundedBudgetCap(
    input.explicit,
    WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS.maxHypotheses,
    Math.min(repoScaled, budgetBound),
    WHITEBOX_HYPOTHESIS_CAP_HARD_CEILINGS.maxHypotheses,
    input.env ?? process.env,
  )
}

/**
 * v10/v11 obligation-scaled white-box hypothesis cap: unsatisfied data-access obligations are code-audit work the
 * repo-scaled 10..30 cap would otherwise starve, so the cap grows with them (`base + obligations`) up to the OOM
 * ceiling (150; `KOVO_WB_MAX_OBLIGATION_HYPOTHESES` may lower it). v11 retired the `budgetUsd * 16` bound (`$3.50` ->
 * 56) and the 80 default: run spend is governed at runtime by the operator budget, never by pre-truncating leads. An
 * explicit caller cap or `KOVO_WB_MAX_HYPOTHESES` always wins (operator intent). `truncated` is structured truncation
 * telemetry: obligations existed beyond the resolved cap.
 */
export const WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_DEFAULTS = { perObligation: 1, ceiling: 150 } as const
/**
 * v10 balanced white-box evidence quotas (`deduplicateAndSelectDossiers`): when the candidate pool overflows a cap of at
 * least `minCap`, reserve up to `siblingRbacShare * cap` slots for `sibling_diff` / role-premise RBAC policy leads and up
 * to `llmAuditShare * cap` for LLM shard dossiers, so high-volume `data_access_obligation` dossiers can never evict whole
 * evidence classes. Reservations are bounded by the bucket's size: unused capacity always flows back to the other
 * buckets, so single-bucket pools (and pools that fit the cap) lose zero slots.
 */
export const WHITEBOX_EVIDENCE_QUOTA_DEFAULTS = { minCap: 6, siblingRbacShare: 0.25, llmAuditShare: 0.25 } as const
// v11: `llmAuditShare` is a FLOOR for untraced model speculation only; code-traced model dossiers (`isCodeTracedDossier`)
// are reserved alongside host evidence and never compete for this share.
export const WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_HARD_CEILINGS = { maxHypotheses: 150 } as const
export const WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_ENV_KEYS = { ceiling: 'KOVO_WB_MAX_OBLIGATION_HYPOTHESES' } as const

export interface ObligationScaledHypothesisCap { readonly cap: number; readonly requested: number; readonly truncated: boolean; readonly source: 'base' | 'obligation_scaled' }

export function resolveObligationScaledHypothesisCap(input: {
  readonly baseCap: number; readonly obligationCount: number; readonly budgetUsd?: number; readonly explicit?: number
  readonly env?: Readonly<Record<string, string | undefined>>
}): ObligationScaledHypothesisCap {
  const env = input.env ?? process.env, d = WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_DEFAULTS
  const base = Math.max(1, Math.floor(finiteNonNegative(input.baseCap)))
  const obligations = Math.floor(finiteNonNegative(input.obligationCount))
  const requested = base + obligations * d.perObligation
  const operatorCap = input.explicit !== undefined || parseBoundedBudgetEnv(WHITEBOX_HYPOTHESIS_CAP_ENV_KEYS.maxHypotheses, env) !== undefined
  if (obligations === 0 || operatorCap) return { cap: base, requested, truncated: obligations > 0 && requested > base, source: 'base' }
  const ceiling = resolveBoundedBudgetCap(undefined, WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_ENV_KEYS.ceiling, d.ceiling, WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_HARD_CEILINGS.maxHypotheses, env)
  const cap = Math.max(base, Math.min(requested, ceiling))
  return { cap, requested, truncated: requested > cap, source: 'obligation_scaled' }
}

// ---------------------------------------------------------------------------
// v10: Polyglot data-access obligation scan ceilings (repo-root walk; OOM / wall-clock bounded)
// ---------------------------------------------------------------------------

/**
 * Default `maxFiles` is 20k: the Phase 1 KVM run showed 4k truncating large monorepos (e.g. `twenty`) before the
 * `packages/*server*` tree was reached (0 obligations at 4k vs 81 at 20k). `maxTotalBytes` scales with it (64 MiB)
 * so the byte ceiling does not become the new silent truncation point; the hard ceilings keep operator headroom
 * above the default (`KOVO_DAO_MAX_FILES` up to 50k) while staying OOM-bounded by `maxTotalBytes` <= 128 MiB.
 */
export const DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS = {
  maxFiles: 20_000, maxFileBytes: 256 * 1024, maxTotalBytes: 64 * 1024 * 1024, maxDepth: 14, maxObligations: 600, maxSitesPerFile: 200,
} as const
export const DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS = {
  maxFiles: 50_000, maxFileBytes: 1024 * 1024, maxTotalBytes: 128 * 1024 * 1024, maxDepth: 24, maxObligations: 4_000, maxSitesPerFile: 1_000,
} as const
export const DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS = {
  maxFiles: 'KOVO_DAO_MAX_FILES', maxTotalBytes: 'KOVO_DAO_MAX_TOTAL_BYTES', maxObligations: 'KOVO_DAO_MAX_OBLIGATIONS',
} as const

export interface DataAccessObligationScanBudgets {
  readonly maxFiles: number; readonly maxFileBytes: number; readonly maxTotalBytes: number; readonly maxDepth: number
  readonly maxObligations: number; readonly maxSitesPerFile: number
}

/** Resolve the obligation scan ceilings: explicit > `KOVO_DAO_*` env > default, each clamped to its hard ceiling. */
export function resolveDataAccessObligationScanBudgets(input: {
  readonly overrides?: Partial<DataAccessObligationScanBudgets>; readonly env?: Readonly<Record<string, string | undefined>>
} = {}): DataAccessObligationScanBudgets {
  const env = input.env ?? process.env, o = input.overrides ?? {}, d = DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS, h = DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS
  const k = DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS
  return {
    maxFiles: resolveBoundedBudgetCap(o.maxFiles, k.maxFiles, d.maxFiles, h.maxFiles, env),
    maxFileBytes: clampBoundedInt(o.maxFileBytes ?? d.maxFileBytes, h.maxFileBytes),
    maxTotalBytes: resolveBoundedBudgetCap(o.maxTotalBytes, k.maxTotalBytes, d.maxTotalBytes, h.maxTotalBytes, env),
    maxDepth: clampBoundedInt(o.maxDepth ?? d.maxDepth, h.maxDepth),
    maxObligations: resolveBoundedBudgetCap(o.maxObligations, k.maxObligations, d.maxObligations, h.maxObligations, env),
    maxSitesPerFile: clampBoundedInt(o.maxSitesPerFile ?? d.maxSitesPerFile, h.maxSitesPerFile),
  }
}

// ---------------------------------------------------------------------------
// v10 P3: Polyglot policy-model extractor ceilings (repo-root walk + rule / lead / premise / resource caps)
// ---------------------------------------------------------------------------

/**
 * The policy extractor reuses the bounded, secret-free repo source walk (`buildRepoSourceIndex`), so its walk ceilings
 * (`maxFiles`, `maxTotalBytes`) fall back to the resolved `KOVO_DAO_*` obligation-scan caps when no `KOVO_POLICY_*`
 * override is set (one operator knob widens both passes on large monorepos). The model caps bound the in-memory
 * policy model; hitting any of them sets `PolicyModel.truncated` (never silent).
 */
export const POLICY_MODEL_SCAN_DEFAULTS = {
  maxFiles: DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles, maxTotalBytes: DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes,
  maxRules: 5_000, maxLeads: 200, maxPremises: 1_000, maxResources: 1_000,
} as const
export const POLICY_MODEL_SCAN_HARD_CEILINGS = {
  maxFiles: DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles, maxTotalBytes: DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxTotalBytes,
  maxRules: 50_000, maxLeads: 2_000, maxPremises: 10_000, maxResources: 10_000,
} as const
export const POLICY_MODEL_SCAN_ENV_KEYS = {
  maxFiles: 'KOVO_POLICY_MAX_FILES', maxTotalBytes: 'KOVO_POLICY_MAX_TOTAL_BYTES', maxRules: 'KOVO_POLICY_MAX_RULES',
  maxLeads: 'KOVO_POLICY_MAX_LEADS', maxPremises: 'KOVO_POLICY_MAX_PREMISES', maxResources: 'KOVO_POLICY_MAX_RESOURCES',
} as const

export interface PolicyModelScanBudget {
  /** Repo source walk ceilings handed to `buildRepoSourceIndex` (shared shape with the obligation scan). */
  readonly walk: DataAccessObligationScanBudgets
  readonly maxRules: number; readonly maxLeads: number; readonly maxPremises: number; readonly maxResources: number
}
export type PolicyModelScanOverrides = Partial<Pick<PolicyModelScanBudget, 'maxRules' | 'maxLeads' | 'maxPremises' | 'maxResources'>
  & Pick<DataAccessObligationScanBudgets, 'maxFiles' | 'maxTotalBytes'>>

/**
 * Resolve the policy-model ceilings: explicit > `KOVO_POLICY_*` env > fallback, each clamped to `[1, hardCeiling]`.
 * Walk fallbacks are the resolved `KOVO_DAO_*` caps; model-cap fallbacks are `POLICY_MODEL_SCAN_DEFAULTS`.
 */
export function resolvePolicyModelScanBudget(input: {
  readonly overrides?: PolicyModelScanOverrides; readonly env?: Readonly<Record<string, string | undefined>>
} = {}): PolicyModelScanBudget {
  const env = input.env ?? process.env, o = input.overrides ?? {}, d = POLICY_MODEL_SCAN_DEFAULTS, h = POLICY_MODEL_SCAN_HARD_CEILINGS
  const k = POLICY_MODEL_SCAN_ENV_KEYS, dao = resolveDataAccessObligationScanBudgets({ env })
  return {
    walk: {
      ...dao,
      maxFiles: resolveBoundedBudgetCap(o.maxFiles, k.maxFiles, dao.maxFiles, h.maxFiles, env),
      maxTotalBytes: resolveBoundedBudgetCap(o.maxTotalBytes, k.maxTotalBytes, dao.maxTotalBytes, h.maxTotalBytes, env),
    },
    maxRules: resolveBoundedBudgetCap(o.maxRules, k.maxRules, d.maxRules, h.maxRules, env),
    maxLeads: resolveBoundedBudgetCap(o.maxLeads, k.maxLeads, d.maxLeads, h.maxLeads, env),
    maxPremises: resolveBoundedBudgetCap(o.maxPremises, k.maxPremises, d.maxPremises, h.maxPremises, env),
    maxResources: resolveBoundedBudgetCap(o.maxResources, k.maxResources, d.maxResources, h.maxResources, env),
  }
}

// ---------------------------------------------------------------------------
// v10: Bounded `repo_bash` read-only worker session pool (shards no longer serialize on one session)
// ---------------------------------------------------------------------------

export const REPO_BASH_POOL_DEFAULTS = { poolSize: 4 } as const
export const REPO_BASH_POOL_HARD_CEILINGS = { poolSize: 8 } as const
export const REPO_BASH_POOL_ENV_KEYS = { poolSize: 'KOVO_REPO_BASH_POOL_SIZE' } as const

/** Concurrent read-only `repo_bash` worker sessions per run: explicit > `KOVO_REPO_BASH_POOL_SIZE` > 4, clamped to `[1, 8]`. */
export function resolveRepoBashPoolSize(input: { readonly explicit?: number; readonly env?: Readonly<Record<string, string | undefined>> } = {}): number {
  return resolveBoundedBudgetCap(input.explicit, REPO_BASH_POOL_ENV_KEYS.poolSize, REPO_BASH_POOL_DEFAULTS.poolSize, REPO_BASH_POOL_HARD_CEILINGS.poolSize, input.env ?? process.env)
}

/**
 * Cap-bounded fair-share selection over priority-sorted items: first deal one item per distinct
 * key (each key's best-ranked item, in global rank order) so no represented key is starved while
 * `keyCount <= cap`; with `maxKeyShare`, then fill by rank while no key exceeds
 * `ceil(shareBase * maxKeyShare)` picks (counting `preCounts`, e.g. slots already reserved upstream);
 * finally fill the remaining slots strictly by rank (a capped key only absorbs true leftovers).
 * Keeps the input rank order. Items whose key is `undefined` are never share-capped.
 */
export function selectWithPerKeyFloor<T>(
  sorted: readonly T[], cap: number, keyOf: (item: T) => string | undefined,
  opts: { readonly maxKeyShare?: number; readonly shareBase?: number; readonly preCounts?: ReadonlyMap<string, number> } = {},
): T[] {
  const limit = Math.max(0, Math.floor(cap))
  if (sorted.length <= limit) return [...sorted]
  const picked = new Set<number>(), seenKeys = new Set<string>(), counts = new Map(opts.preCounts ?? [])
  const take = (i: number, key: string | undefined): void => { picked.add(i); if (key !== undefined) counts.set(key, (counts.get(key) ?? 0) + 1) }
  for (let i = 0; i < sorted.length && picked.size < limit; i += 1) {
    const key = keyOf(sorted[i]!)
    if (key === undefined || seenKeys.has(key)) continue
    seenKeys.add(key)
    take(i, key)
  }
  const share = opts.maxKeyShare ?? 1
  const keyCap = share > 0 && share < 1 ? Math.max(1, Math.ceil(Math.max(limit, opts.shareBase ?? 0) * share)) : Number.POSITIVE_INFINITY
  for (let i = 0; i < sorted.length && picked.size < limit && keyCap !== Number.POSITIVE_INFINITY; i += 1) {
    const key = picked.has(i) ? undefined : keyOf(sorted[i]!)
    if (!picked.has(i) && (key === undefined || (counts.get(key) ?? 0) < keyCap)) take(i, key)
  }
  for (let i = 0; i < sorted.length && picked.size < limit; i += 1) picked.add(i)
  return sorted.filter((_, i) => picked.has(i))
}

// ---------------------------------------------------------------------------
// R2-08: Fail-closed per-run async-poll safety budget policy & ledger
// ---------------------------------------------------------------------------

export const DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN = 128
export const HARD_MAX_ASYNC_POLL_CALLS_PER_RUN = 2_048
export const DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN = 512
export const HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN = 8_192

const DEFAULT_MAX_TRACKED_ASYNC_POLL_RUNS = 2_048
const HARD_MAX_TRACKED_ASYNC_POLL_RUNS = 16_384
const ASYNC_POLL_CALLS_ENV_KEY = 'KOVO_MAX_ASYNC_POLL_CALLS_PER_RUN'
const ASYNC_POLL_ATTEMPTS_ENV_KEY = 'KOVO_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN'
const ASYNC_POLL_TRACKED_RUNS_ENV_KEY = 'KOVO_MAX_TRACKED_ASYNC_POLL_RUNS'

export interface AsyncPollBudgetUsage {
  calls: number
  attempts: number
  deniedCalls: number
  deniedAttempts: number
}

export interface AsyncPollBudgetLedgerOptions {
  defaultMaxCallsPerRun?: number
  hardMaxCallsPerRun?: number
  defaultMaxAttemptsPerRun?: number
  hardMaxAttemptsPerRun?: number
  maxTrackedRuns?: number
  env?: Readonly<Record<string, string | undefined>>
}

/**
 * Fail-closed per-run async-poll safety budget ledger (`RunSafetyBudgets`).
 *
 * Security & memory invariants:
 *  - Requires an explicit non-empty `runId` (never silently folds missing ids into `'__default__'`).
 *  - Never FIFO-evicts an active run at the tracked-runs capacity cap; denies fail-closed and
 *    increments `capacityDenials` until run disposal (`registerRunDisposer`) removes completed runs.
 *  - Denies fail-closed and increments per-run denial counters (`deniedCalls` / `deniedAttempts`)
 *    whenever per-run call or attempt caps are reached; counters never silently reset.
 */
export class RunAsyncPollBudgetLedger {
  private readonly runs = new Map<string, AsyncPollBudgetUsage>()
  private capacityDenials = 0
  private readonly defaultMaxCallsPerRun: number
  private readonly hardMaxCallsPerRun: number
  private readonly defaultMaxAttemptsPerRun: number
  private readonly hardMaxAttemptsPerRun: number
  private readonly defaultMaxTrackedRuns?: number
  private readonly env?: Readonly<Record<string, string | undefined>>

  constructor(options: AsyncPollBudgetLedgerOptions = {}) {
    this.defaultMaxCallsPerRun = options.defaultMaxCallsPerRun ?? DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN
    this.hardMaxCallsPerRun = options.hardMaxCallsPerRun ?? HARD_MAX_ASYNC_POLL_CALLS_PER_RUN
    this.defaultMaxAttemptsPerRun = options.defaultMaxAttemptsPerRun ?? DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN
    this.hardMaxAttemptsPerRun = options.hardMaxAttemptsPerRun ?? HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN
    this.defaultMaxTrackedRuns = options.maxTrackedRuns
    this.env = options.env
  }

  private requireRunId(runId: string): string {
    const key = typeof runId === 'string' ? runId.trim() : ''
    if (!key) {
      throw new Error('async.awaitResult safety budget requires an explicit non-empty runId.')
    }
    return key
  }

  private resolveMaxTrackedRuns(override?: number): number {
    return resolveBoundedBudgetCap(
      override ?? this.defaultMaxTrackedRuns,
      ASYNC_POLL_TRACKED_RUNS_ENV_KEY,
      DEFAULT_MAX_TRACKED_ASYNC_POLL_RUNS,
      HARD_MAX_TRACKED_ASYNC_POLL_RUNS,
      this.env,
    )
  }

  private getOrCreate(runId: string, maxTrackedRunsOverride?: number): AsyncPollBudgetUsage {
    const key = this.requireRunId(runId)
    let state = this.runs.get(key)
    if (!state) {
      const cap = this.resolveMaxTrackedRuns(maxTrackedRunsOverride)
      if (this.runs.size >= cap) {
        this.capacityDenials += 1
        throw new Error(
          `async.awaitResult tracked-run safety budget capacity reached (max ${cap} active runs; denials=${this.capacityDenials}).`,
        )
      }
      state = { calls: 0, attempts: 0, deniedCalls: 0, deniedAttempts: 0 }
      this.runs.set(key, state)
    }
    return state
  }

  consumeCall(runId: string, maxPerRun?: number, maxTrackedRuns?: number): number {
    const cap = resolveBoundedBudgetCap(
      maxPerRun,
      ASYNC_POLL_CALLS_ENV_KEY,
      this.defaultMaxCallsPerRun,
      this.hardMaxCallsPerRun,
      this.env,
    )
    const state = this.getOrCreate(runId, maxTrackedRuns)
    if (state.calls >= cap) {
      state.deniedCalls += 1
      throw new Error(`async.awaitResult run call budget exceeded (max ${cap} per run; denied=${state.deniedCalls}).`)
    }
    state.calls += 1
    return state.calls
  }

  consumeAttempt(runId: string, maxPerRun?: number, maxTrackedRuns?: number): number {
    const cap = resolveBoundedBudgetCap(
      maxPerRun,
      ASYNC_POLL_ATTEMPTS_ENV_KEY,
      this.defaultMaxAttemptsPerRun,
      this.hardMaxAttemptsPerRun,
      this.env,
    )
    const state = this.getOrCreate(runId, maxTrackedRuns)
    if (state.attempts >= cap) {
      state.deniedAttempts += 1
      throw new Error(`async.awaitResult run poll-attempt budget exceeded (max ${cap} per run; denied=${state.deniedAttempts}).`)
    }
    state.attempts += 1
    return state.attempts
  }

  getUsage(runId: string): AsyncPollBudgetUsage {
    const key = typeof runId === 'string' ? runId.trim() : ''
    if (!key) return { calls: 0, attempts: 0, deniedCalls: 0, deniedAttempts: 0 }
    const state = this.runs.get(key)
    return state ? { ...state } : { calls: 0, attempts: 0, deniedCalls: 0, deniedAttempts: 0 }
  }

  getCapacityStats(): { trackedRuns: number; capacityDenials: number } {
    return { trackedRuns: this.runs.size, capacityDenials: this.capacityDenials }
  }

  has(runId: string): boolean {
    const key = typeof runId === 'string' ? runId.trim() : ''
    return key ? this.runs.has(key) : false
  }

  delete(runId?: string): void {
    if (runId === undefined) {
      this.runs.clear()
      this.capacityDenials = 0
      return
    }
    const key = typeof runId === 'string' ? runId.trim() : ''
    if (key) this.runs.delete(key)
  }
}

// ---------------------------------------------------------------------------
// R2-16: Single host-owned TargetLoadPolicy & unified HTTP status taxonomy
// ---------------------------------------------------------------------------
export {
  classifyTargetClass,
  classifyTargetLoadStatus,
  isLoopbackOrigin,
  normalizeIpBucketKey,
  ORIGIN_DOWN_HTTP_STATUSES,
  PROBE_INDUCED_EXEMPT_HTTP_STATUSES,
  resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap,
  resolveExternalApexBucketKey,
  resolveExternalApexRpsCap,
  resolveExternalIpConcurrencyCap,
  resolveExternalIpRpsCap,
  resolveTargetLoadPolicy,
  TARGET_LOAD_POLICY_DEFAULTS,
  TARGET_LOAD_POLICY_ENV_KEYS,
  TARGET_LOAD_POLICY_HARD_CEILINGS,
  THROTTLED_HTTP_STATUSES,
} from './target-load-policy.ts'
export type {
  AggregateBucketKind,
  EffectiveOriginLoadPolicy,
  EffectiveTargetLoadPolicy,
  ResolveTargetClassOptions,
  ResolveTargetLoadPolicyOptions,
  TargetClass,
  TargetLoadStatusClass,
} from './target-load-policy.ts'

// ---------------------------------------------------------------------------
// SPEEDUP-DYAD(d): parallel run startup + workload-scaled worker concurrency
// ---------------------------------------------------------------------------

const DEFAULT_AUTH_CONCURRENCY = 4
const DEFAULT_REPO_SYNC_CONCURRENCY = 5

/** Bounded fan-out for run-startup I/O (persona logins, linked-repo syncs). */
export const STARTUP_CONCURRENCY_DEFAULTS = {
  authConcurrency: DEFAULT_AUTH_CONCURRENCY,
  repoSyncConcurrency: DEFAULT_REPO_SYNC_CONCURRENCY,
} as const

export const STARTUP_CONCURRENCY_HARD_CEILINGS = {
  authConcurrency: 8,
  repoSyncConcurrency: 10,
} as const

export const STARTUP_CONCURRENCY_ENV_KEYS = {
  authConcurrency: 'KOVO_AUTH_CONCURRENCY',
  repoSyncConcurrency: 'KOVO_REPO_SYNC_CONCURRENCY',
} as const

export type StartupConcurrencyKind = keyof typeof STARTUP_CONCURRENCY_DEFAULTS

/** Resolve a startup fan-out width: explicit > positive integer env > default, clamped to `[1, hardCeiling]`. */
export function resolveStartupConcurrency(
  kind: StartupConcurrencyKind,
  input: { explicit?: number; env?: Readonly<Record<string, string | undefined>> } = {},
): number {
  return resolveBoundedBudgetCap(
    input.explicit,
    STARTUP_CONCURRENCY_ENV_KEYS[kind],
    STARTUP_CONCURRENCY_DEFAULTS[kind],
    STARTUP_CONCURRENCY_HARD_CEILINGS[kind],
    input.env ?? process.env,
  )
}

export type BoundedSettled<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: unknown }

/**
 * Run `task` over `items` with at most `concurrency` in flight. Results are returned in INPUT order
 * as settled records: one item's failure never aborts its siblings. Once `signal` aborts, items that
 * have not started yet settle as failures carrying the abort reason (in-flight items observe the
 * signal themselves).
 */
export async function runBoundedParallel<I, T>(
  items: readonly I[],
  concurrency: number,
  task: (item: I, index: number) => Promise<T>,
  options: { signal?: AbortSignal } = {},
): Promise<BoundedSettled<T>[]> {
  const settled: BoundedSettled<T>[] = new Array(items.length)
  const width = Math.max(1, Math.min(items.length, Number.isFinite(concurrency) ? Math.floor(concurrency) : 1))
  let cursor = 0
  const lane = async (): Promise<void> => {
    while (cursor < items.length) {
      const index = cursor++
      if (options.signal?.aborted) {
        settled[index] = { ok: false, error: options.signal.reason ?? new Error('Bounded parallel run aborted.') }
        continue
      }
      try {
        settled[index] = { ok: true, value: await task(items[index] as I, index) }
      } catch (error) {
        settled[index] = { ok: false, error }
      }
    }
  }
  await Promise.all(Array.from({ length: width }, lane))
  return settled
}

/** Unwrap settled results in input order, rethrowing the first (lowest-index) failure. */
export function settledValuesOrThrow<T>(settled: readonly BoundedSettled<T>[]): T[] {
  const values: T[] = []
  for (const entry of settled) {
    if (!entry.ok) throw entry.error
    values.push(entry.value)
  }
  return values
}

const keyedExclusiveTails = new Map<string, Promise<void>>()

/**
 * In-process async mutex keyed by `key`: `fn` runs only after every earlier holder of the same key
 * settled. Used to keep check-then-commit critical sections (e.g. the project disk-quota check +
 * atomic repo swap) race-free once their callers run concurrently.
 */
export async function runKeyedExclusive<T>(key: string, fn: () => Promise<T> | T): Promise<T> {
  const previous = keyedExclusiveTails.get(key) ?? Promise.resolve()
  let release!: () => void
  const mine = new Promise<void>(resolveRelease => { release = resolveRelease })
  const tail = previous.then(() => mine)
  keyedExclusiveTails.set(key, tail)
  await previous
  try {
    return await fn()
  } finally {
    release()
    if (keyedExclusiveTails.get(key) === tail) keyedExclusiveTails.delete(key)
  }
}

/**
 * Worker-concurrency scaling. Small 1–3 host / <6 repo runs keep the historical 6 slots; every 3
 * extra approved hosts and every 6 mounted repos add one slot, bounded by the run's USD budget
 * (one slot per `usdPerSlot`, never below `base`) and clamped to `[base, maxScaled]`.
 */
export const RUN_WORKER_CONCURRENCY_DEFAULTS = {
  base: 6,
  freeHosts: 3,
  hostsPerSlot: 3,
  reposPerSlot: 6,
  usdPerSlot: 1,
  maxScaled: 14,
} as const

/** Hard ceiling shared with `maxWorkerConcurrency` in `src/domain.ts`. */
export const RUN_WORKER_CONCURRENCY_HARD_CEILINGS = {
  maxWorkerConcurrency: 16,
} as const

export const RUN_WORKER_CONCURRENCY_ENV_KEYS = {
  workerConcurrency: 'KOVO_WORKER_CONCURRENCY',
} as const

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
export function resolveRunWorkerConcurrency(input: {
  approvedHosts?: number
  mountedRepos?: number
  budgetUsd?: number
  explicit?: number
  env?: Readonly<Record<string, string | undefined>>
} = {}): ResolvedRunWorkerConcurrency {
  const d = RUN_WORKER_CONCURRENCY_DEFAULTS
  const hardMax = RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency
  const hosts = Math.floor(finiteNonNegative(input.approvedHosts))
  const repos = Math.floor(finiteNonNegative(input.mountedRepos))
  const usd = finiteNonNegative(input.budgetUsd)
  const workload = d.base + Math.floor(Math.max(0, hosts - d.freeHosts) / d.hostsPerSlot) + Math.floor(repos / d.reposPerSlot)
  const budgetBound = usd > 0 ? Math.max(d.base, Math.floor(usd / d.usdPerSlot)) : Number.POSITIVE_INFINITY
  const scaled = Math.max(d.base, Math.min(d.maxScaled, hardMax, workload, budgetBound))
  const explicit = input.explicit !== undefined && Number.isFinite(input.explicit) && input.explicit > 0
    ? input.explicit
    : undefined
  const fromEnv = explicit === undefined
    ? parseBoundedBudgetEnv(RUN_WORKER_CONCURRENCY_ENV_KEYS.workerConcurrency, input.env ?? process.env)
    : undefined
  const source: RunWorkerConcurrencySource = explicit !== undefined ? 'explicit' : fromEnv !== undefined ? 'env' : 'scaled'
  return { concurrency: clampBoundedInt(explicit ?? fromEnv ?? scaled, hardMax), source, scaled, hardMax }
}

/**
 * v9 Option 7 global LLM turn safety ceiling (Wave-2 KVM forensics: a flat 1200-turn clamp paused $8.00 / 30m
 * DeepSeek Flash scans at ~$0.60 with >91% of the USD budget and >18m of wall clock unspent). The logical turn
 * count is only a finite runaway / OOM backstop — the USD budget and the wall-clock deadline govern termination.
 *   - Duration-scaled base (unbudgeted / legacy): `turnsPerSecond` per second of run window in `[minTurns, baseMaxTurns]`.
 *   - Budgeted runs: up to `turnsPerUsd` turns per USD, bounded by `budgetedTurnsPerSecond` of run window (parallel
 *     lead branches run concurrently) and the `maxTurns` hard ceiling, never below the duration-scaled base.
 */
export const V9_GLOBAL_TURN_BUDGET_DEFAULTS = {
  minTurns: 480,
  baseMaxTurns: 1_200,
  turnsPerSecond: 1.2,
  budgetedTurnsPerSecond: 4,
  turnsPerUsd: 1_000,
  defaultDurationMs: 30 * 60_000,
} as const

export const V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS = {
  maxTurns: 6_000,
} as const

export interface ResolvedV9GlobalTurnBudget {
  readonly maxTurns: number
  readonly source: 'duration' | 'budget_scaled'
  /** Duration-only ceiling (the pre-budget-scaling value, always computed for telemetry). */
  readonly durationScaled: number
  /** True when the budget-scaled request exceeded a duration bound or the hard ceiling. */
  readonly truncated: boolean
}

/** Resolve the v9 global turn ceiling from the run window and (optional) USD budget; omitting `budgetUsd` is the legacy curve. */
export function resolveV9GlobalTurnBudget(input: { readonly maxDurationMs?: number; readonly budgetUsd?: number } = {}): ResolvedV9GlobalTurnBudget {
  const d = V9_GLOBAL_TURN_BUDGET_DEFAULTS
  const hardMax = V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS.maxTurns
  const durationMs = finiteNonNegative(input.maxDurationMs) > 0 ? finiteNonNegative(input.maxDurationMs) : d.defaultDurationMs
  const seconds = durationMs / 1000
  const durationScaled = Math.max(d.minTurns, Math.min(d.baseMaxTurns, Math.floor(seconds * d.turnsPerSecond)))
  const usd = finiteNonNegative(input.budgetUsd)
  if (usd <= 0) return { maxTurns: durationScaled, source: 'duration', durationScaled, truncated: false }
  const requested = Math.floor(usd * d.turnsPerUsd)
  const bound = Math.min(hardMax, Math.floor(seconds * d.budgetedTurnsPerSecond))
  const maxTurns = Math.max(durationScaled, Math.min(bound, requested))
  return { maxTurns, source: maxTurns > durationScaled ? 'budget_scaled' : 'duration', durationScaled, truncated: requested > bound && requested > durationScaled }
}

// ---------------------------------------------------------------------------
// Option 7 branch stall guard (per-branch turn ceilings: `resolveBranchMaxTurns`, Council 12 below)
// ---------------------------------------------------------------------------

/**
 * Consecutive zero-progress turns that end a branch as stalled. A turn makes progress when it issues any new distinct
 * call, sends a live request on the wire (identical live probes are legitimate rate-limit / race evidence), or runs a
 * verifier whose reject has not tripped the branch's VerdictGate; turns that only repeat already-answered source calls,
 * refused requests, or tripped identical verify rejects count toward the stall.
 */
export const OPTION7_BRANCH_STALL_TURNS = 3

// ---------------------------------------------------------------------------
// v10 Wave 5: Budget-scaled Tier-2 `submit_verify_script` per-run submission cap
// ---------------------------------------------------------------------------

export const VERIFY_SCRIPT_CAP_DEFAULTS = {
  base: 16,
  perUsd: 8,
  maxScaled: 64,
  minOverride: 4,
} as const

export const VERIFY_SCRIPT_CAP_HARD_CEILINGS = {
  maxSubmissions: 128,
} as const

export const VERIFY_SCRIPT_CAP_ENV_KEYS = {
  maxSubmissions: 'KOVO_VERIFY_SCRIPT_CAP',
} as const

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
export function resolveVerifyScriptSubmissionCap(input: {
  readonly budgetUsd?: number
  readonly explicit?: number
  readonly env?: Readonly<Record<string, string | undefined>>
} = {}): ResolvedVerifyScriptSubmissionCap {
  const d = VERIFY_SCRIPT_CAP_DEFAULTS
  const hardMax = VERIFY_SCRIPT_CAP_HARD_CEILINGS.maxSubmissions
  const env = input.env ?? process.env
  const usd = finiteNonNegative(input.budgetUsd)
  const rawScaled = usd > 0 ? Math.round(usd * d.perUsd) : d.base
  const scaled = Math.max(d.base, Math.min(d.maxScaled, rawScaled))
  const explicit = input.explicit !== undefined && Number.isFinite(input.explicit) && input.explicit > 0
    ? Math.floor(input.explicit)
    : undefined
  const fromEnv = explicit === undefined ? parseBoundedBudgetEnv(VERIFY_SCRIPT_CAP_ENV_KEYS.maxSubmissions, env) : undefined
  if (explicit !== undefined) {
    const cap = Math.max(d.minOverride, Math.min(hardMax, explicit))
    return { cap, source: 'explicit', hardMax, minOverride: d.minOverride, scaled, clamped: cap !== explicit }
  }
  if (fromEnv !== undefined) {
    const cap = Math.max(d.minOverride, Math.min(hardMax, fromEnv))
    return { cap, source: 'env', hardMax, minOverride: d.minOverride, scaled, clamped: cap !== fromEnv }
  }
  const source: VerifyScriptCapSource = usd > 0 && scaled > d.base ? 'budget_scaled' : 'default'
  return { cap: scaled, source, hardMax, minOverride: d.minOverride, scaled, clamped: usd > 0 && rawScaled !== scaled }
}

// ---------------------------------------------------------------------------
// Stage 0.5 World Builder (Rail 1 + Flash seeder Rail 2) wall-clock cap
// ---------------------------------------------------------------------------

/**
 * Stage 0.5 is setup, never the scan: live 10-minute runs spent 403-505s inside `world_builder` (20 Flash seeder turns),
 * leaving matrix sweep / hunters with seconds. The whole stage is capped at `remainingRunShare` of the run's remaining
 * wall clock, clamped to `[minCapMs, maxCapMs]`; each seeder LLM turn is bounded by `seederTurnTimeoutMs` and the session by
 * `seederMaxTurns`. On cap the stage stops with `stopReason: 'wall_clock_cap'` and keeps whatever it already attested.
 */
export const WORLD_BUILDER_WALL_CLOCK_DEFAULTS = {
  minCapMs: 10_000,
  maxCapMs: 45_000,
  remainingRunShare: 0.12,
  seederTurnTimeoutMs: 15_000,
  seederMaxTurns: 6,
  /** Post-cap grace for the proposer-sandbox backstop (a body that ignores the cap signal is abandoned after this). */
  graceMs: 2_000,
} as const

export const WORLD_BUILDER_WALL_CLOCK_HARD_CEILINGS = {
  /** Explicit (operator / test) overrides never exceed this. */
  maxCapMs: 120_000,
} as const

export const WORLD_BUILDER_WALL_CLOCK_STOP_REASON = 'wall_clock_cap'

export interface ResolvedWorldBuilderWallClockCap {
  readonly capMs: number
  readonly seederTurnTimeoutMs: number
  readonly seederMaxTurns: number
  readonly graceMs: number
  readonly source: 'explicit' | 'remaining_run' | 'default'
}

/** `capMs = min(45s, max(10s, floor(remainingRunMs * 0.12)))`; no known run deadline => `maxCapMs`; `explicit` wins, clamped to `[1, 120s]`. */
export function resolveWorldBuilderWallClockCap(input: { readonly remainingRunMs?: number; readonly explicitCapMs?: number } = {}): ResolvedWorldBuilderWallClockCap {
  const d = WORLD_BUILDER_WALL_CLOCK_DEFAULTS
  const explicit = input.explicitCapMs !== undefined && Number.isFinite(input.explicitCapMs) && input.explicitCapMs > 0
    ? Math.max(1, Math.min(WORLD_BUILDER_WALL_CLOCK_HARD_CEILINGS.maxCapMs, Math.floor(input.explicitCapMs)))
    : undefined
  const remaining = input.remainingRunMs !== undefined && Number.isFinite(input.remainingRunMs) ? Math.max(0, input.remainingRunMs) : undefined
  const capMs = explicit ?? (remaining === undefined ? d.maxCapMs : Math.min(d.maxCapMs, Math.max(d.minCapMs, Math.floor(remaining * d.remainingRunShare))))
  const source = explicit !== undefined ? 'explicit' : remaining === undefined ? 'default' : 'remaining_run'
  return { capMs, seederTurnTimeoutMs: Math.min(d.seederTurnTimeoutMs, capMs), seederMaxTurns: d.seederMaxTurns, graceMs: d.graceMs, source }
}

// ---------------------------------------------------------------------------
// Council 12 Wave 1A: branch turn economics (VerdictGate strikes, finite branch turns, proof-compiler ceilings)
// ---------------------------------------------------------------------------

/**
 * Identical verify rejects (same normalized `(opKey, oracleClass, reasonCode)`) a branch may spend before the
 * branch-local `VerdictGate` trips (`src/server/engine/verdict-gate.ts`). Reject #1 returns structured repair
 * guidance; reject #2 halts that line so the branch advances the frontier instead of replaying a 26x loop.
 */
export const MAX_IDENTICAL_REJECTS_PER_BRANCH = 2
/** Total verify rejects (any key) a branch may spend before it halts, so cycling through distinct broken attempts ends too. */
export const MAX_TOTAL_REJECTS_PER_BRANCH = 6
/** C11 Proof Compiler: request/response exchanges one compiled proof plan may carry. */
export const MAX_PLAN_EXCHANGES = 64
/** C11 Proof Compiler: echo/readback leaves one compiled plan may assert. */
export const MAX_ECHO_LEAVES = 32
/** C11 EntityFactory: foreign-key hops followed when minting a dependent entity chain. */
export const MAX_FK_DEPTH = 4
/** C11 EntityFactory: proof-entity mints per run at the minimum run workload (scales with run workload, see below). */
export const MAX_PROOF_MINTS_PER_RUN = 256

export const BRANCH_ECONOMY_DEFAULTS = {
  /** Finite branch turn curve: `baseTurns + turnsPerWorkloadUnit * workload`, clamped to the hard ceiling. */
  baseTurns: 24,
  turnsPerWorkloadUnit: 2,
  /** Proof mints per unit of run workload (in-scope operations) above the {@link MAX_PROOF_MINTS_PER_RUN} floor. */
  proofMintsPerRunWorkloadUnit: 4,
} as const

/**
 * Hard finite ceilings neither workload scaling nor env/caller overrides may exceed. The branch turn ceiling matches the
 * live driver's global `minTurns` runaway floor ({@link V9_GLOBAL_TURN_BUDGET_DEFAULTS}); it replaced the former
 * unbudgeted-only branch backstop, so every Option 7 branch (budgeted or not) is finite.
 */
export const BRANCH_ECONOMY_HARD_CEILINGS = {
  maxTurns: V9_GLOBAL_TURN_BUDGET_DEFAULTS.minTurns,
  maxIdenticalRejects: 8,
  maxTotalRejects: 64,
  maxPlanExchanges: 512,
  maxEchoLeaves: 256,
  maxFkDepth: 16,
  maxProofMints: 4_096,
} as const

export const BRANCH_ECONOMY_ENV_KEYS = {
  maxTurns: 'KOVO_BRANCH_MAX_TURNS',
  maxIdenticalRejects: 'KOVO_MAX_IDENTICAL_REJECTS_PER_BRANCH',
  maxTotalRejects: 'KOVO_MAX_TOTAL_REJECTS_PER_BRANCH',
  maxPlanExchanges: 'KOVO_MAX_PLAN_EXCHANGES',
  maxEchoLeaves: 'KOVO_MAX_ECHO_LEAVES',
  maxFkDepth: 'KOVO_MAX_FK_DEPTH',
  maxProofMints: 'KOVO_MAX_PROOF_MINTS_PER_RUN',
} as const

export type BranchEconomyBudgetKey = keyof typeof BRANCH_ECONOMY_HARD_CEILINGS
export type BranchEconomyBudgets = { readonly [K in BranchEconomyBudgetKey]: number }

export interface BranchEconomyBudgetInput {
  /** Branch workload: in-scope operations / leads the branch owns (non-finite or < 1 => 1). */
  readonly workload?: number
  /** Run workload: in-scope operations for the whole run (scales the per-run proof-mint ceiling). */
  readonly runWorkload?: number
  /** Explicit caller overrides (beat env vars; still clamped to `[1, hardCeiling]`). */
  readonly overrides?: Partial<BranchEconomyBudgets>
  readonly env?: Readonly<Record<string, string | undefined>>
}

/** Workload as a finite integer `>= 1` (`NaN`, `±Infinity`, `0`, negatives => `1`). */
function finiteWorkload(value: number | undefined): number {
  return Math.max(1, Math.floor(finiteNonNegative(value)))
}

/**
 * Finite, workload-scaled per-branch turn ceiling (never `Infinity`): `baseTurns + turnsPerWorkloadUnit * workload`
 * clamped to `[1, BRANCH_ECONOMY_HARD_CEILINGS.maxTurns]`; explicit / `KOVO_BRANCH_MAX_TURNS` overrides are clamped too.
 */
export function resolveBranchMaxTurns(workload: number | Omit<BranchEconomyBudgetInput, 'runWorkload'> = 1): number {
  const input = typeof workload === 'number' ? { workload } : workload
  const d = BRANCH_ECONOMY_DEFAULTS
  const scaled = d.baseTurns + d.turnsPerWorkloadUnit * finiteWorkload(input.workload)
  return resolveBoundedBudgetCap(input.overrides?.maxTurns, BRANCH_ECONOMY_ENV_KEYS.maxTurns, scaled, BRANCH_ECONOMY_HARD_CEILINGS.maxTurns, input.env ?? process.env)
}

/** Resolve every branch-economy ceiling (VerdictGate strikes, branch turns, C11 plan / leaf / FK / mint ceilings). */
export function resolveBranchEconomyBudgets(input: BranchEconomyBudgetInput = {}): BranchEconomyBudgets {
  const env = input.env ?? process.env
  const o = input.overrides ?? {}
  const hard = BRANCH_ECONOMY_HARD_CEILINGS
  const keys = BRANCH_ECONOMY_ENV_KEYS
  const mintFloor = Math.max(MAX_PROOF_MINTS_PER_RUN, BRANCH_ECONOMY_DEFAULTS.proofMintsPerRunWorkloadUnit * finiteWorkload(input.runWorkload))
  return {
    maxTurns: resolveBranchMaxTurns({ workload: input.workload, overrides: o, env }),
    maxIdenticalRejects: resolveBoundedBudgetCap(o.maxIdenticalRejects, keys.maxIdenticalRejects, MAX_IDENTICAL_REJECTS_PER_BRANCH, hard.maxIdenticalRejects, env),
    maxTotalRejects: resolveBoundedBudgetCap(o.maxTotalRejects, keys.maxTotalRejects, MAX_TOTAL_REJECTS_PER_BRANCH, hard.maxTotalRejects, env),
    maxPlanExchanges: resolveBoundedBudgetCap(o.maxPlanExchanges, keys.maxPlanExchanges, MAX_PLAN_EXCHANGES, hard.maxPlanExchanges, env),
    maxEchoLeaves: resolveBoundedBudgetCap(o.maxEchoLeaves, keys.maxEchoLeaves, MAX_ECHO_LEAVES, hard.maxEchoLeaves, env),
    maxFkDepth: resolveBoundedBudgetCap(o.maxFkDepth, keys.maxFkDepth, MAX_FK_DEPTH, hard.maxFkDepth, env),
    maxProofMints: resolveBoundedBudgetCap(o.maxProofMints, keys.maxProofMints, mintFloor, hard.maxProofMints, env),
  }
}

// ---------------------------------------------------------------------------
// Pre-investigator request share (Phase-0 live recon + the $0-LLM matrix sweep / baseline seeder)
// ---------------------------------------------------------------------------

/**
 * Deterministic pre-investigator stages (Phase-0 live recon, then the agentic run's $0-LLM matrix sweep + baseline
 * seeder) may together spend at most `share` of the run's `budgetRequests`, measured on the run-total request
 * counter. The remainder is reserved for agentic investigation and kernel verification, so a large static surface can
 * never exhaust the run before the investigator takes a turn. `budgetRequests <= 0` (unlimited) => no ceiling.
 */
export const PREPASS_REQUEST_SHARE_DEFAULTS = { share: 0.5 } as const

/** Stop reason a pre-investigator stage records when the run-share ceiling halts it. */
export const PREPASS_REQUEST_CEILING_STOP_REASON = 'prepass_request_ceiling'

export interface ResolvedPrepassRequestCeiling {
  /** Run-total `spentRequests` at which pre-investigator stages stop. */
  readonly ceiling: number
  readonly runBudgetRequests: number
  readonly share: number
  /** Requests always left for agentic investigation + kernel verification. */
  readonly reservedForAgent: number
}

/** `ceiling = floor(budgetRequests * share)`; `null` for unlimited / unknown budgets. */
export function resolvePrepassRequestCeiling(
  input: { readonly runBudgetRequests?: number | undefined },
): ResolvedPrepassRequestCeiling | null {
  const budget = Number(input.runBudgetRequests)
  if (!Number.isFinite(budget) || budget <= 0) return null
  const runBudgetRequests = Math.floor(budget), share = PREPASS_REQUEST_SHARE_DEFAULTS.share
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
  readonly onEvent?: ((kind: string, message: string, detail: Record<string, unknown>) => void) | undefined
}

/**
 * Compose a stage's `shouldStop` with the pre-investigator run-share ceiling. Spreadable: returns `{}` when there is
 * neither a host stop seam nor a ceiling. Emits ONE structured `run.prepass_request_ceiling` event when it trips.
 */
export function withPrepassRequestCeiling(input: PrepassRequestStopInput): { readonly shouldStop?: () => string | null } {
  const resolved = resolvePrepassRequestCeiling({ runBudgetRequests: input.runBudgetRequests })
  const spent = input.spentRequests, upstream = input.shouldStop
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
            stage: input.stage, spentRequests: used, ceiling: resolved.ceiling, runBudgetRequests: resolved.runBudgetRequests,
            share: resolved.share, reservedForAgent: resolved.reservedForAgent,
          },
        )
      }
      return PREPASS_REQUEST_CEILING_STOP_REASON
    },
  }
}

/**
 * Matrix-sweep "unbound" fallback slots: a single-param read template with NO ledger entity match is hydrated with the
 * victim's primary id purely speculatively (no evidence the id belongs to that route). Such slots run after every
 * evidence-bound slot and never outnumber them: `cap = min(ceiling, max(floor, boundSlots * perBoundSlot))` per frame.
 */
export const MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS = { floor: 4, perBoundSlot: 1, ceiling: 32 } as const

/** Reason-suffix marking a speculative (no ledger entity match) matrix-sweep fallback slot. */
export const MATRIX_SWEEP_UNBOUND_FALLBACK_TAG = '[unbound]'

export function resolveMatrixSweepUnboundFallbackCap(boundSlots: number): number {
  const d = MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS, bound = Number.isFinite(boundSlots) ? Math.max(0, Math.floor(boundSlots)) : 0
  return Math.min(d.ceiling, Math.max(d.floor, bound * d.perBoundSlot))
}

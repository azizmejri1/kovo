/**
 * Unified Run-Scale Safety Budgets (Systemic Stream B).
 *
 * Centralizes every finite DoS / OOM ceiling for multi-hop capability custody and
 * composite proof verification in a single typed policy module so runtime components
 * (`derived-custody.ts`, `verify-rpc.ts`, and callers) never drift onto hardcoded
 * micro-caps while still enforcing strict finite memory/CPU bounds.
 *
 * This module is the single home of every budget TABLE (defaults, hard ceilings, env keys, count caps). The resolver
 * logic lives in `src/server/core/budgets/run-safety-budgets-*.ts` and receives these tables through the frozen
 * `*_TABLES` bindings below, so the public exports (and every call site) are unchanged.
 */
import { RunAsyncPollBudgetLedgerBase } from './core/budgets/run-safety-budgets-async-poll.ts'
import type { AsyncPollBudgetLedgerOptions, AsyncPollLedgerTables } from './core/budgets/run-safety-budgets-async-poll.ts'
import {
  DEFAULT_MAX_TUNNEL_LIFETIME_MS,
  parseBoundedBudgetEnv,
  resolveBoundedBudgetCap,
} from './core/budgets/run-safety-budgets-bounds.ts'
import { resolveBranchEconomyBudgetsWith, resolveBranchMaxTurnsWith } from './core/budgets/run-safety-budgets-branch-economy.ts'
import type { BranchEconomyBudgetInput, BranchEconomyBudgetTables } from './core/budgets/run-safety-budgets-branch-economy.ts'
import { runBoundedParallel, runKeyedExclusive, settledValuesOrThrow } from './core/budgets/run-safety-budgets-parallel.ts'
import { resolveAssignmentLeaseBudgetWith, resolveRunSafetyBudgetsWith } from './core/budgets/run-safety-budgets-run-scale.ts'
import type {
  AssignmentLeaseBudgetInput,
  AssignmentLeaseKind,
  ResolvedAssignmentLeaseBudget,
  RunSafetyBudgetOptions,
  RunSafetyBudgets,
  RunScaleBudgetTables,
} from './core/budgets/run-safety-budgets-run-scale.ts'
import {
  resolveDataAccessObligationScanBudgetsWith,
  resolvePolicyModelScanBudgetWith,
} from './core/budgets/run-safety-budgets-whitebox.ts'
import type {
  DataAccessObligationScanBudgets,
  DataAccessObligationScanInput,
  PolicyModelScanBudget,
  PolicyModelScanInput,
  WhiteBoxBudgetTables,
} from './core/budgets/run-safety-budgets-whitebox.ts'
import {
  resolvePrepassRequestCeilingWith,
  resolveRunWallClockBudgetWith,
  resolveRunWorkerConcurrencyWith,
  resolveSwarmTurnWindowWith,
  resolveV9GlobalTurnBudgetWith,
  resolveVerifyScriptSubmissionCapWith,
  withPrepassRequestCeilingWith,
} from './core/budgets/run-safety-budgets-workload.ts'
import type {
  PrepassRequestCeilingInput,
  PrepassRequestStopInput,
  ResolvedPrepassRequestCeiling,
  ResolvedRunWallClockBudget,
  ResolvedRunWorkerConcurrency,
  ResolvedSwarmTurnWindow,
  ResolvedV9GlobalTurnBudget,
  ResolvedVerifyScriptSubmissionCap,
  RunWallClockBudgetInput,
  RunWorkerConcurrencyInput,
  SwarmTurnWindowInput,
  V9GlobalTurnBudgetInput,
  VerifyScriptSubmissionCapInput,
  WorkloadBudgetTables,
} from './core/budgets/run-safety-budgets-workload.ts'

export { DEFAULT_MAX_TUNNEL_LIFETIME_MS, parseBoundedBudgetEnv, resolveBoundedBudgetCap }
export { runBoundedParallel, runKeyedExclusive, settledValuesOrThrow }
export type { AsyncPollBudgetLedgerOptions, AsyncPollBudgetUsage } from './core/budgets/run-safety-budgets-async-poll.ts'
export type { BranchEconomyBudgetInput } from './core/budgets/run-safety-budgets-branch-economy.ts'
export type { BoundedSettled } from './core/budgets/run-safety-budgets-parallel.ts'
export type {
  AssignmentLeaseKind,
  ResolvedAssignmentLeaseBudget,
  RunSafetyBudgetOptions,
  RunSafetyBudgetOverrides,
  RunSafetyBudgets,
} from './core/budgets/run-safety-budgets-run-scale.ts'
export type {
  DataAccessObligationScanBudgets,
  PolicyModelScanBudget,
  PolicyModelScanOverrides,
} from './core/budgets/run-safety-budgets-whitebox.ts'
export type {
  PrepassRequestStopInput,
  ResolvedPrepassRequestCeiling,
  ResolvedRunWallClockBudget,
  ResolvedRunWorkerConcurrency,
  ResolvedSwarmTurnWindow,
  ResolvedV9GlobalTurnBudget,
  ResolvedVerifyScriptSubmissionCap,
  RunWallClockBudgetInput,
  RunWallClockBudgetSource,
  RunWorkerConcurrencySource,
  VerifyScriptCapSource,
} from './core/budgets/run-safety-budgets-workload.ts'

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

// ---- C2-B: Workload-scaled run wall-clock budget (replaces the unscaled 600s fallback) ----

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

// ---- v10: Polyglot data-access obligation scan ceilings (repo-root walk; OOM / wall-clock bounded) ----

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

// ---- v10 P3: Polyglot policy-model extractor ceilings (repo-root walk + rule / lead / premise / resource caps) ----

/**
 * The policy extractor reuses the bounded, secret-free repo source walk (`buildRepoSourceIndex`), so its walk ceilings
 * (`maxFiles`, `maxTotalBytes`) fall back to the resolved `KOVO_DAO_*` obligation-scan caps when no `KOVO_POLICY_*`
 * override is set (one operator knob widens both passes on large monorepos). The model caps bound the in-memory
 * policy model; hitting any of them sets `PolicyModel.truncated` (never silent). `maxGuardLevelLeads` bounds the
 * in-memory weak-guard tier leads separately from the LLM-facing `maxLeads` (`missingGuardLeads` -> `policyLeads`).
 */
export const POLICY_MODEL_SCAN_DEFAULTS = {
  maxFiles: DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles, maxTotalBytes: DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes,
  maxRules: 5_000, maxLeads: 200, maxPremises: 1_000, maxResources: 1_000, maxGuardLevelLeads: 2_000,
} as const
export const POLICY_MODEL_SCAN_HARD_CEILINGS = {
  maxFiles: DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles, maxTotalBytes: DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxTotalBytes,
  maxRules: 50_000, maxLeads: 2_000, maxPremises: 10_000, maxResources: 10_000, maxGuardLevelLeads: 20_000,
} as const
export const POLICY_MODEL_SCAN_ENV_KEYS = {
  maxFiles: 'KOVO_POLICY_MAX_FILES', maxTotalBytes: 'KOVO_POLICY_MAX_TOTAL_BYTES', maxRules: 'KOVO_POLICY_MAX_RULES',
  maxLeads: 'KOVO_POLICY_MAX_LEADS', maxPremises: 'KOVO_POLICY_MAX_PREMISES', maxResources: 'KOVO_POLICY_MAX_RESOURCES',
  maxGuardLevelLeads: 'KOVO_POLICY_MAX_GUARD_LEVEL_LEADS',
} as const

// ---- v10: Bounded `repo_bash` read-only worker session pool (shards no longer serialize on one session) ----

export const REPO_BASH_POOL_DEFAULTS = { poolSize: 4 } as const
export const REPO_BASH_POOL_HARD_CEILINGS = { poolSize: 8 } as const
export const REPO_BASH_POOL_ENV_KEYS = { poolSize: 'KOVO_REPO_BASH_POOL_SIZE' } as const

/** Concurrent read-only `repo_bash` worker sessions per run: explicit > `KOVO_REPO_BASH_POOL_SIZE` > 4, clamped to `[1, 8]`. */
export function resolveRepoBashPoolSize(input: { readonly explicit?: number; readonly env?: Readonly<Record<string, string | undefined>> } = {}): number {
  return resolveBoundedBudgetCap(input.explicit, REPO_BASH_POOL_ENV_KEYS.poolSize, REPO_BASH_POOL_DEFAULTS.poolSize, REPO_BASH_POOL_HARD_CEILINGS.poolSize, input.env ?? process.env)
}

// C19 W0: post-settlement review-lead escrow. `maxLeads = explicit > env > max(floor, workload * perWorkload)` clamped
// to the hard ceiling; `maxObserved` bounds the rejected candidates held in memory before `flush`.
export const REVIEW_LEAD_RUN_BUDGET_DEFAULTS = { maxLeads: 16, perWorkload: 2, maxObserved: 512 } as const
export const REVIEW_LEAD_RUN_BUDGET_HARD_CEILINGS = { maxLeads: 128, maxObserved: 4_096 } as const
export const REVIEW_LEAD_RUN_BUDGET_ENV_KEYS = { maxLeads: 'KOVO_REVIEW_LEAD_MAX_LEADS' } as const
export interface ReviewLeadRunBudget { readonly maxLeads: number; readonly maxObserved: number }
export function resolveReviewLeadRunBudget(input: { readonly explicit?: number; readonly runWorkload?: number } = {},
  env?: Readonly<Record<string, string | undefined>>): ReviewLeadRunBudget {
  const d = REVIEW_LEAD_RUN_BUDGET_DEFAULTS, h = REVIEW_LEAD_RUN_BUDGET_HARD_CEILINGS
  const workload = Number.isFinite(input.runWorkload) ? Math.max(0, Math.floor(input.runWorkload!)) : 0
  const scaled = Math.min(h.maxLeads, Math.max(d.maxLeads, workload * d.perWorkload))
  const maxLeads = resolveBoundedBudgetCap(input.explicit, REVIEW_LEAD_RUN_BUDGET_ENV_KEYS.maxLeads, scaled, h.maxLeads, env)
  return { maxLeads, maxObserved: Math.min(h.maxObserved, Math.max(d.maxObserved, maxLeads * 32)) }
}

// ---- R2-08: Fail-closed per-run async-poll safety budget policy & ledger ----

export const DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN = 128
export const HARD_MAX_ASYNC_POLL_CALLS_PER_RUN = 2_048
export const DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN = 512
export const HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN = 8_192

const DEFAULT_MAX_TRACKED_ASYNC_POLL_RUNS = 2_048
const HARD_MAX_TRACKED_ASYNC_POLL_RUNS = 16_384
const ASYNC_POLL_CALLS_ENV_KEY = 'KOVO_MAX_ASYNC_POLL_CALLS_PER_RUN'
const ASYNC_POLL_ATTEMPTS_ENV_KEY = 'KOVO_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN'
const ASYNC_POLL_TRACKED_RUNS_ENV_KEY = 'KOVO_MAX_TRACKED_ASYNC_POLL_RUNS'

/**
 * Fail-closed per-run async-poll safety budget ledger bound to the ceilings above (logic and invariants:
 * `RunAsyncPollBudgetLedgerBase` in `core/budgets/run-safety-budgets-async-poll.ts`).
 */
export class RunAsyncPollBudgetLedger extends RunAsyncPollBudgetLedgerBase {
  constructor(options: AsyncPollBudgetLedgerOptions = {}) {
    super(ASYNC_POLL_LEDGER_TABLES, options)
  }
}

// ---- R2-16: Single host-owned TargetLoadPolicy & unified HTTP status taxonomy ----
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

// ---- SPEEDUP-DYAD(d): parallel run startup + workload-scaled worker concurrency ----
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
  maxScaled: 28,
} as const

/** Hard ceiling shared with `maxWorkerConcurrency` in `src/domain.ts`. */
export const RUN_WORKER_CONCURRENCY_HARD_CEILINGS = {
  maxWorkerConcurrency: 32,
} as const

export const RUN_WORKER_CONCURRENCY_ENV_KEYS = {
  workerConcurrency: 'KOVO_WORKER_CONCURRENCY',
} as const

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

// ---- Option 7 branch stall guard (per-branch turn ceilings: `resolveBranchMaxTurns`, Council 12 below) ----

/**
 * Consecutive zero-progress turns that end a branch as stalled. A turn makes progress when it issues any new distinct
 * call, sends a live request on the wire (identical live probes are legitimate rate-limit / race evidence), or runs a
 * verifier (a VerdictGate cooldown is a pivot hint, never a halt: C17); turns that only repeat already-answered source
 * calls or refused requests count toward the stall.
 */
export const OPTION7_BRANCH_STALL_TURNS = 3
export {
  AUDITOR_NUDGE_SEED_LIMIT, AUDITOR_REFUSAL_TARGET_LIMIT, AUDITOR_UNAUDITED_FAMILY_REMINDER_MAX, AUDITOR_UNAUDITED_FAMILY_TRIGGER_EMITS,
  SWARM_BLUEPRINT_REQUEST_SHAPE_MAX_CHARS, SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX, SWARM_MAX_BLUEPRINT_UNITS, SWARM_MAX_OPS_PER_PROTOCOL_UNIT,
  SWARM_MAX_RESOURCE_SHARD_DEPTH, SWARM_ZERO_ACTION_STALL_CIRCUIT_WORKERS, WITNESS_CAPTURED_READBACK_MAX_CANDIDATES,
  AUDITOR_UNAUDITED_GUARDED_SEEDS_PER_FAMILY, TEMPLATE_SLICE_HEADER_BUDGETS, SWARM_FAIR_SCHEDULING_BUDGETS,
} from './core/budgets/run-safety-budgets-swarm.ts'

/**
 * Streaming Code Auditor dry-streak checkpoint: every this many consecutive turns without a new blueprint, the host
 * injects an emission nudge naming unread seeds (`swarm.code_auditor.emission_nudge`). A cadence, never a turn cap.
 */
export const AUDITOR_DRY_STREAK_NUDGE_TURNS = 10

/**
 * C17 exact kernel rejection feedback: ceiling (chars) on the engine-redacted terminal `responsePreview` returned with
 * a `verify_chain` rejection. Never silent: a longer body reports the dropped tail as `responsePreviewTruncatedChars`.
 */
export const OPTION7_REJECT_PREVIEW_CHARS = 1_500

// ---- C17: Option 7 investigator turn-output & dossier render ceilings (UTF-16 chars) ----

/**
 * Finite OOM bounds on one model turn's assistant output carried by `attachAssistantOutput` (durable transcript +
 * grouped-turn replay). Never silent: over-ceiling prose/thinking keeps an explicit `[host] truncated N chars` marker and
 * bumps the `swarm.turn.assistant_output_truncated` live-trace counter (`extractActionsFromContent`).
 */
export const ASSISTANT_TURN_TEXT_MAX_CHARS = 32_000
export const ASSISTANT_TURN_THINKING_MAX_CHARS = 32_000
/** Provider repair hint kept on a malformed streamed tool call (`argumentsError` → `TOOL_ARGS_MALFORMED`); marker-clipped. */
export const TOOL_ARGUMENTS_ERROR_MAX_CHARS = 400
/**
 * Error reason kept on a durable `TURN_FAILED` / `TURN_UNWOUND` transcript row (driver throw, run stop / budget / abort
 * unwind). Never silent: an over-ceiling reason carries structured `truncated: true`, `detailChars` (original length) and
 * `detailBudget: 'TURN_ERROR_REASON_MAX_CHARS'` beside the clipped `detail`.
 */
export const TURN_ERROR_REASON_MAX_CHARS = 200

// ---- C18 per-turn LLM provider timeout budget: lives with the other LLM runtime budgets (re-exported) ----
export { LLM_TURN_TIMEOUT_BOUNDS, resolveLlmTurnTimeoutBudgets } from './core/budgets/run-safety-budgets-llm.ts'
export type { LlmTurnTimeoutBudgets } from './core/budgets/run-safety-budgets-llm.ts'
/**
 * C22 `ContextCompactor` verbatim floor: the most recent turns a high-water fold always keeps verbatim (emergency
 * overflow folds keep half). The fold thresholds themselves are token-metered (`run-safety-budgets-llm.ts`).
 */
export const BRANCH_COMPACTION_BUDGET = { keepRecentFloor: 8 } as const
/**
 * C22 `ContextCompactor` fold-summary (`working-set-memo.ts`) render bounds (one compact marker line per compaction summary). Section caps keep the newest
 * entries; everything aged out or skipped by a per-entry / per-body bound is counted in the memo's `omitted` tallies,
 * which render with the memo (never a silent drop). Chars are UTF-16; `walkDepth` / `idSampleElements` bound the
 * entity-ID walk over one response body.
 */
export const WORKING_SET_MEMO_BUDGET = {
  sourceNotes: 48, deductions: 12, schemaShapes: 24, entityIds: 48,
  noteChars: 240, deductionChars: 600, shapeKeys: 16, idValueChars: 40, grepLocations: 4, walkDepth: 3, idSampleElements: 8,
} as const

// ---- v10 Wave 5: Budget-scaled Tier-2 `submit_verify_script` per-run submission cap ----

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

// ---- Swarm per-unit verify non-progress budget (`engine/swarm-verify-non-progress.ts`) ----

/**
 * Consecutive `verify_finding` rejections one swarm worker may spend on the same normalized `(oracle, endpoint)` before
 * each further reject carries a host pivot directive (`pivotRequired`, `swarm.verify.non_progress_pivot`).
 */
export const VERIFY_NON_PROGRESS_PIVOT_THRESHOLD = 4
/** ...and before further calls on that pair short-circuit unexecuted (`verify_non_progress_budget_exhausted`, `_capped`). */
export const VERIFY_NON_PROGRESS_STOP_THRESHOLD = 6
// ---- Council 12 Wave 1A: finite branch turns & proof-compiler ceilings ----

/** Identical verify rejects per branch ceiling. */
export const MAX_IDENTICAL_REJECTS_PER_BRANCH = 2
/** Total verify rejects per branch ceiling. */
export const MAX_TOTAL_REJECTS_PER_BRANCH = 6
/** C11 Proof Compiler: request/response exchanges one compiled proof plan may carry. */
export const MAX_PLAN_EXCHANGES = 64
/** C11 Proof Compiler: echo/readback leaves one compiled plan may assert. */
export const MAX_ECHO_LEAVES = 32
/** C11 EntityFactory: foreign-key hops followed when minting a dependent entity chain. */
export const MAX_FK_DEPTH = 4
/**
 * C20 non-AuthZ verify: JSON nesting depth walked when projecting request/readback scalar leaves into kernel custody.
 * A body nested deeper fails closed (`payload_leaf_depth_exceeded`) instead of silently dropping the deeper fields.
 */
export const VERIFY_PAYLOAD_MAX_LEAF_DEPTH = 16
/** Witness replay: JSON/Flight leaves walked per recorded response; past it the planner fails closed + emits telemetry. */
export const WITNESS_RESPONSE_MAX_JSON_LEAVES = 4096
/** Witness replay Flight walk: React element scaffolding nodes visited per response (fails closed, structured cause). */
export const WITNESS_FLIGHT_MAX_STRUCTURAL_NODES = 131_072
/**
 * Secondary-FK body walk (depth / array elements / pairs) + child-listing FK-ref walk (`maxListingDepth` depth,
 * `maxListingRefs` unique refs); a clipped walk emits `verify.secondary_fk.body_scan_truncated`.
 */
export const SECONDARY_FK_SCAN_BUDGETS = {
  maxDepth: 6, maxArrayElements: 64, maxPairs: 512, maxListingDepth: 8, maxListingRefs: 4096,
} as const
export { RSC_FLIGHT_PROJECTION_BUDGETS, WITNESS_REPLAY_RECOVERY_BUDGETS } from './core/budgets/run-safety-budgets-witness.ts'
export { OOB_PERSONA_HINT_BUDGETS } from './core/budgets/run-safety-budgets-nonauthz.ts'
export { FIELD_AUTHORITY_SCAN_BUDGETS, POLICY_ROLE_KEY_SCAN_BUDGETS } from './core/budgets/run-safety-budgets-policy-grammar.ts'
/** C11 EntityFactory: proof-entity mints per run at the minimum run workload (scales with run workload, see below). */
export const MAX_PROOF_MINTS_PER_RUN = 256

/**
 * C20 Phase-0 discovery parse ceilings: physical OOM/CPU bounds on one fetched body. A clipped harvest is reported
 * through Phase-0 `noteTruncation` (`next_chunk_map_urls` / `next_chunk_template_window` / `next_chunk_map_literal_entries`)
 * or the static parser's structured warning / `truncated` flag, never silently dropped.
 */
export const DISCOVERY_PARSE_CEILINGS = {
  /** Chunk URLs harvested from one Next.js runtime / build-manifest body (the JS BFS queue applies its own budget). */
  nextChunkMapUrlsPerBody: 4_000,
  /** Chars between a webpack `"static/chunks/"` URL-template marker and its `".js"` close parsed for id maps. */
  nextChunkTemplateWindowChars: 262_144,
  /** Leading body chars sniffed for a GraphQL error/data envelope on a transport probe (detection window only). */
  graphqlEnvelopeSniffChars: 4_096,
  /** Entries parsed from one webpack chunk id->hash/name object literal (`next_chunk_map_literal_entries` truncation). */
  nextChunkMapLiteralEntries: 4_000,
  /** Chars before a chunk-map literal searched for its `"."`/`"-"` filename separator (template grammar window). */
  nextChunkTemplateSepLookbehindChars: 24,
  /** Chars of one `GraphQLModule.forRoot[Async]({ ... })` argument window scanned for `path` (`nest_graphql_mount_scan`). */
  nestGraphqlMountScanChars: 16_384,
  /** Lines of one `const <builder> = <base>.use(...)` tRPC / safe-action builder definition (`policy_builder_definition`). */
  policyBuilderDefinitionLines: 64,
} as const
// C21 physical OOM ceilings: Next action refs per chunk / origin, entrypoint->sink call levels (entry + 2 hops), reached
// functions per entrypoint (bounds the per-entry AST walk), KV-cached briefing chars, declared OpenAPI operations.
export const NEXT_ACTIONS_PER_CHUNK_MAX = 500
export const NEXT_ACTIONS_PER_ORIGIN_MAX = 2_000
/** Mounted-build `server-reference-manifest.json` read: byte cap, app-root walk depth, walk entries examined (truncation reported). */
export const NEXT_SERVER_REFERENCE_MANIFEST_CEILINGS = { manifestBytes: 8_000_000, appRootDepth: 4, walkEntries: 4_000 } as const
/** Post-harvest App Router page lane: its own per-origin request ceiling (pages + their chunks), scaled by distinct page
 * templates and bounded by a finite DoS ceiling; plus the per-origin structural route-param candidate index bounds. */
export const NEXT_POST_HARVEST_PAGE_LANE = {
  baseRequests: 16, requestsPerPageTemplate: 6, hardCeilingRequests: 640, paramCandidatesPerOrigin: 1_024, paramScanBodyBytes: 1_048_576,
} as const
export const resolveNextPostHarvestPageLaneRequests = (pageTemplates: number): number => {
  const lane = NEXT_POST_HARVEST_PAGE_LANE
  return Math.min(lane.hardCeilingRequests, lane.baseRequests + lane.requestsPerPageTemplate * Math.max(0, Math.floor(pageTemplates) || 0))
}
export const MAX_SINK_CALL_DEPTH = 5
/** Route-IR `'use server'` binding: page -> layout / client wrappers -> action module hops (`importDepth` truncation). */
export const MAX_SERVER_ACTION_BIND_DEPTH = 6
export const SINK_REACH_FANOUT_MAX = 128
/** Template sink indexing bounds (reverse include walk, live-route projection, taint fixpoint; truncation reported). */
export const TEMPLATE_SINK_SCAN_BUDGETS = {
  maxIncludeHops: 4,
  maxIncludeCallersPerTemplate: 8,
  maxLiveRoutesPerTemplate: 8,
  maxTaintPasses: 2,
} as const
export const APP_KNOWLEDGE_BRIEFING_MAX_CHARS = 64_000
export const OPENAPI_DECLARED_OPERATIONS_MAX = 2_000
// C21 W1-A session SCA x config pass (catalog-only, Trivy off): physical ceiling on in-scope app units scanned per run
// (skips are reported as `appsSkipped` telemetry) and the lockfile-parse / correlation lane width.
export const SESSION_SCA_APPS_MAX = 48
export const SESSION_SCA_CONCURRENCY = 4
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

// ---- Pre-investigator request share (Phase-0 live recon + the $0-LLM matrix sweep / baseline seeder) ----

/**
 * Deterministic pre-investigator stages (Phase-0 live recon, then the agentic run's $0-LLM matrix sweep + baseline
 * seeder) may together spend at most `share` of the run's `budgetRequests`, measured on the run-total request
 * counter. The remainder is reserved for agentic investigation and kernel verification, so a large static surface can
 * never exhaust the run before the investigator takes a turn. `budgetRequests <= 0` (unlimited) => no ceiling.
 */
export const PREPASS_REQUEST_SHARE_DEFAULTS = { share: 0.5 } as const

/** Stop reason a pre-investigator stage records when the run-share ceiling halts it. */
export const PREPASS_REQUEST_CEILING_STOP_REASON = 'prepass_request_ceiling'

/**
 * Matrix-sweep "unbound" fallback slots: a single-param read template with NO ledger entity match is hydrated with the
 * victim's primary id purely speculatively (no evidence the id belongs to that route). Such slots run after every
 * evidence-bound slot and never outnumber them: `cap = min(ceiling, max(floor, boundSlots * perBoundSlot))` per frame.
 */
export const MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS = { floor: 4, perBoundSlot: 1, ceiling: 32 } as const

export function resolveMatrixSweepUnboundFallbackCap(boundSlots: number): number {
  const d = MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS, bound = Number.isFinite(boundSlots) ? Math.max(0, Math.floor(boundSlots)) : 0
  return Math.min(d.ceiling, Math.max(d.floor, bound * d.perBoundSlot))
}

/**
 * Matrix-sweep confirmation grace: sweep slots stop `reserve` ms BEFORE the run deadline so kernel confirmation of the
 * anomalies they already found starts on a live run (the run transport refuses sends past the deadline). The reserve is
 * `min(graceMs, share * lane window)`, so short runs keep most of their window for the sweep; no deadline => no reserve.
 */
export const MATRIX_SWEEP_CONFIRM_GRACE_DEFAULTS = { graceMs: 45_000, share: 0.25 } as const
/** Stop reason the sweep slots record when they yield the reserved confirmation window. */
export const MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON = 'confirm_grace_reserved'
export function resolveMatrixSweepConfirmReserveMs(laneWindowMs: number): number {
  const d = MATRIX_SWEEP_CONFIRM_GRACE_DEFAULTS
  return Number.isFinite(laneWindowMs) && laneWindowMs > 0 ? Math.min(d.graceMs, Math.floor(laneWindowMs * d.share)) : 0
}

// ---- C24 Autorize: Plane-1 CapturedWireVault, browser harvest navigation & tenant-header swap ceilings ----

/**
 * Physical OOM guard for the run's Plane-1 `CapturedWireVault` (16 MiB). Past this ceiling the vault evicts oldest
 * frames FIFO and counts every eviction in `autorize.vault.frames_evicted` (never silent).
 */
export const CAPTURED_WIRE_VAULT_MAX_BYTES = 16 * 1024 * 1024

/**
 * Physical browser-navigation ceilings for the stratified multi-persona Autorize harvest (`autorize-harvester.ts`):
 * bounds Chromium page visits per primary owner pass, per bootstrap persona pass, and link-expansion depth.
 */
export const AUTORIZE_HARVEST_NAV_BUDGET = {
  primaryPages: 24,
  bootstrapPages: 8,
  maxDepth: 3,
} as const

// ---- Table bindings for the resolver sub-modules (`src/server/core/budgets/run-safety-budgets-*.ts`) ----

const ASYNC_POLL_LEDGER_TABLES: AsyncPollLedgerTables = Object.freeze({
  DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN, HARD_MAX_ASYNC_POLL_CALLS_PER_RUN,
  DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN, HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN,
  DEFAULT_MAX_TRACKED_ASYNC_POLL_RUNS, HARD_MAX_TRACKED_ASYNC_POLL_RUNS,
  ASYNC_POLL_CALLS_ENV_KEY, ASYNC_POLL_ATTEMPTS_ENV_KEY, ASYNC_POLL_TRACKED_RUNS_ENV_KEY,
})

const RUN_SCALE_TABLES: RunScaleBudgetTables = Object.freeze({
  RUN_SAFETY_BUDGET_DEFAULTS, RUN_SAFETY_BUDGET_HARD_CEILINGS, RUN_SAFETY_BUDGET_ENV_KEYS,
  DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN, DEFAULT_MAX_SEALS_PER_RUN, DEFAULT_MAX_SEALS_PER_ENDPOINT,
  DEFAULT_MAX_VAULT_ENTRIES, DEFAULT_MAX_SEAL_ATTEMPTS,
  HARD_MAX_COMPOSITE_VERIFIES_PER_RUN, HARD_MAX_SEALS_PER_RUN, HARD_MAX_SEALS_PER_ENDPOINT,
  HARD_MAX_VAULT_ENTRIES, HARD_MAX_SEAL_ATTEMPTS,
})

const WHITEBOX_TABLES: WhiteBoxBudgetTables = Object.freeze({
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS, DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS, DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS,
  POLICY_MODEL_SCAN_DEFAULTS, POLICY_MODEL_SCAN_HARD_CEILINGS, POLICY_MODEL_SCAN_ENV_KEYS,
})

const WORKLOAD_TABLES: WorkloadBudgetTables = Object.freeze({
  RUN_WALL_CLOCK_BUDGET_DEFAULTS, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS, RUN_WALL_CLOCK_BUDGET_ENV_KEYS,
  RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS, RUN_WORKER_CONCURRENCY_ENV_KEYS,
  V9_GLOBAL_TURN_BUDGET_DEFAULTS, V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS,
  VERIFY_SCRIPT_CAP_DEFAULTS, VERIFY_SCRIPT_CAP_HARD_CEILINGS, VERIFY_SCRIPT_CAP_ENV_KEYS,
  PREPASS_REQUEST_SHARE_DEFAULTS, PREPASS_REQUEST_CEILING_STOP_REASON,
})

const BRANCH_ECONOMY_TABLES: BranchEconomyBudgetTables = Object.freeze({
  BRANCH_ECONOMY_DEFAULTS, BRANCH_ECONOMY_HARD_CEILINGS, BRANCH_ECONOMY_ENV_KEYS,
  MAX_IDENTICAL_REJECTS_PER_BRANCH, MAX_TOTAL_REJECTS_PER_BRANCH, MAX_PLAN_EXCHANGES, MAX_ECHO_LEAVES,
  MAX_FK_DEPTH, MAX_PROOF_MINTS_PER_RUN,
})

// ---- Public resolvers (same signatures as before the split; docs live on each `*With` implementation) ----

/** Unified run-scaled DoS safety budgets bounded by strict finite OOM ceilings (`resolveRunSafetyBudgetsWith`). */
export function resolveRunSafetyBudgets(options: RunSafetyBudgetOptions = {}): RunSafetyBudgets {
  return resolveRunSafetyBudgetsWith(RUN_SCALE_TABLES, options)
}

/** Bounded assignment claim lease duration with clamping telemetry (`R3-07`, `resolveAssignmentLeaseBudgetWith`). */
export function resolveAssignmentLeaseBudget(
  kind: AssignmentLeaseKind = 'default',
  options: AssignmentLeaseBudgetInput = {},
): ResolvedAssignmentLeaseBudget {
  return resolveAssignmentLeaseBudgetWith(RUN_SCALE_TABLES, kind, options)
}

/** Workload-scaled run wall-clock budget (`resolveRunWallClockBudgetWith`). */
export function resolveRunWallClockBudget(input: RunWallClockBudgetInput = {}): ResolvedRunWallClockBudget {
  return resolveRunWallClockBudgetWith(WORKLOAD_TABLES, input)
}

/** Data-access obligation scan ceilings (`resolveDataAccessObligationScanBudgetsWith`). */
export function resolveDataAccessObligationScanBudgets(input: DataAccessObligationScanInput = {}): DataAccessObligationScanBudgets {
  return resolveDataAccessObligationScanBudgetsWith(WHITEBOX_TABLES, input)
}

/**
 * Code Auditor `$0` sink-index walk: the DAO walk with `maxFiles` at its hard ceiling (Twenty's ~23k source files hit the
 * 20k default). `maxTotalBytes` stays the OOM bound; the index reports which ceiling truncated it.
 */
export function resolveCodeAuditorSinkScanBudgets(input: DataAccessObligationScanInput = {}): DataAccessObligationScanBudgets {
  const hard = DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles
  return { ...resolveDataAccessObligationScanBudgets(input), maxFiles: Math.min(input.overrides?.maxFiles ?? hard, hard) }
}

/** Policy-model extractor ceilings (`resolvePolicyModelScanBudgetWith`). */
export function resolvePolicyModelScanBudget(input: PolicyModelScanInput = {}): PolicyModelScanBudget {
  return resolvePolicyModelScanBudgetWith(WHITEBOX_TABLES, input)
}

/** Workload-scaled run worker concurrency (`resolveRunWorkerConcurrencyWith`). */
export function resolveRunWorkerConcurrency(input: RunWorkerConcurrencyInput = {}): ResolvedRunWorkerConcurrency {
  return resolveRunWorkerConcurrencyWith(WORKLOAD_TABLES, input)
}

/** v9 global turn ceiling from the run window and optional USD budget (`resolveV9GlobalTurnBudgetWith`). */
export function resolveV9GlobalTurnBudget(input: V9GlobalTurnBudgetInput = {}): ResolvedV9GlobalTurnBudget {
  return resolveV9GlobalTurnBudgetWith(WORKLOAD_TABLES, input)
}

/** Swarm-start turn window: pre-swarm wall clock never crushes the global turn ceiling (`resolveSwarmTurnWindowWith`). */
export function resolveSwarmTurnWindow(input: SwarmTurnWindowInput): ResolvedSwarmTurnWindow {
  return resolveSwarmTurnWindowWith(WORKLOAD_TABLES, input)
}

/** Per-run verify-script submission cap (`resolveVerifyScriptSubmissionCapWith`). */
export function resolveVerifyScriptSubmissionCap(input: VerifyScriptSubmissionCapInput = {}): ResolvedVerifyScriptSubmissionCap {
  return resolveVerifyScriptSubmissionCapWith(WORKLOAD_TABLES, input)
}

/** Finite, workload-scaled per-branch turn ceiling (`resolveBranchMaxTurnsWith`). */
export function resolveBranchMaxTurns(workload: number | Omit<BranchEconomyBudgetInput, 'runWorkload'> = 1): number {
  return resolveBranchMaxTurnsWith(BRANCH_ECONOMY_TABLES, workload)
}

/** Every branch-economy ceiling (`resolveBranchEconomyBudgetsWith`). */
export function resolveBranchEconomyBudgets(input: BranchEconomyBudgetInput = {}): BranchEconomyBudgets {
  return resolveBranchEconomyBudgetsWith(BRANCH_ECONOMY_TABLES, input)
}

/** Pre-investigator request ceiling; `null` for unlimited / unknown budgets (`resolvePrepassRequestCeilingWith`). */
export function resolvePrepassRequestCeiling(input: PrepassRequestCeilingInput): ResolvedPrepassRequestCeiling | null {
  return resolvePrepassRequestCeilingWith(WORKLOAD_TABLES, input)
}

/** Compose a stage's `shouldStop` with the pre-investigator run-share ceiling (`withPrepassRequestCeilingWith`). */
export function withPrepassRequestCeiling(input: PrepassRequestStopInput): { readonly shouldStop?: () => string | null } {
  return withPrepassRequestCeilingWith(WORKLOAD_TABLES, input)
}

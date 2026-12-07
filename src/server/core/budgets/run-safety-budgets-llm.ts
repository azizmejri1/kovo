/**
 * LLM runtime budgets (C22 W0-D, split from `run-safety-budgets.ts`).
 *
 * One authoritative home for the finite physical OOM ceilings and operational tuning resolvers of the LLM loop:
 * working-set compaction thresholds, prompt-prefix char budget, per-tool-result byte cap, and the sandbox REPL /
 * bash pool size, and the host-compute thread lane width. Every env override is parsed as a positive integer (malformed / `0` / negative => default) and
 * clamped strictly into `[min, hardMax]`; token budgets additionally never reach `effectiveWindow - maxOutput`.
 * Env key names are owned by `core/config/schema.ts` (`LLM_RUNTIME_ENV_KEYS`, all `kind: 'operational'`).
 */
import { LLM_RUNTIME_ENV_KEYS } from '../config/schema.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'
import { parseBoundedBudgetEnv } from './run-safety-budgets-bounds.ts'

type BudgetEnv = Readonly<Record<string, string | undefined>>

/** Conservative chars-per-token estimate used to convert token windows into char / byte budgets. */
const LLM_CHARS_PER_TOKEN = 4

export const LLM_CONTEXT_COMPACT_BOUNDS = Object.freeze({
  minTokens: 8_000,
  hardMaxTokens: 600_000,
  defaultRatio: 0.65,
  targetRatio: 0.5,
  envKey: LLM_RUNTIME_ENV_KEYS.compactTokens,
} as const)

export const PROMPT_PREFIX_BUDGET_BOUNDS = Object.freeze({
  minChars: 8_000,
  hardMaxChars: 96_000,
  defaultShareRatio: 0.1,
  envKey: LLM_RUNTIME_ENV_KEYS.promptMaxChars,
} as const)

export const TOOL_OUTPUT_BUDGET_BOUNDS = Object.freeze({
  minBytes: 16 * 1024,
  hardMaxBytes: 96 * 1024,
  defaultShareRatio: 0.05,
  envKey: LLM_RUNTIME_ENV_KEYS.toolOutputMaxBytes,
} as const)

export const SANDBOX_REPL_POOL_BOUNDS = Object.freeze({
  defaultMax: 32,
  hardMax: 32,
  envKey: LLM_RUNTIME_ENV_KEYS.sandboxReplConcurrency,
} as const)

export interface CompactionTokenBudget {
  /** `effectiveWindow - maxOutput`: the hard input ceiling. */
  readonly inputBudget: number
  /** Working-set size that triggers a compaction fold (`< inputBudget`). */
  readonly compactTrigger: number
  /** Size a fold compacts down to (`< compactTrigger`). */
  readonly compactTarget: number
  /** `'env'` when an operator override was applied (after clamping). */
  readonly source: 'default' | 'env'
}

const clampInt = (value: number, lo: number, hi: number): number =>
  Math.max(lo, Math.min(hi, Math.floor(value)))

function requireWindow(effectiveWindow: number, label: string): number {
  if (!Number.isFinite(effectiveWindow) || effectiveWindow < 1) {
    throw new RangeError(
      `${label}: effectiveWindow must be a finite positive token count (got ${String(effectiveWindow)})`,
    )
  }
  return Math.floor(effectiveWindow)
}

/**
 * Resolve the compaction thresholds for one model window. Fails fast (RangeError) when the window cannot hold
 * `minTokens` of input after reserving `maxOutput` — a misconfigured profile, never a silent micro-budget.
 */
export function resolveCompactionTokens(
  effectiveWindow: number,
  maxOutput: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): CompactionTokenBudget {
  const window = requireWindow(effectiveWindow, 'resolveCompactionTokens')
  const output = Number.isFinite(maxOutput) && maxOutput > 0 ? Math.floor(maxOutput) : 0
  const { minTokens, hardMaxTokens, defaultRatio, targetRatio, envKey } = LLM_CONTEXT_COMPACT_BOUNDS
  const inputBudget = window - output
  if (inputBudget <= minTokens + 1) {
    throw new RangeError(
      `resolveCompactionTokens: window ${window} - maxOutput ${output} leaves ${inputBudget} input tokens (need > ${minTokens + 1})`,
    )
  }
  const hi = Math.min(hardMaxTokens, inputBudget - 1)
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  const compactTrigger = clampInt(fromEnv ?? inputBudget * defaultRatio, minTokens, hi)
  const compactTarget = clampInt(
    compactTrigger * (targetRatio / defaultRatio),
    1,
    compactTrigger - 1,
  )
  return Object.freeze({
    inputBudget,
    compactTrigger,
    compactTarget,
    source: fromEnv === undefined ? 'default' : 'env',
  })
}

/** Char budget for the static prompt prefix (system rules + skills + digests). */
export function resolvePromptPrefixChars(
  effectiveWindow: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): number {
  const window = requireWindow(effectiveWindow, 'resolvePromptPrefixChars')
  const { minChars, hardMaxChars, defaultShareRatio, envKey } = PROMPT_PREFIX_BUDGET_BOUNDS
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  const hi = Math.max(minChars, Math.min(hardMaxChars, window * LLM_CHARS_PER_TOKEN))
  return clampInt(fromEnv ?? window * LLM_CHARS_PER_TOKEN * defaultShareRatio, minChars, hi)
}

/** Byte cap for one recorded tool result fed back into the working set. */
export function resolveToolOutputMaxBytes(
  effectiveWindow: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): number {
  const window = requireWindow(effectiveWindow, 'resolveToolOutputMaxBytes')
  const { minBytes, hardMaxBytes, defaultShareRatio, envKey } = TOOL_OUTPUT_BUDGET_BOUNDS
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  const hi = Math.max(minBytes, Math.min(hardMaxBytes, window * LLM_CHARS_PER_TOKEN))
  return clampInt(fromEnv ?? window * LLM_CHARS_PER_TOKEN * defaultShareRatio, minBytes, hi)
}

/** Sandbox REPL / `repo_bash` pool size: one slot per worker up to `defaultMax`; env clamps to `[1, hardMax]`. */
export function resolveSandboxReplPoolSize(
  workerConcurrency: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): number {
  const { defaultMax, hardMax, envKey } = SANDBOX_REPL_POOL_BOUNDS
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  if (fromEnv !== undefined) return clampInt(fromEnv, 1, hardMax)
  const workers =
    Number.isFinite(workerConcurrency) && workerConcurrency >= 1 ? workerConcurrency : 1
  return clampInt(workers, 1, defaultMax)
}

/**
 * C26 W0: host-compute `worker_threads` lane (repo search + post-ProgramGraph scanners). One isolate per host core,
 * capped at `defaultCap` so a wide swarm never oversubscribes the host; the env override clamps to `[1, hardMax]`.
 */
export const HOST_COMPUTE_POOL_CONCURRENCY_CAP = Object.freeze({
  defaultCap: 8,
  hardMax: 32,
  envKey: LLM_RUNTIME_ENV_KEYS.hostComputeConcurrency,
} as const)

/** Resolved host-compute lane width plus structured clamp telemetry (`clamped` when cores exceed the cap). */
export interface HostComputePoolConcurrency {
  readonly maxConcurrency: number
  readonly cores: number
  readonly cap: number
  readonly source: 'default' | 'env'
  readonly clamped: boolean
}

/** Host-compute lane width: `min(cores, cap)` where `cap` is the env override (clamped) or `defaultCap`. Pure. */
export function resolveHostComputePoolConcurrency(
  cores: number,
  env: BudgetEnv = defaultRuntimeEnv().env,
): HostComputePoolConcurrency {
  const { defaultCap, hardMax, envKey } = HOST_COMPUTE_POOL_CONCURRENCY_CAP
  const fromEnv = parseBoundedBudgetEnv(envKey, env)
  const cap = fromEnv !== undefined ? clampInt(fromEnv, 1, hardMax) : defaultCap
  const hostCores = Number.isFinite(cores) && cores >= 1 ? Math.floor(cores) : 1
  return {
    maxConcurrency: clampInt(hostCores, 1, cap),
    cores: hostCores,
    cap,
    source: fromEnv !== undefined ? 'env' : 'default',
    clamped: hostCores > cap,
  }
}

// C18: live per-turn LLM provider timeout budget (production producer of `ExecutionOptions.turnTimeouts`).
/**
 * Finite bounds on an operator `KOVO_LLM_TURN_TIMEOUT_MS` total per-turn ceiling (read via `readEngineRunConfig`). The
 * floor keeps a typo from starving every turn; the cap keeps one silent provider from holding a run for >10 min.
 */
export const LLM_TURN_TIMEOUT_BOUNDS = {
  minTotalTimeoutMs: 1_000,
  maxTotalTimeoutMs: 600_000,
} as const

/** Per-turn provider timeout overrides (structurally `V9TurnTimeoutOverrides`; absent fields keep the per-candidate policy). */
export interface LlmTurnTimeoutBudgets {
  readonly firstEventTimeoutMs?: number
  readonly idleTimeoutMs?: number
  readonly totalTimeoutMs?: number
}

/**
 * Authoritative production `turnTimeouts` for `new Execution(...)`: the operator total-turn ceiling clamped to
 * `LLM_TURN_TIMEOUT_BOUNDS`, else `{}` so `resolveV9TurnTimeouts` keeps the per-candidate provider policy (including
 * the fast failover switch windows, which explicit overrides would otherwise pin).
 */
export function resolveLlmTurnTimeoutBudgets(config: {
  readonly llmTurnTimeoutMs: number | undefined
}): LlmTurnTimeoutBudgets {
  const raw = config.llmTurnTimeoutMs
  if (raw === undefined || !Number.isFinite(raw) || raw <= 0) return {}
  const { minTotalTimeoutMs, maxTotalTimeoutMs } = LLM_TURN_TIMEOUT_BOUNDS
  return {
    totalTimeoutMs: Math.min(maxTotalTimeoutMs, Math.max(minTotalTimeoutMs, Math.floor(raw))),
  }
}

/**
 * C26 W0: client-side AIMD in-flight governor per LLM profile (`runtime/llm/llm-concurrency-governor.ts`). The limit
 * starts at `initialLimit`, shrinks multiplicatively (`floor(limit * decreaseFactor)`, never below `minLimit`) on a
 * provider `429` / proactive burst cooldown (at most once per `decreaseCooldownMs`, so one burst of concurrent 429s
 * counts once), and grows by `+1` after `increaseAfterCleanResponses` consecutive clean responses up to `maxLimit`.
 * `permitMaxHoldMs` (2x the per-turn provider ceiling) reclaims a permit whose stream was abandoned unreleased; every
 * reclaim is counted on the governor snapshot (`reclaimed`), never silent.
 */
export const LLM_CONCURRENCY_GOVERNOR_BOUNDS = Object.freeze({
  initialLimit: 40,
  minLimit: 4,
  maxLimit: 64,
  decreaseFactor: 0.6,
  increaseAfterCleanResponses: 20,
  decreaseCooldownMs: 1_000,
  permitMaxHoldMs: 2 * LLM_TURN_TIMEOUT_BOUNDS.maxTotalTimeoutMs,
} as const)

/**
 * C27 W0B: Code Auditor `reasoning` pool ceilings (`buildV9LiveSeam` -> `ReasoningPoolGovernor`). Only Code Auditor
 * shards ever route to a distinct reasoning profile (hunters stay 100% on the tactical / Flash pool). A shard past its
 * `resolveCodeAuditorReasoningShardTurnCap` reasoning turns, or a run whose reasoning-turn spend (an upper bound: all
 * run spend observed while any reasoning turn was in flight) reaches `CODE_AUDITOR_REASONING_USD_FRACTION` of the run
 * USD budget, demotes to the tactical pool. Never silent: each demotion (per shard + reason) emits
 * `swarm.code_auditor.reasoning_pool_truncated` (with the shard's cap resolution).
 */
export const CODE_AUDITOR_REASONING_USD_FRACTION = 0.2

/**
 * Workload-scaled per-shard reasoning turn cap: `max(defaultTurns, ceil(shardOps / opsPerTurn))` turns for a
 * `standardRunMs` (15m) run, scaled linearly by the run window and clamped to `[min, max]` (finite runaway ceiling).
 * An unknown shard size / run window resolves `defaultTurns` (24).
 */
export const CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET = Object.freeze({
  min: 12,
  defaultTurns: 24,
  max: 60, // kovo-cap: physical:CODE_AUDITOR_REASONING_SHARD_TURN_CEILING (clamps report reasoning_pool_truncated)
  opsPerTurn: 10,
  standardRunMs: 15 * 60_000,
})

export interface CodeAuditorReasoningShardTurnCap {
  readonly cap: number
  /** Unclamped shard-size x run-window scaled turns. */
  readonly scaled: number
  readonly clampedBy: 'min' | 'max' | null
}

const positiveFinite = (n: number | undefined): number =>
  n !== undefined && Number.isFinite(n) && n > 0 ? n : 0

/** Workload-scaled Code Auditor reasoning turns per shard (see `CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET`). Pure. */
export function resolveCodeAuditorReasoningShardTurnCap(
  input: { readonly shardOps?: number; readonly runDurationMs?: number } = {},
): CodeAuditorReasoningShardTurnCap {
  const b = CODE_AUDITOR_REASONING_SHARD_TURN_BUDGET
  const ops = positiveFinite(input.shardOps)
  const opsTurns = Math.max(b.defaultTurns, Math.ceil(ops / b.opsPerTurn))
  const durationMs = positiveFinite(input.runDurationMs)
  const scaled = Math.round(opsTurns * (durationMs > 0 ? durationMs / b.standardRunMs : 1))
  const cap = Math.min(b.max, Math.max(b.min, scaled))
  return { cap, scaled, clampedBy: scaled < b.min ? 'min' : scaled > b.max ? 'max' : null }
}

/**
 * C29 W0: Code Auditor tactical (Flash) pool USD share. The auditor's Flash-pool missions stop admitting new turns once
 * their observed spend reaches `CODE_AUDITOR_FLASH_USD_FRACTION` of the run USD budget, so hunters always keep the
 * remaining share. An unbudgeted run (no finite positive USD budget) resolves `Infinity`: the global run budget and
 * wall clock govern alone.
 */
export const CODE_AUDITOR_FLASH_USD_FRACTION = 0.4

export interface CodeAuditorUsdCeiling {
  readonly ceilingUsd: number
  readonly fraction: number
  readonly source: 'run_budget' | 'unbudgeted'
}

/** Code Auditor Flash-pool USD ceiling scaled to the run budget (see `CODE_AUDITOR_FLASH_USD_FRACTION`). Pure. */
export function resolveCodeAuditorUsdCeiling(
  runBudgetUsd: number | undefined,
): CodeAuditorUsdCeiling {
  const fraction = CODE_AUDITOR_FLASH_USD_FRACTION
  const budget = positiveFinite(runBudgetUsd)
  if (budget <= 0) return { ceilingUsd: Number.POSITIVE_INFINITY, fraction, source: 'unbudgeted' }
  return { ceilingUsd: budget * fraction, fraction, source: 'run_budget' }
}

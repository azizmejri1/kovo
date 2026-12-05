import {
  CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW,
  DEFAULT_PROVIDER,
  defaultContextWindowForModel,
  isFlashFamilyModelId,
  MIN_EXPLICIT_CONTEXT_WINDOW,
} from '../domain.ts'
import type { RoleAffinity, ThinkingLevel } from '../domain.ts'
import type {
  CallRecorder,
  ProviderConfig,
  ProviderOptions,
  TelemetryCallback,
  UsageCallback,
} from './runtime/llm/provider.ts'
import type { SecretSource } from './runtime/llm/provider-stream.ts'

/** Default no-token watchdog window for fast/non-reasoning profiles (ms). */
export const DEFAULT_NO_TOKEN_WATCHDOG_MS = 28_000
/** Medium-thinking profile no-token watchdog window before first/next SSE frame (ms). */
export const MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS = 45_000
/** High-thinking / reasoning-model no-token watchdog window (ms). */
export const REASONING_NO_TOKEN_WATCHDOG_MS = 60_000
/** Fast first-byte switch window for a v9 turn attempt that still has a fallback profile queued (ms). */
export const FAILOVER_FIRST_EVENT_SWITCH_MS = 15_000
/** Fast first-byte switch window for a large one-shot planner attempt with a fallback queued (ms). */
export const FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS = 20_000
/** Per-chunk idle switch window for a v9 turn attempt with a fallback queued; the last candidate keeps the full window (ms). */
export const FAILOVER_IDLE_SWITCH_MS = 25_000

export { CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW, MIN_EXPLICIT_CONTEXT_WINDOW }
/** Largest explicit context window accepted for a profile (tokens). */
// kovo-cap: physical:CONTEXT_WINDOW_TOKENS
export const MAX_EXPLICIT_CONTEXT_WINDOW = 2_000_000
/** Assumed worst-case uncached prefill throughput used to extend first-event timeouts (tokens / second). */
export const PREFILL_TOKENS_PER_SECOND = 2_500
/** Upper bound on a prefill-extended first-event timeout (ms). */
export const MAX_PREFILL_FIRST_EVENT_TIMEOUT_MS = 240_000

/**
 * Conservatively high fallback pricing (USD per 1M tokens) applied whenever a non-default
 * (non-Flash) model profile omits explicit pricing. Prevents silent Flash price defaults from
 * under-counting spend against the hard USD cap, and NEVER disables the USD cap.
 */
export const CONSERVATIVE_FALLBACK_PRICING = {
  inputCostPerMtok: 15.0,
  cachedInputCostPerMtok: 3.75,
  outputCostPerMtok: 60.0,
} as const

export type ProviderTimeoutTier = 'fast' | 'medium' | 'reasoning'

export type ProviderCallPurpose =
  | 'worker'
  | 'semantic-audit'
  | 'dedupe-judge'
  | 'approval-safety-judge'
  | 'patch-author'
  | 'patch-reviewer'
  | 'connection'

export type PricingSource = 'explicit' | 'default_flash' | 'flash_family_zero_rate' | 'conservative_fallback'

export interface ProfilePricingInput {
  model?: string
  inputCostPerMtok?: number | null
  cachedInputCostPerMtok?: number | null
  outputCostPerMtok?: number | null
  /** Optional explicit prompt-cache write rate; defaults to `CACHE_WRITE_INPUT_RATE_MULTIPLIER x` input rate. */
  cacheWriteCostPerMtok?: number | null
}

export interface ProfilePricingResolution {
  inputCostPerMtok: number
  cachedInputCostPerMtok: number
  outputCostPerMtok: number
  source: PricingSource
}

/** Anthropic-style 5-minute ephemeral cache writes bill at 1.25x the base input rate. */
export const CACHE_WRITE_INPUT_RATE_MULTIPLIER = 1.25

/** Per-Mtok prompt-cache write rate: explicit `cacheWriteCostPerMtok` when valid, else 1.25x the resolved input rate. */
export function resolveCacheWriteCostPerMtok(
  profile: object | undefined,
  pricing: Pick<ProfilePricingResolution, 'inputCostPerMtok'>,
): number {
  const explicit = (profile as Pick<ProfilePricingInput, 'cacheWriteCostPerMtok'> | undefined)?.cacheWriteCostPerMtok
  if (isValidNonNegativeRate(explicit)) return explicit
  return pricing.inputCostPerMtok * CACHE_WRITE_INPUT_RATE_MULTIPLIER
}

export type CacheStrategy = 'implicit_prefix' | 'anthropic_ephemeral' | 'openrouter_anthropic' | 'disabled'

export interface CacheStrategyInput {
  endpoint?: string
  protocol?: 'responses' | 'messages' | 'chat-completions'
  model?: string
}

/** Derived per-candidate context budget; every field scales with the effective (pool-minimum) window. */
export interface ContextBudget {
  /** `min(profile window, pool-minimum window)` so failover never overflows the smallest candidate. */
  effectiveContextWindow: number
  maxOutputTokens: number
  /** Prompt tokens available once output + safety margin are reserved. */
  inputBudget: number
  /** Fold / compact the transcript once prompt tokens reach this level. */
  compactAtTokens: number
  /** Compaction target after a fold. */
  compactToTokens: number
  /** Frozen system/tool prefix ceiling (chars); identical across a pool when `poolMinContextWindow` is passed. */
  prefixBudgetChars: number
  /** Per-tool-result inline ceiling (bytes) before spilling. */
  toolResultMaxBytes: number
}

export interface RuntimePolicyProfileInput extends ProfilePricingInput, CacheStrategyInput {
  id?: string
  contextWindow?: number
  maxTokens?: number
  thinkingLevel?: ThinkingLevel
  roleAffinity?: RoleAffinity
}

export interface ResolveRuntimePolicyOptions {
  role?: RoleAffinity
  purpose?: ProviderCallPurpose
  thinkingLevel?: ThinkingLevel
  env?: NodeJS.ProcessEnv
  /** Smallest context window across the failover pool; keeps the frozen prefix byte-identical across candidates. */
  poolMinContextWindow?: number
}

export interface ProviderRuntimePolicy {
  profileId?: string
  model: string
  contextWindow: number
  maxTokens: number
  thinkingLevel: ThinkingLevel
  roleAffinity: RoleAffinity
  reasoningCapable: boolean
  timeoutTier: ProviderTimeoutTier
  noTokenWatchdogMs: number
  firstEventTimeoutMs: number
  idleTimeoutMs: number
  totalTimeoutMs: number
  slowTurnThresholdMs: number
  contextBudget: ContextBudget
  cacheStrategy: CacheStrategy
  pricing: ProfilePricingResolution
}

export interface ProviderOptionsForInput {
  runId?: string
  profile?: RuntimePolicyProfileInput
  signal?: AbortSignal
  secrets?: SecretSource
  onUsage?: UsageCallback
  onTelemetry?: TelemetryCallback
  onStreamActivity?: () => void
  onProfileSuccess?: (profileId: string) => void
  onProfileFailure?: (profileId: string, err: string, hard: boolean) => void
  onCandidatePolicy?: (policy: ProviderRuntimePolicy, candidate: ProviderConfig) => void
  beforeCall?: () => void
  record?: CallRecorder
  fetch?: typeof fetch
  resolveHost?: (hostname: string) => Promise<string[]>
  maxCalls?: number
  maxTransportRetries?: number
  transportRetryBaseMs?: number
  maxRequestBytes?: number
  responseLimit?: number
  thinkingLevel?: ThinkingLevel
  firstEventTimeoutMs?: number
  idleTimeoutMs?: number
  totalTimeoutMs?: number
  env?: NodeJS.ProcessEnv
}

const DEFAULT_FLASH_MODEL_NORMALIZED = DEFAULT_PROVIDER.model.trim().toLowerCase()

function isValidNonNegativeRate(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
}

/**
 * Returns true iff `model` matches the built-in default Flash model identifier.
 * Only the default Flash model may inherit `DEFAULT_PROVIDER` Flash pricing when prices are omitted.
 */
export function isDefaultFlashModel(model: string | undefined | null): boolean {
  if (typeof model !== 'string') return false
  return model.trim().toLowerCase() === DEFAULT_FLASH_MODEL_NORMALIZED
}

/** DeepSeek V4.1 Flash under any provider alias (single source: `isFlashFamilyModelId` in `domain.ts`). */
export function isFlashFamilyModel(model: string | undefined | null): boolean {
  return isFlashFamilyModelId(model)
}

/**
 * Resolve effective per-million-token pricing for a profile without EVER returning null or
 * silently falling back to cheap Flash rates on non-Flash models:
 *  - Explicit finite non-negative `inputCostPerMtok` & `outputCostPerMtok` are honored
 *    (if `cachedInputCostPerMtok` is omitted on a non-Flash model, it defaults conservatively
 *    to `inputCostPerMtok`, never Flash's $0.003).
 *  - Omitted rates on the default Flash model use `DEFAULT_PROVIDER` Flash rates.
 *  - Omitted/invalid/null rates on any non-default model fall back to `CONSERVATIVE_FALLBACK_PRICING`.
 */
export function resolveProfilePricing(profile?: ProfilePricingInput): ProfilePricingResolution {
  const hasExplicitInput = isValidNonNegativeRate(profile?.inputCostPerMtok)
  const hasExplicitOutput = isValidNonNegativeRate(profile?.outputCostPerMtok)
  const hasExplicitCached = isValidNonNegativeRate(profile?.cachedInputCostPerMtok)
  const defaultFlash = isDefaultFlashModel(profile?.model)

  if (hasExplicitInput && hasExplicitOutput) {
    const inputRate = profile!.inputCostPerMtok!
    const outputRate = profile!.outputCostPerMtok!
    const cachedRate = hasExplicitCached
      ? profile!.cachedInputCostPerMtok!
      : (defaultFlash ? DEFAULT_PROVIDER.cachedInputCostPerMtok : inputRate)
    return {
      inputCostPerMtok: inputRate,
      cachedInputCostPerMtok: cachedRate,
      outputCostPerMtok: outputRate,
      source: 'explicit',
    }
  }

  if (defaultFlash) {
    return {
      inputCostPerMtok: hasExplicitInput ? profile!.inputCostPerMtok! : DEFAULT_PROVIDER.inputCostPerMtok,
      cachedInputCostPerMtok: hasExplicitCached ? profile!.cachedInputCostPerMtok! : DEFAULT_PROVIDER.cachedInputCostPerMtok,
      outputCostPerMtok: hasExplicitOutput ? profile!.outputCostPerMtok! : DEFAULT_PROVIDER.outputCostPerMtok,
      source: 'default_flash',
    }
  }

  const inputRate = hasExplicitInput ? profile!.inputCostPerMtok! : CONSERVATIVE_FALLBACK_PRICING.inputCostPerMtok
  const outputRate = hasExplicitOutput ? profile!.outputCostPerMtok! : CONSERVATIVE_FALLBACK_PRICING.outputCostPerMtok
  const cachedRate = hasExplicitCached
    ? profile!.cachedInputCostPerMtok!
    : Math.min(inputRate, CONSERVATIVE_FALLBACK_PRICING.cachedInputCostPerMtok)

  return {
    inputCostPerMtok: inputRate,
    cachedInputCostPerMtok: cachedRate,
    outputCostPerMtok: outputRate,
    source: 'conservative_fallback',
  }
}

/**
 * USD-accounting pricing (run spend, `SpendController`, token telemetry): `resolveProfilePricing`, except that an
 * all-zero row (`input = output = 0`) on a recognized DeepSeek V4.1 Flash alias (flat-rate or unpriced custom-endpoint
 * profiles) is billed at the published Flash token rates, so billed tokens never record `$0`
 * spend and USD budgets stay enforceable. The stored / displayed profile rates are left untouched.
 */
export function resolveBillingPricing(profile?: ProfilePricingInput): ProfilePricingResolution {
  const resolved = resolveProfilePricing(profile)
  if (resolved.inputCostPerMtok !== 0 || resolved.outputCostPerMtok !== 0 || !isFlashFamilyModel(profile?.model)) return resolved
  return {
    inputCostPerMtok: DEFAULT_PROVIDER.inputCostPerMtok,
    cachedInputCostPerMtok: DEFAULT_PROVIDER.cachedInputCostPerMtok,
    outputCostPerMtok: DEFAULT_PROVIDER.outputCostPerMtok,
    source: 'flash_family_zero_rate',
  }
}

function isPositiveFinite(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0
}

function clampExplicitContextWindow(value: number): number {
  return Math.max(MIN_EXPLICIT_CONTEXT_WINDOW, Math.min(MAX_EXPLICIT_CONTEXT_WINDOW, Math.floor(value)))
}

/**
 * Context window for a profile: an explicit `contextWindow` is honored (clamped to `[8_192, 2_000_000]`); when omitted,
 * only the known 1M Flash family inherits `DEFAULT_PROVIDER.contextWindow` and every other (unknown / custom / local)
 * model gets the conservative `32_768` floor instead of silently assuming 1M tokens.
 */
export function resolveProfileContextWindow(profile?: { model?: string; contextWindow?: number | null }): number {
  if (isPositiveFinite(profile?.contextWindow)) return clampExplicitContextWindow(profile.contextWindow)
  return defaultContextWindowForModel(profile?.model)
}

/**
 * Context-window counterpart of `normalizeModelProfilePricingInput`: an omitted `contextWindow` on a same-model update
 * keeps the stored window; otherwise the schema applies `defaultContextWindowForModel` (1M only for the known Flash
 * family, a conservative 32K for unknown / custom / local models).
 */
export function preserveExistingContextWindow<T extends { model?: unknown; contextWindow?: number | null }>(
  input: T,
  existing?: { readonly model: string; readonly contextWindow: number },
): T {
  if (typeof input.contextWindow === 'number' || !existing) return input
  const model = typeof input.model === 'string' ? input.model.trim().toLowerCase() : ''
  if (existing.model.trim().toLowerCase() !== model) return input
  return { ...input, contextWindow: existing.contextWindow }
}

/** Smallest resolved context window across a failover pool (`undefined` for an empty pool). */
export function resolvePoolMinContextWindow(
  profiles: readonly { model?: string; contextWindow?: number | null }[],
): number | undefined {
  let min: number | undefined
  for (const profile of profiles) {
    const window = resolveProfileContextWindow(profile)
    if (min === undefined || window < min) min = window
  }
  return min
}

/** Context-overflow recovery: halve the working window, never below `MIN_EXPLICIT_CONTEXT_WINDOW`. */
export function overflowHalveWindow(currentWindow: number): number {
  const current = isPositiveFinite(currentWindow) ? Math.floor(currentWindow) : CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW
  return Math.max(MIN_EXPLICIT_CONTEXT_WINDOW, Math.floor(current / 2))
}

/** Derive every context-scaled budget from one effective window (the pool minimum when supplied). */
export function resolveContextBudget(contextWindow: number, maxTokens: number, poolMinContextWindow?: number): ContextBudget {
  const own = clampExplicitContextWindow(isPositiveFinite(contextWindow) ? contextWindow : CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW)
  const effectiveContextWindow = isPositiveFinite(poolMinContextWindow)
    ? Math.min(own, clampExplicitContextWindow(poolMinContextWindow))
    : own
  const maxOutputTokens = Math.max(512, Math.min(clampMaxTokens(maxTokens), Math.floor(effectiveContextWindow * 0.25)))
  const safetyMargin = Math.max(512, Math.floor(effectiveContextWindow * 0.02))
  const inputBudget = Math.max(1_024, effectiveContextWindow - maxOutputTokens - safetyMargin)
  const compactAtTokens = Math.floor(inputBudget * 0.8)
  const compactToTokens = Math.floor(inputBudget * 0.5)
  // ~4 chars per token; the frozen prefix may use at most 15% of the input budget (capped at 240K chars).
  const prefixBudgetChars = Math.min(240_000, Math.floor(inputBudget * 0.15) * 4)
  // A single tool result may use at most 5% of the input budget inline (clamped to [4 KiB, 64 KiB]).
  const toolResultMaxBytes = Math.max(4_096, Math.min(65_536, Math.floor(inputBudget * 0.05) * 4))
  return {
    effectiveContextWindow,
    maxOutputTokens,
    inputBudget,
    compactAtTokens,
    compactToTokens,
    prefixBudgetChars,
    toolResultMaxBytes,
  }
}

/** True for loopback endpoints (`127.0.0.1`, `localhost`, `*.localhost`, `::1`) served by local OpenAI-compatible stacks. */
export function isLoopbackEndpoint(endpoint: string | undefined): boolean {
  if (typeof endpoint !== 'string' || !endpoint) return false
  let host: string
  try {
    host = new URL(endpoint).hostname.toLowerCase().replace(/^\[|\]$/g, '')
  } catch {
    return false
  }
  return host === 'localhost' || host.endsWith('.localhost') || host === '::1' || /^127(?:\.\d{1,3}){3}$/.test(host)
}

function endpointHost(endpoint: string | undefined): string {
  if (typeof endpoint !== 'string') return ''
  try {
    return new URL(endpoint).hostname.toLowerCase()
  } catch {
    return ''
  }
}

export function isOpenRouterEndpoint(endpoint: string | undefined): boolean {
  const host = endpointHost(endpoint)
  if (host) return host === 'openrouter.ai' || host.endsWith('.openrouter.ai')
  return typeof endpoint === 'string' && endpoint.toLowerCase().includes('openrouter.ai')
}

/**
 * Prompt-cache strategy from endpoint + protocol + routed vendor namespace (never a model-name regex):
 *  - loopback servers: `disabled` (strict vLLM / Ollama / llama.cpp reject cache keys / affinity headers);
 *  - Anthropic Messages: `anthropic_ephemeral` (explicit `cache_control` breakpoints);
 *  - OpenRouter `anthropic/*` / `google/*`: `openrouter_anthropic` (explicit breakpoints passed through);
 *  - everything else: `implicit_prefix` (automatic prefix caching keyed by `prompt_cache_key`).
 */
export function resolveCacheStrategy(input: CacheStrategyInput): CacheStrategy {
  if (isLoopbackEndpoint(input.endpoint)) return 'disabled'
  if (input.protocol === 'messages') return 'anthropic_ephemeral'
  const vendor = (input.model ?? '').trim().toLowerCase().split('/')[0]
  if (isOpenRouterEndpoint(input.endpoint) && (vendor === 'anthropic' || vendor === 'google')) {
    return 'openrouter_anthropic'
  }
  return 'implicit_prefix'
}

function clampMaxTokens(value?: number): number {
  const raw = typeof value === 'number' && Number.isFinite(value) && value > 0
    ? value
    : DEFAULT_PROVIDER.maxTokens
  return Math.max(512, Math.min(393_216, Math.floor(raw)))
}

function resolveTierTimeouts(
  tier: ProviderTimeoutTier,
  purpose: ProviderCallPurpose,
): { firstEventTimeoutMs: number; idleTimeoutMs: number; totalTimeoutMs: number; slowTurnThresholdMs: number } {
  const tierFloor = tier === 'reasoning'
    ? { firstEvent: REASONING_NO_TOKEN_WATCHDOG_MS, idle: 90_000, total: 240_000, slowTurn: 45_000 }
    : tier === 'medium'
      ? { firstEvent: MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS, idle: 60_000, total: 180_000, slowTurn: 30_000 }
      : { firstEvent: 30_000, idle: 30_000, total: 60_000, slowTurn: 20_000 }

  switch (purpose) {
    case 'worker':
      return {
        firstEventTimeoutMs: Math.max(120_000, tierFloor.firstEvent),
        idleTimeoutMs: Math.max(180_000, tierFloor.idle),
        totalTimeoutMs: 600_000,
        slowTurnThresholdMs: tierFloor.slowTurn,
      }
    case 'semantic-audit':
      // Reasoning affinity must never be capped below the reasoning tier (60s).
      return {
        firstEventTimeoutMs: Math.max(REASONING_NO_TOKEN_WATCHDOG_MS, tierFloor.firstEvent),
        idleTimeoutMs: Math.max(REASONING_NO_TOKEN_WATCHDOG_MS, tierFloor.idle),
        totalTimeoutMs: Math.max(180_000, tierFloor.total),
        slowTurnThresholdMs: tierFloor.slowTurn,
      }
    case 'patch-author':
    case 'patch-reviewer':
      return {
        firstEventTimeoutMs: Math.max(REASONING_NO_TOKEN_WATCHDOG_MS, tierFloor.firstEvent),
        idleTimeoutMs: Math.max(REASONING_NO_TOKEN_WATCHDOG_MS, tierFloor.idle),
        totalTimeoutMs: Math.max(120_000, tierFloor.total),
        slowTurnThresholdMs: tierFloor.slowTurn,
      }
    case 'dedupe-judge':
      return {
        firstEventTimeoutMs: tier === 'reasoning' ? tierFloor.firstEvent : 30_000,
        idleTimeoutMs: tier === 'reasoning' ? tierFloor.idle : 30_000,
        totalTimeoutMs: tier === 'reasoning' ? Math.max(90_000, tierFloor.total) : 45_000,
        slowTurnThresholdMs: tierFloor.slowTurn,
      }
    case 'approval-safety-judge':
      return {
        firstEventTimeoutMs: tier === 'reasoning' ? tierFloor.firstEvent : 20_000,
        idleTimeoutMs: tier === 'reasoning' ? tierFloor.idle : 20_000,
        totalTimeoutMs: tier === 'reasoning' ? Math.max(90_000, tierFloor.total) : 30_000,
        slowTurnThresholdMs: tierFloor.slowTurn,
      }
    case 'connection':
      return {
        firstEventTimeoutMs: 35_000,
        idleTimeoutMs: 35_000,
        totalTimeoutMs: 45_000,
        slowTurnThresholdMs: 20_000,
      }
  }
}

/**
 * Single authoritative `ProviderRuntimePolicy` resolver (R2-21).
 *
 * Computed strictly from the resolved profile's explicit fields (`contextWindow`, `maxTokens`,
 * `thinkingLevel`, `roleAffinity`, pricing fields) plus caller `role` / `purpose` — zero
 * model-name regexes. Recomputed per failover candidate inside `providerPool`.
 */
export function resolveProviderRuntimePolicy(
  profile?: RuntimePolicyProfileInput,
  opts: ResolveRuntimePolicyOptions = {},
): ProviderRuntimePolicy {
  const env = opts.env ?? process.env
  const purpose: ProviderCallPurpose = opts.purpose ?? 'worker'
  const contextWindow = resolveProfileContextWindow(profile)
  const maxTokens = clampMaxTokens(profile?.maxTokens)
  const roleAffinity: RoleAffinity = opts.role ?? profile?.roleAffinity ?? DEFAULT_PROVIDER.roleAffinity
  // Unset thinking stays `off` for every role (callers opt into reasoning explicitly).
  const thinkingLevel: ThinkingLevel = purpose === 'connection'
    ? 'off'
    : (opts.thinkingLevel ?? profile?.thinkingLevel ?? 'off')

  const reasoningCapable =
    purpose !== 'connection' &&
    (thinkingLevel === 'high' || roleAffinity === 'reasoning' || profile?.roleAffinity === 'reasoning')

  const timeoutTier: ProviderTimeoutTier = reasoningCapable
    ? 'reasoning'
    : thinkingLevel === 'medium'
      ? 'medium'
      : 'fast'

  const envNoTokenRaw = Number(env.KOVO_PROVIDER_NO_TOKEN_MS)
  const noTokenWatchdogMs = Number.isFinite(envNoTokenRaw) && envNoTokenRaw > 0
    ? Math.max(5_000, Math.min(180_000, Math.floor(envNoTokenRaw)))
    : timeoutTier === 'reasoning'
      ? REASONING_NO_TOKEN_WATCHDOG_MS
      : timeoutTier === 'medium'
        ? MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS
        : DEFAULT_NO_TOKEN_WATCHDOG_MS

  const timeouts = resolveTierTimeouts(timeoutTier, purpose)
  const contextBudget = resolveContextBudget(contextWindow, maxTokens, opts.poolMinContextWindow)
  const cacheStrategy = resolveCacheStrategy({ endpoint: profile?.endpoint, protocol: profile?.protocol, model: profile?.model })
  const pricing = resolveProfilePricing(profile)

  return {
    ...(profile?.id ? { profileId: profile.id } : {}),
    model: profile?.model ?? '',
    contextWindow,
    maxTokens,
    thinkingLevel,
    roleAffinity,
    reasoningCapable,
    timeoutTier,
    noTokenWatchdogMs,
    firstEventTimeoutMs: timeouts.firstEventTimeoutMs,
    idleTimeoutMs: timeouts.idleTimeoutMs,
    totalTimeoutMs: timeouts.totalTimeoutMs,
    slowTurnThresholdMs: timeouts.slowTurnThresholdMs,
    contextBudget,
    cacheStrategy,
    pricing,
  }
}

export interface TurnTimeoutInput {
  /** Prompt tokens the provider must prefill (i.e. NOT served from the prompt cache). */
  uncachedPromptTokens?: number
  /** True when a failover candidate is queued (fast-switch windows apply). */
  hasBackup?: boolean
}

export interface TurnTimeouts {
  firstEventTimeoutMs: number
  idleTimeoutMs: number
  totalTimeoutMs: number
  /** Extra first-event allowance granted for the uncached prefill (ms). */
  prefillAllowanceMs: number
}

/**
 * Prefill-aware per-turn timeouts. The first-event window grows linearly with uncached prompt tokens
 * (`PREFILL_TOKENS_PER_SECOND`) so a 150K-token cold prefill never false-stalls at the 15s/28s switch windows; the
 * extension is capped at `MAX_PREFILL_FIRST_EVENT_TIMEOUT_MS` and the total timeout always covers first-event + idle.
 */
export function resolveTurnTimeouts(policy: ProviderRuntimePolicy, input: TurnTimeoutInput = {}): TurnTimeouts {
  const uncached = isPositiveFinite(input.uncachedPromptTokens) ? Math.floor(input.uncachedPromptTokens) : 0
  const prefillAllowanceMs = Math.ceil((uncached / PREFILL_TOKENS_PER_SECOND) * 1_000)
  const baseFirstEvent = input.hasBackup
    ? Math.min(policy.firstEventTimeoutMs, FAILOVER_FIRST_EVENT_SWITCH_MS)
    : policy.firstEventTimeoutMs
  const firstEventTimeoutMs = Math.max(
    baseFirstEvent,
    Math.min(MAX_PREFILL_FIRST_EVENT_TIMEOUT_MS, baseFirstEvent + prefillAllowanceMs),
  )
  const idleTimeoutMs = input.hasBackup ? Math.min(policy.idleTimeoutMs, FAILOVER_IDLE_SWITCH_MS) : policy.idleTimeoutMs
  const totalTimeoutMs = Math.max(policy.totalTimeoutMs, firstEventTimeoutMs + idleTimeoutMs)
  return { firstEventTimeoutMs, idleTimeoutMs, totalTimeoutMs, prefillAllowanceMs }
}

function extractRunId(run: { id?: string } | string | null | undefined, fallback?: string): string | undefined {
  if (typeof run === 'string') {
    const trimmed = run.trim()
    if (trimmed) return trimmed
  } else if (run && typeof run === 'object' && typeof run.id === 'string') {
    const trimmed = run.id.trim()
    if (trimmed) return trimmed
  }
  if (typeof fallback === 'string') {
    const trimmed = fallback.trim()
    if (trimmed) return trimmed
  }
  return undefined
}

/**
 * Single authoritative `ProviderOptions` builder used by all auxiliary and connection call sites
 * (`approval-judge`, `semantic-audit`, `dedupe`, `patch-workflow`, `testProvider`).
 *
 * Derives policy timeouts from `resolveProviderRuntimePolicy`, injects `runId` and telemetry hooks,
 * and marks `runtimePolicyManaged: true` (when timeouts are not explicitly overridden) so
 * `providerPool` recomputes per-candidate timeouts, compaction reserve, and pricing on failover.
 */
export function providerOptionsFor(
  run: { id?: string } | string | null | undefined,
  role: RoleAffinity,
  purpose: ProviderCallPurpose,
  overrides: ProviderOptionsForInput = {},
): ProviderOptions {
  const policy = resolveProviderRuntimePolicy(overrides.profile, {
    role,
    purpose,
    thinkingLevel: overrides.thinkingLevel,
    env: overrides.env,
  })
  const runId = extractRunId(run, overrides.runId)
  const hasExplicitTimeouts =
    overrides.firstEventTimeoutMs !== undefined ||
    overrides.idleTimeoutMs !== undefined ||
    overrides.totalTimeoutMs !== undefined

  return {
    ...(overrides.signal ? { signal: overrides.signal } : {}),
    ...(overrides.record ? { record: overrides.record } : {}),
    ...(overrides.secrets ? { secrets: overrides.secrets } : {}),
    ...(overrides.maxCalls !== undefined ? { maxCalls: overrides.maxCalls } : {}),
    ...(overrides.maxTransportRetries !== undefined ? { maxTransportRetries: overrides.maxTransportRetries } : {}),
    ...(overrides.transportRetryBaseMs !== undefined ? { transportRetryBaseMs: overrides.transportRetryBaseMs } : {}),
    ...(overrides.maxRequestBytes !== undefined ? { maxRequestBytes: overrides.maxRequestBytes } : {}),
    ...(overrides.responseLimit !== undefined ? { responseLimit: overrides.responseLimit } : {}),
    ...(overrides.beforeCall ? { beforeCall: overrides.beforeCall } : {}),
    ...(overrides.onUsage ? { onUsage: overrides.onUsage } : {}),
    ...(overrides.onTelemetry ? { onTelemetry: overrides.onTelemetry } : {}),
    ...(overrides.onStreamActivity ? { onStreamActivity: overrides.onStreamActivity } : {}),
    ...(overrides.onProfileSuccess ? { onProfileSuccess: overrides.onProfileSuccess } : {}),
    ...(overrides.onProfileFailure ? { onProfileFailure: overrides.onProfileFailure } : {}),
    ...(overrides.onCandidatePolicy ? { onCandidatePolicy: overrides.onCandidatePolicy } : {}),
    ...(overrides.fetch ? { fetch: overrides.fetch } : {}),
    ...(overrides.resolveHost ? { resolveHost: overrides.resolveHost } : {}),
    ...(runId ? { runId } : {}),
    roleAffinity: role,
    purpose,
    ...(overrides.thinkingLevel !== undefined ? { thinkingLevel: overrides.thinkingLevel } : {}),
    firstEventTimeoutMs: overrides.firstEventTimeoutMs ?? policy.firstEventTimeoutMs,
    idleTimeoutMs: overrides.idleTimeoutMs ?? policy.idleTimeoutMs,
    totalTimeoutMs: overrides.totalTimeoutMs ?? policy.totalTimeoutMs,
    runtimePolicyManaged: !hasExplicitTimeouts,
  }
}

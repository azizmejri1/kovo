/**
 * LLM judge port (boundary -> runtime inversion).
 *
 * The Tier-3 Safety Judge (`boundary/transport/approval-judge.ts`) needs one tool-less completion
 * stream on the routed `fast` model pool plus typed provider-failure classification, but the
 * provider stack (`ModelPool`, runtime policy, `classifyProviderFailure`) lives in
 * `runtime/llm/provider.ts`. That module registers its adapter here at load time, so boundary code
 * reaches it without an upward import. The provider usage/failure contract types live here (single
 * definition) and `runtime/llm/provider.ts` re-exports them for its existing importers.
 *
 * With nothing registered the port fails closed, never open: `openFastStream` rejects with an
 * actionable diagnostic (the judge then fails safe to human approval as `judge_provider_unavailable`)
 * and `classifyFailure` reports `null` (no transient retry).
 */
import type { ProviderSettings } from '../../../domain.ts'
import type { NamedSecret } from '../../redact.ts'

export type UsageCostSource = 'provider_reported' | 'token_rates' | 'abort_delta_estimate'

export type UsageEvent = {
  inputTokens: number
  cachedInputTokens?: number
  outputTokens: number
  reasoningTokens?: number
  costUsd: number
  /** True when cost/tokens were estimated from streamed deltas on a mid-stream abort/stall/drop. */
  costEstimated?: boolean
  /** Provenance of `costUsd` (`provider_reported`, `token_rates`, or `abort_delta_estimate`). */
  costSource?: UsageCostSource
  profileId?: string
}

export type UsageCallback = (usage: UsageEvent) => void

export type ProviderFailureKind =
  | 'rate_limited'
  | 'quota'
  | 'auth'
  | 'server'
  | 'stall'
  | 'stream_drop'
  | 'context_overflow'

/** Typed provider failure surfaced to the judge (the runtime's `ProviderFailureError`, rethrown as-is). */
export interface LlmJudgeFailure extends Error {
  readonly kind: ProviderFailureKind
  readonly retryable: boolean
  readonly retryAfterMs?: number
}

/** Runtime-resolved model profile (the runtime's `ResolvedModelProfile`); boundary code only forwards it. */
export type LlmJudgeProfile = ProviderSettings & { readonly id: string }

/** Provider call purposes routed through this port (each must be a runtime `ProviderCallPurpose`). */
export type LlmJudgePurpose = 'approval-safety-judge'

export interface LlmJudgeStreamOptions {
  runId?: string
  signal?: AbortSignal
  secrets?: readonly NamedSecret[]
  onUsage?: UsageCallback
  /** Runtime provider-usage telemetry sink (method-declared so typed runtime sinks stay assignable); opaque to boundary code. */
  onTelemetry?(event: object): void
  fetch?: typeof fetch
}

export interface LlmJudgeStreamRequest {
  systemPrompt: string
  messages: Array<{ role: 'user'; content: string; timestamp: number }>
  tools: []
}

/** Structural view of a provider completion stream: text deltas plus the final assistant message. */
export interface LlmJudgeTextStream extends AsyncIterable<{
  readonly type: string
  readonly delta?: unknown
}> {
  result(): Promise<{
    readonly stopReason?: string
    readonly errorMessage?: string
    readonly content?: ReadonlyArray<{ readonly type: string; readonly text?: unknown }>
  }>
}

export interface LlmJudgePort {
  /**
   * Open one tool-less completion stream on the `fast`-role pool routed from `profiles` (single call,
   * no transport retries, thinking off). Rejects on misconfiguration (e.g. no enabled profiles).
   */
  openFastStream(
    profiles: readonly LlmJudgeProfile[],
    purpose: LlmJudgePurpose,
    request: LlmJudgeStreamRequest,
    options: LlmJudgeStreamOptions,
  ): Promise<LlmJudgeTextStream>
  /** Classify a thrown error / stream error message into a typed provider failure, or `null`. */
  classifyFailure(error: unknown, opts?: { emitted?: boolean }): LlmJudgeFailure | null
}

const UNREGISTERED_PORT: LlmJudgePort = Object.freeze({
  openFastStream: () =>
    Promise.reject(
      new Error(
        'LLM judge runtime adapter is not registered (runtime/llm/provider.ts was never loaded).',
      ),
    ),
  classifyFailure: () => null,
})

let port: LlmJudgePort = UNREGISTERED_PORT

/** Install the process-wide judge adapter; returns an idempotent unregister handle. */
export function registerLlmJudgePort(adapter: LlmJudgePort): () => void {
  port = adapter
  return () => {
    if (port === adapter) port = UNREGISTERED_PORT
  }
}

/** The registered judge adapter (fail-closed placeholder until `runtime/llm/provider.ts` loads). */
export function llmJudgePort(): LlmJudgePort {
  return port
}

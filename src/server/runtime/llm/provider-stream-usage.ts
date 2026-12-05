import type { ProviderSettings } from '../../../domain.ts'
import { fields } from './provider-stream-scrub.ts'

// ---------------------------------------------------------------------------
// Chat Completions SSE observers & session affinity headers
// ---------------------------------------------------------------------------

export function collectChatCompletionsDeltaChars(data: Record<string, unknown>): number {
  if (!Array.isArray(data.choices) || data.choices.length === 0) return 0
  const choice = fields(data.choices[0])
  const delta = fields(choice?.delta)
  if (!delta) return 0
  let total = 0
  if (typeof delta.content === 'string') total += delta.content.length
  for (const rField of ['reasoning_content', 'reasoning', 'reasoning_text'] as const) {
    const val = delta[rField]
    if (typeof val === 'string' && val.length > 0) {
      total += val.length
      break
    }
  }
  if (Array.isArray(delta.tool_calls)) {
    for (const rawTc of delta.tool_calls) {
      const tc = fields(rawTc)
      const fn = fields(tc?.function)
      if (typeof fn?.arguments === 'string') total += fn.arguments.length
      const custom = fields(tc?.custom)
      if (typeof custom?.input === 'string') total += custom.input.length
    }
  }
  return total
}

export interface ChatCompletionsToolCallDelta {
  index?: number
  callId?: string
  name?: string
  argumentsDelta?: string
}

export function extractChatCompletionsToolCallDeltas(data: Record<string, unknown>): {
  truncatedByLength: boolean
  toolCalls: ChatCompletionsToolCallDelta[]
} {
  if (!Array.isArray(data.choices) || data.choices.length === 0) {
    return { truncatedByLength: false, toolCalls: [] }
  }
  const choice = fields(data.choices[0])
  if (!choice) return { truncatedByLength: false, toolCalls: [] }
  const truncatedByLength = choice.finish_reason === 'length'
  const delta = fields(choice.delta)
  const toolCalls: ChatCompletionsToolCallDelta[] = []
  if (delta && Array.isArray(delta.tool_calls)) {
    for (const rawTc of delta.tool_calls) {
      const tc = fields(rawTc)
      if (!tc) continue
      const fn = fields(tc.function)
      const index = typeof tc.index === 'number' ? tc.index : undefined
      const callId = typeof tc.id === 'string' && tc.id ? tc.id : undefined
      const name = typeof fn?.name === 'string' && fn.name ? fn.name : undefined
      const argumentsDelta = typeof fn?.arguments === 'string' ? fn.arguments : undefined
      toolCalls.push({ index, callId, name, argumentsDelta })
    }
  }
  return { truncatedByLength, toolCalls }
}

const STREAM_DELTA_TEXT_EVENT_TYPES = new Set([
  'response.output_text.delta',
  'response.refusal.delta',
  'response.reasoning_text.delta',
  'response.reasoning_summary_text.delta',
  'response.function_call_arguments.delta',
  'response.custom_tool_call_input.delta',
])

function readFiniteNonNegativeNumber(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return value
  if (typeof value === 'string' && value.trim()) {
    const parsed = Number(value)
    if (Number.isFinite(parsed) && parsed >= 0) return parsed
  }
  return undefined
}

export interface SseUsageSnapshot {
  /** Total prompt tokens (uncached + cache reads + cache writes). */
  inputTokens: number
  cachedInputTokens: number
  /** Prompt tokens written to the provider prompt cache (cache-write rate); present only when non-zero. */
  cacheWriteInputTokens?: number
  outputTokens: number
}

export class SseUsageAccumulator {
  private rawInputTokens = 0
  private cachedInputTokens = 0
  private outputTokens = 0
  private anthropicCacheRead = 0
  private anthropicCacheWrite = 0
  private openaiCacheWrite = 0
  private reasoningTokens = 0
  private providerReportedCostUsd: number | undefined
  private streamedDeltaChars = 0

  feedData(data: Record<string, unknown> | '[DONE]' | undefined): void {
    if (!data || data === '[DONE]') return
    const type = typeof data.type === 'string' ? data.type : ''
    if (Array.isArray(data.choices)) {
      this.streamedDeltaChars += collectChatCompletionsDeltaChars(data)
    } else if (STREAM_DELTA_TEXT_EVENT_TYPES.has(type) && typeof data.delta === 'string') {
      this.streamedDeltaChars += data.delta.length
    } else if (type === 'content_block_delta') {
      const delta = fields(data.delta)
      if (delta) {
        if (typeof delta.text === 'string') this.streamedDeltaChars += delta.text.length
        if (typeof delta.thinking === 'string') this.streamedDeltaChars += delta.thinking.length
        if (typeof delta.partial_json === 'string')
          this.streamedDeltaChars += delta.partial_json.length
      }
    }

    const responseObj = fields(data.response)
    const responseUsage = fields(responseObj?.usage)
    const topUsage = fields(data.usage)
    const choiceUsage = Array.isArray(data.choices)
      ? fields(fields(data.choices[0])?.usage)
      : undefined
    const msgUsage = fields(fields(data.message)?.usage)
    const usage = responseUsage ?? topUsage ?? choiceUsage ?? msgUsage

    const reportedCost =
      readFiniteNonNegativeNumber(usage?.cost) ??
      readFiniteNonNegativeNumber(usage?.total_cost) ??
      readFiniteNonNegativeNumber(usage?.cost_usd) ??
      readFiniteNonNegativeNumber(responseObj?.cost) ??
      readFiniteNonNegativeNumber(data.cost)
    if (reportedCost !== undefined) {
      if (
        this.providerReportedCostUsd === undefined ||
        reportedCost > this.providerReportedCostUsd
      ) {
        this.providerReportedCostUsd = reportedCost
      }
    }

    if (!usage) return
    const inp = Number(usage.input_tokens ?? usage.prompt_tokens ?? 0)
    const out = Number(usage.output_tokens ?? usage.completion_tokens ?? 0)
    const inputDetails = fields(usage.input_tokens_details)
    const promptDetails = fields(usage.prompt_tokens_details)
    const outputDetails = fields(usage.output_tokens_details)
    const completionDetails = fields(usage.completion_tokens_details)
    const openaiCached = Number(
      inputDetails?.cached_tokens ??
        promptDetails?.cached_tokens ??
        usage.prompt_cache_hit_tokens ??
        usage.cached_tokens ??
        0,
    )
    const msgCached = Number(usage.cache_read_input_tokens ?? 0)
    // Anthropic Messages: `cache_creation_input_tokens` (prompt-cache writes, excluded from `input_tokens`).
    const msgCacheWrite = Number(usage.cache_creation_input_tokens ?? 0)
    // OpenAI-shaped relays (OpenRouter): cache writes reported inside the inclusive prompt-token count.
    const openaiCacheWrite = Number(
      inputDetails?.cache_write_tokens ??
        promptDetails?.cache_write_tokens ??
        inputDetails?.cache_creation_tokens ??
        promptDetails?.cache_creation_tokens ??
        0,
    )
    const reasoning = Number(
      outputDetails?.reasoning_tokens ??
        completionDetails?.reasoning_tokens ??
        usage.reasoning_tokens ??
        usage.thinking_tokens ??
        0,
    )
    if (Number.isFinite(inp) && inp > this.rawInputTokens) this.rawInputTokens = inp
    if (Number.isFinite(out) && out > this.outputTokens) this.outputTokens = out
    if (Number.isFinite(openaiCached) && openaiCached > this.cachedInputTokens)
      this.cachedInputTokens = openaiCached
    if (Number.isFinite(msgCached) && msgCached > this.anthropicCacheRead)
      this.anthropicCacheRead = msgCached
    if (Number.isFinite(msgCacheWrite) && msgCacheWrite > this.anthropicCacheWrite)
      this.anthropicCacheWrite = msgCacheWrite
    if (Number.isFinite(openaiCacheWrite) && openaiCacheWrite > this.openaiCacheWrite)
      this.openaiCacheWrite = openaiCacheWrite
    if (Number.isFinite(reasoning) && reasoning > this.reasoningTokens)
      this.reasoningTokens = reasoning
  }

  feedSseText(sseText: string): void {
    for (const line of sseText.split('\n')) {
      if (!line.startsWith('data: ') || line === 'data: [DONE]') continue
      try {
        const data = JSON.parse(line.slice(6)) as Record<string, unknown>
        this.feedData(data)
      } catch {
        // Ignore unparseable frames.
      }
    }
  }

  reasoningSnapshot(): number {
    return this.reasoningTokens
  }

  reportedCostSnapshot(): number | undefined {
    return this.providerReportedCostUsd
  }

  streamedDeltaCharsSnapshot(): number {
    return this.streamedDeltaChars
  }

  snapshot(protocol: ProviderSettings['protocol'] = 'responses'): SseUsageSnapshot {
    if (protocol === 'messages' && (this.anthropicCacheRead > 0 || this.anthropicCacheWrite > 0)) {
      // Anthropic Messages reports `input_tokens` excluding both `cache_read_input_tokens` and
      // `cache_creation_input_tokens`; total prompt tokens are the sum of all three.
      return {
        inputTokens: this.rawInputTokens + this.anthropicCacheRead + this.anthropicCacheWrite,
        cachedInputTokens: this.anthropicCacheRead,
        ...(this.anthropicCacheWrite > 0
          ? { cacheWriteInputTokens: this.anthropicCacheWrite }
          : {}),
        outputTokens: this.outputTokens,
      }
    }
    const effectiveCached = Math.min(
      this.rawInputTokens,
      Math.max(this.cachedInputTokens, this.anthropicCacheRead),
    )
    const cacheWriteInputTokens = Math.min(
      Math.max(0, this.rawInputTokens - effectiveCached),
      Math.max(this.openaiCacheWrite, this.anthropicCacheWrite),
    )
    return {
      inputTokens: this.rawInputTokens,
      cachedInputTokens: effectiveCached,
      ...(cacheWriteInputTokens > 0 ? { cacheWriteInputTokens } : {}),
      outputTokens: this.outputTokens,
    }
  }
}

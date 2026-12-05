/**
 * Provider stream facade: owns the security entry points (`sanitizeProviderStream`,
 * `sanitizeProviderValue`, `scrubOutboundProviderRequest`, `verifyInboundProviderFrameIntegrity`)
 * and re-exports the cohesive `provider-stream-*.ts` sub-modules with an unchanged public surface.
 */
import type { ProviderSettings, RoleAffinity, ThinkingLevel } from '../../../domain.ts'
import { redactSecrets } from '../../boundary/egress/sanitizer.ts'
import {
  DEFAULT_NO_TOKEN_WATCHDOG_MS,
  MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS,
  REASONING_NO_TOKEN_WATCHDOG_MS,
  resolveProviderRuntimePolicy,
} from '../../provider-runtime-policy.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  CONTENT_BLOCK_TYPES,
  STRUCTURED_ITEM_TYPES,
  createInboundScrubHooks,
  isData,
  prepareDeltas,
  readFrame,
  replacement,
  sanitizeInboundDelta,
  sanitizeInboundErrorObject,
  sanitizeInboundResponseObject,
  type Frame,
} from './provider-stream-inbound.ts'
import {
  PROTECTED_INBOUND_PROTOCOL_FIELDS,
  verifyInboundNodeIntegrity,
} from './provider-stream-integrity.ts'
import {
  createOutboundScrubHooks,
  fields,
  isProviderRequestPayload,
  ownValue,
  patchRecord,
  redactProviderText,
  resolveSecretSource,
  scrubContentBlock,
  scrubContentBlocks,
  scrubStringValuesOnly,
  scrubStructuredItem,
  type Fields,
  type Prepared,
  type SecretSource,
} from './provider-stream-scrub.ts'

export { verifyOutboundProviderRequestIntegrity } from './provider-stream-integrity.ts'
export { redactExactSecrets, redactProviderText, resolveSecretSource } from './provider-stream-scrub.ts'
export type { SecretSource } from './provider-stream-scrub.ts'
export {
  SseUsageAccumulator,
  collectChatCompletionsDeltaChars,
  extractChatCompletionsToolCallDeltas,
} from './provider-stream-usage.ts'
export type { ChatCompletionsToolCallDelta } from './provider-stream-usage.ts'
export {
  applySessionAffinityHeaders,
  consumeProfileCooldownHandoff,
  noteProfileCooldownHandoff,
} from './provider-stream-session.ts'
export type { ProfileCooldownHandoff } from './provider-stream-session.ts'

export const defaultStreamResponseLimit = 16 * 1024 * 1024
export const maxStreamResponseLimit = 32 * 1024 * 1024
export {
  DEFAULT_NO_TOKEN_WATCHDOG_MS,
  MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS,
  REASONING_NO_TOKEN_WATCHDOG_MS,
}

/**
 * Profile-aware no-token watchdog window backed by `resolveProviderRuntimePolicy` (R2-21).
 * Computed strictly from the profile's explicit fields (`thinkingLevel`, `roleAffinity`) with
 * zero model-name regexes. An explicit `KOVO_PROVIDER_NO_TOKEN_MS` override always wins (5–180 s).
 */
export function resolveProfileNoTokenWatchdogMs(
  profile?: { model?: string; thinkingLevel?: ThinkingLevel; roleAffinity?: RoleAffinity },
  env: NodeJS.ProcessEnv = process.env,
): number {
  return resolveProviderRuntimePolicy(profile, { env }).noTokenWatchdogMs
}

export interface ProviderStreamTelemetrySnapshot {
  /** Number of turns aborted due to provider stall (first-event, idle, or no-token watchdog). */
  stallAborts: number
  /** Number of completed turns whose latency exceeded the slow-turn threshold (never counts stall aborts). */
  slowTurns: number
}

export interface ProviderStreamTelemetry {
  recordStallAbort(): void
  recordCompletedTurn(durationMs: number, slowTurnThresholdMs?: number): boolean
  snapshot(): ProviderStreamTelemetrySnapshot
}

/**
 * Splits `stallAborts` (hard timeout/stall cancellations) from `slowTurns` (completed turns that
 * exceeded `slowTurnThresholdMs`) so stream telemetry never conflates the two failure modes.
 */
export function createProviderStreamTelemetry(
  defaultSlowTurnThresholdMs = 20_000,
): ProviderStreamTelemetry {
  let stallAborts = 0
  let slowTurns = 0
  const fallbackThreshold = Number.isFinite(defaultSlowTurnThresholdMs) && defaultSlowTurnThresholdMs > 0
    ? defaultSlowTurnThresholdMs
    : 20_000

  return {
    recordStallAbort() {
      stallAborts += 1
    },
    recordCompletedTurn(durationMs: number, slowTurnThresholdMs?: number): boolean {
      const threshold = typeof slowTurnThresholdMs === 'number' && Number.isFinite(slowTurnThresholdMs) && slowTurnThresholdMs > 0
        ? slowTurnThresholdMs
        : fallbackThreshold
      if (Number.isFinite(durationMs) && durationMs > threshold) {
        slowTurns += 1
        return true
      }
      return false
    },
    snapshot(): ProviderStreamTelemetrySnapshot {
      return { stallAborts, slowTurns }
    },
  }
}

export interface StreamSanitizeOptions {
  secrets?: SecretSource
  responseLimit?: number
  /**
   * Called once as soon as the first non-empty body chunk arrives from upstream, so callers can
   * disarm connect / first-event timers without aborting an active stream mid-body.
   */
  onFirstChunk?: () => void
  /**
   * Called in real time as each upstream SSE data frame arrives (before end-of-stream redaction
   * buffering completes). Used to reset provider idle/no-token watchdogs so active streams are
   * never misclassified as stalled.
   */
  onActivity?: () => void
  /**
   * Called in real time as each parsed upstream SSE data frame arrives (for incremental usage
   * accounting even when a consumer aborts mid-stream before a terminal event).
   */
  onFrame?: (data: Record<string, unknown> | '[DONE]') => void
}

const credentialField = /^(?:authorization|proxy-authorization|cookie|set-cookie|password|api[_-]?key|token|session[_-]?(?:id|key)|client[_-]?secret|service[_-]?role[_-]?key)$/i
const terminalEvents = new Set(['response.completed', 'response.incomplete', 'response.failed', 'message_stop', 'error'])

/**
 * Structural copy-on-write exact-secret scrubber for outbound LLM provider requests (R3-H-10 / H-8).
 *
 * Walks ONLY content-bearing leaves:
 *  - top-level `instructions` (string) and `system` (string or content blocks)
 *  - `input` (string or OpenAI Responses items: message `content`/`text`/`refusal`,
 *    `function_call.arguments` JSON string values, `custom_tool_call.input`,
 *    `function_call_output.output`, `custom_tool_call_output.output`, `reasoning.summary[].text`)
 *  - `messages` (Anthropic Messages / chat items: `content`, `tool_use.input` values,
 *    `tool_result.content`, `thinking.thinking`, `tool_calls[].function.arguments`)
 *
 * NEVER rewrites object keys or protocol/structural metadata (`model`, `role`, `type`,
 * `tool_choice`, `reasoning.effort`, `reasoning.summary`, `thinking.type`, `tools` definitions
 * and JSON schemas, `status`, `id`, `call_id`, `tool_use_id`, `signature`, `encrypted_content`).
 */
export function scrubOutboundProviderRequest(
  payload: Record<string, unknown>,
  key: string,
  secrets: SecretSource = [],
): Record<string, unknown> {
  const rec = fields(payload)
  if (!rec) return payload
  const resolved = resolveSecretSource(secrets)
  const scrubString = (text: string): string => redactSecrets(text, resolved, { providerKey: key })
  const hooks = createOutboundScrubHooks(scrubString)
  const patches = new Map<string, unknown>()

  const instructions = ownValue(rec, 'instructions')
  if (typeof instructions === 'string') {
    const next = scrubString(instructions)
    if (next !== instructions) patches.set('instructions', next)
  }

  const system = ownValue(rec, 'system')
  if (typeof system === 'string') {
    const next = scrubString(system)
    if (next !== system) patches.set('system', next)
  } else if (Array.isArray(system)) {
    const next = scrubContentBlocks(system, hooks)
    if (next !== system) patches.set('system', next)
  }

  const input = ownValue(rec, 'input')
  if (typeof input === 'string') {
    const next = scrubString(input)
    if (next !== input) patches.set('input', next)
  } else if (Array.isArray(input)) {
    let changed = false
    const mapped = input.map(item => {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) changed = true
      return next
    })
    if (changed) patches.set('input', mapped)
  }

  const messages = ownValue(rec, 'messages')
  if (Array.isArray(messages)) {
    let changed = false
    const mapped = messages.map(item => {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) changed = true
      return next
    })
    if (changed) patches.set('messages', mapped)
  }

  return patchRecord(rec, patches)
}

/**
 * Copy-on-write exact-secret scrubber over structured JSON payloads (H-8 / H-25 / R3-H-10).
 * For outbound provider request payloads, scrubs ONLY content-bearing leaves and never mutates
 * keys or protocol metadata. For generic JSON values, scrubs string values only (never keys)
 * with null-prototype safety, returning the original object reference when unchanged.
 */
export function scrubExactSecretsValue(
  value: unknown,
  key: string,
  secrets: SecretSource = [],
): unknown {
  if (isProviderRequestPayload(value)) {
    return scrubOutboundProviderRequest(value, key, secrets)
  }
  const resolved = resolveSecretSource(secrets)
  return scrubStringValuesOnly(value, text => redactSecrets(text, resolved, { providerKey: key }))
}

/**
 * Verifies that local inbound stream scrubbing never rewrote JSON object keys or mutated
 * protected SSE protocol fields (`type`, `event`, `id`, `index`, `status`, `role`, `stop_reason`,
 * `finish_reason`, etc.) or introduced redaction placeholders into protocol metadata (R4-H-17).
 * Returns `null` when intact, or the violated field path when corrupted.
 */
export function verifyInboundProviderFrameIntegrity(
  original: Record<string, unknown>,
  scrubbed: Record<string, unknown>,
): string | null {
  const origRec = fields(original)
  const nextRec = fields(scrubbed)
  if (!origRec || !nextRec) return 'frame'
  return verifyInboundNodeIntegrity(origRec, nextRec, 'frame')
}

/**
 * Structural content-only sanitizer for provider stream frames & recorded payloads (R4-H-17).
 *
 * Shares the same structural content-leaf walker as `scrubOutboundProviderRequest`:
 *  - NEVER rewrites JSON object keys (null-prototype safe).
 *  - NEVER mutates protocol/structural fields (`type`, `event`, `id`, `index`, `status`,
 *    `role`, `model`, `name`, `stop_reason`, `finish_reason`, `call_id`, `tool_use_id`,
 *    `usage`, `tools`, `tool_choice`, `encrypted_content`, etc.).
 *  - Scrubs ONLY content/text/argument leaves (and non-tool-call credential headers on
 *    recorded payloads).
 */
export function sanitizeProviderValue(
  value: unknown,
  key: string,
  prepared: Prepared = new WeakMap(),
  secrets: SecretSource = [],
): unknown {
  const resolved = resolveSecretSource(secrets)
  if (typeof value === 'string') return redactProviderText(value, key, resolved)
  if (Array.isArray(value)) return value.map(item => sanitizeProviderValue(item, key, prepared, resolved))
  const record = fields(value)
  if (!record) return value

  const hooks = createInboundScrubHooks(key, resolved, prepared)
  const recordType = typeof ownValue(record, 'type') === 'string' ? String(ownValue(record, 'type')) : ''
  const preparedForRec = prepared.get(record)

  // 1. Direct content block (e.g. `thinking`, `text`, `output_text`, `tool_use`, `tool_result`, `redacted_thinking`).
  if (recordType && CONTENT_BLOCK_TYPES.has(recordType)) {
    return scrubContentBlock(record, hooks)
  }

  // 2. Direct structured item (e.g. `message`, `function_call`, `custom_tool_call`, `reasoning`).
  if (recordType && STRUCTURED_ITEM_TYPES.has(recordType)) {
    return scrubStructuredItem(record, hooks)
  }

  // 3. Inbound SSE event envelopes (OpenAI Responses & Anthropic Messages) and generic/recorded records.
  const patches = new Map<string, unknown>()
  for (const name of Object.keys(record)) {
    const item = record[name]

    // Prepared delta / fragment string takes precedence (already scrubbed across frame boundaries).
    if (preparedForRec?.has(name)) {
      const next = preparedForRec.get(name)!
      if (next !== item) patches.set(name, next)
      continue
    }

    // NEVER mutate protected protocol/structural fields (keys are NEVER rewritten either).
    if (PROTECTED_INBOUND_PROTOCOL_FIELDS.has(name)) {
      continue
    }

    // Non-tool-call credential headers/fields on recorded payloads.
    if (credentialField.test(name)) {
      if (item !== replacement) patches.set(name, replacement)
      continue
    }

    // SSE response / message / item / part / content_block / delta / error containers.
    if (name === 'response') {
      const respObj = fields(item)
      if (respObj) {
        const next = sanitizeInboundResponseObject(respObj, hooks)
        if (next !== respObj) patches.set(name, next)
      }
      continue
    }
    if (name === 'message' && fields(item)) {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (name === 'item' && fields(item)) {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if ((name === 'part' || name === 'content_block') && fields(item)) {
      const next = scrubContentBlock(item, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (name === 'delta') {
      if (typeof item === 'string') {
        const next = recordType === 'response.function_call_arguments.delta'
          ? hooks.scrubJsonArgs(item)
          : recordType === 'response.custom_tool_call_input.delta'
            ? hooks.scrubExact(item)
            : hooks.scrubText(item)
        if (next !== item) patches.set(name, next)
      } else {
        const deltaObj = fields(item)
        if (deltaObj) {
          const next = sanitizeInboundDelta(deltaObj, hooks)
          if (next !== deltaObj) patches.set(name, next)
        }
      }
      continue
    }
    if (name === 'error' && fields(item)) {
      const next = sanitizeInboundErrorObject(item as Fields, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (name === 'arguments' && typeof item === 'string') {
      const next = hooks.scrubJsonArgs(item)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (
      name === 'input' &&
      typeof item === 'string' &&
      recordType === 'response.custom_tool_call_input.done'
    ) {
      const next = hooks.scrubExact(item)
      if (next !== item) patches.set(name, next)
      continue
    }
    if ((name === 'input' || name === 'messages' || name === 'output') && Array.isArray(item)) {
      let changed = false
      const mapped = item.map(entry => {
        const next = scrubStructuredItem(entry, hooks)
        if (next !== entry) changed = true
        return next
      })
      if (changed) patches.set(name, mapped)
      continue
    }
    if ((name === 'content' || name === 'system' || name === 'summary') && Array.isArray(item)) {
      const next = scrubContentBlocks(item, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (
      name === 'signature' &&
      typeof item === 'string' &&
      (recordType === 'thinking' || recordType === 'signature_delta')
    ) {
      const next = hooks.scrubExact(item)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (name === 'reasoning' || name === 'thinking' || name === 'output_config' || name === 'betas' || name === 'fallbacks' || name === 'include' || name === 'thread') {
      // Request-level config objects (`reasoning: { effort, summary }`, `thinking: { type, budget_tokens }`):
      // scrub only string `thinking` prose if this is a prose leaf, never config objects.
      if (name === 'thinking' && typeof item === 'string') {
        const next = hooks.scrubText(item)
        if (next !== item) patches.set(name, next)
      }
      continue
    }
    if (name === 'annotation' && fields(item)) {
      const ann = item as Fields
      const annPatches = new Map<string, unknown>()
      for (const annField of ['title', 'url', 'filename', 'text'] as const) {
        const val = ownValue(ann, annField)
        if (typeof val === 'string') {
          const nextVal = hooks.scrubText(val)
          if (nextVal !== val) annPatches.set(annField, nextVal)
        }
      }
      const nextAnn = patchRecord(ann, annPatches)
      if (nextAnn !== ann) patches.set(name, nextAnn)
      continue
    }
    // Explicit content-bearing string leaves (`text`, `refusal`, `instructions`, `system`, `message`, `content`, `output`, `input`).
    if (
      typeof item === 'string' &&
      (name === 'text' ||
        name === 'refusal' ||
        name === 'instructions' ||
        name === 'system' ||
        name === 'message' ||
        name === 'content' ||
        name === 'output' ||
        name === 'input' ||
        name === 'output_text')
    ) {
      const next = hooks.scrubText(item)
      if (next !== item) patches.set(name, next)
      continue
    }
    // Recurse into non-protocol nested arrays/objects (keys and protected protocol fields stay untouched).
    if (Array.isArray(item) || fields(item)) {
      const next = sanitizeProviderValue(item, key, prepared, resolved)
      if (next !== item) patches.set(name, next)
    }
  }
  return patchRecord(record, patches)
}

function isSecretSource(value: SecretSource | StreamSanitizeOptions): value is SecretSource {
  return Array.isArray(value) || typeof value === 'function'
}

export function sanitizeProviderStream(
  body: ReadableStream<Uint8Array>,
  key: string,
  protocol: ProviderSettings['protocol'],
  secretsOrOptions: SecretSource | StreamSanitizeOptions = [],
  responseLimitArg?: number,
): ReadableStream<Uint8Array> {
  const secretSource: SecretSource = isSecretSource(secretsOrOptions)
    ? secretsOrOptions
    : (secretsOrOptions.secrets ?? [])
  const onFirstChunk = isSecretSource(secretsOrOptions) ? undefined : secretsOrOptions.onFirstChunk
  const onActivity = isSecretSource(secretsOrOptions) ? undefined : secretsOrOptions.onActivity
  const onFrame = isSecretSource(secretsOrOptions) ? undefined : secretsOrOptions.onFrame
  const requestedLimit = isSecretSource(secretsOrOptions)
    ? (responseLimitArg ?? defaultStreamResponseLimit)
    : (secretsOrOptions.responseLimit ?? responseLimitArg ?? defaultStreamResponseLimit)
  const responseLimit = Math.max(1024, Math.min(maxStreamResponseLimit, Math.floor(requestedLimit)))

  let pending = ''
  let size = 0
  let finished = false
  let trailingCr = false
  let sawFirstChunk = false
  const frames: Frame[] = []
  const decoder = new TextDecoder()
  const encoder = new TextEncoder()
  type Output = TransformStreamDefaultController<Uint8Array>

  function sanitizeNonDataSseLine(line: string, secrets: readonly NamedSecret[]): string {
    // R4-H-17: NEVER scrub SSE protocol control lines (`event:`, `id:`, `retry:`) or empty lines.
    // Only scrub free-form SSE comment lines (`:...`).
    if (line.startsWith(':')) {
      return ':' + redactProviderText(line.slice(1), key, secrets)
    }
    return line
  }

  function emit(controller: Output) {
    const secrets = resolveSecretSource(secretSource)
    const prepared = prepareDeltas(frames, key, secrets)
    for (const frame of frames.splice(0)) {
      const first = frame.lines.findIndex(isData)
      let safe: string
      if (frame.data === '[DONE]') {
        safe = '[DONE]'
      } else if (frame.data) {
        const sanitized = sanitizeProviderValue(frame.data, key, prepared, secrets)
        const sanitizedRecord = fields(sanitized)
        const violation = sanitizedRecord
          ? verifyInboundProviderFrameIntegrity(frame.data, sanitizedRecord)
          : 'frame'
        if (violation) {
          throw new Error(
            `Inbound provider stream integrity violation at ${violation}: local sanitizer mutated protocol structure.`,
          )
        }
        safe = JSON.stringify(sanitized)
      } else {
        safe = ''
      }
      const lines = frame.lines.flatMap((line, index) => {
        if (!isData(line)) return [sanitizeNonDataSseLine(line, secrets)]
        return index === first ? ['data: ' + safe] : []
      })
      controller.enqueue(encoder.encode(lines.join('\n') + '\n\n'))
    }
  }

  function push(text: string, controller: Output) {
    const frame = readFrame(text, protocol)
    if (finished && frame.data && frame.data !== '[DONE]') {
      throw new Error('The model returned data after the turn ended.')
    }
    frames.push(frame)
    if (frame.data !== undefined) {
      if (onFrame) {
        try { onFrame(frame.data) } catch { /* frame observer must never break the stream */ }
      }
      if (onActivity) {
        try { onActivity() } catch { /* activity signal must never break the stream */ }
      }
    }
    if (frame.data === '[DONE]' || terminalEvents.has(String(frame.data?.type))) finished = true
    if (finished) emit(controller)
  }

  function append(decoded: string, controller: Output, eof = false) {
    const text = (trailingCr ? '\r' : '') + decoded
    trailingCr = !eof && text.endsWith('\r')
    pending += (trailingCr ? text.slice(0, -1) : text).replace(/\r\n?/g, '\n')
    let boundary: number
    while ((boundary = pending.indexOf('\n\n')) !== -1) {
      const frame = pending.slice(0, boundary)
      pending = pending.slice(boundary + 2)
      push(frame, controller)
    }
  }

  return body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      if (!sawFirstChunk && chunk.byteLength > 0) {
        sawFirstChunk = true
        if (onFirstChunk) {
          try { onFirstChunk() } catch { /* first-chunk signal must never break the stream */ }
        }
      }
      size += chunk.byteLength
      if (size > responseLimit) throw new Error('The model response exceeded Kovo’s size limit.')
      append(decoder.decode(chunk, { stream: true }), controller)
    },
    flush(controller) {
      append(decoder.decode(), controller, true)
      if (pending.trim()) push(pending, controller)
      emit(controller)
    },
  }))
}

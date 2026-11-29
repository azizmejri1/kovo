/**
 * Reusable agent-session `TurnMiddleware` (Wave 2 stream W2-C), composed by `runAgentSession`
 * through `runtime/agent/spi.ts`:
 *
 *   - `malformedToolArgsMiddleware` : blocks tool calls whose arguments carry a provider JSON
 *                                     parse/truncation marker and repairs the committed result into a
 *                                     `malformed_tool_args` diagnostic (moved verbatim from agent-session).
 *   - `createToolResultTelemetryMiddleware` : per-run tool-result size / spill telemetry (observer).
 *   - `createTraceMiddleware` : opt-in agentic trace (`AgentTrace`) turn + tool-result recording
 *                               (observer; tracing must never break an investigation run).
 */
import { createHash } from 'node:crypto'
import { isPlainRecord, verifierFeedbackKeys, verifierRepairFeedback } from './agent-prompts.ts'
import type { AgentTrace } from './agent-trace.ts'
import { recordToolResultSizeTelemetry } from '../llm/token-telemetry.ts'
import type { TurnMiddleware } from './spi.ts'

export const MALFORMED_TOOL_ARGS_KEYS = [
  '__kovoToolArgsParseError',
  '__kovo_tool_args_parse_error',
  '__kovoParseError',
  '__toolCallParseError',
  '__toolArgsParseError',
  '__jsonParseError',
  '__parseError',
  '__malformedToolArgs',
  '__malformedArgs',
  '__truncatedToolArgs',
  '_parseError',
] as const

export interface MalformedToolArgsDiagnostic {
  markerKey: string
  reason: string
  truncated: boolean
  rawLength?: number
}

export function detectMalformedToolCallArgs(args: unknown): MalformedToolArgsDiagnostic | null {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return null
  const record = args as Record<string, unknown>
  for (const key of MALFORMED_TOOL_ARGS_KEYS) {
    if (!(key in record)) continue
    const raw = record[key]
    if (raw === false || raw === null || raw === undefined) continue
    if (typeof raw === 'string') {
      const reason = raw.trim() || 'Malformed or truncated tool-call JSON.'
      return {
        markerKey: key,
        reason: reason.slice(0, 240),
        truncated: /truncat|unterminated|unexpected end|eof|max_tokens/i.test(reason) || key.toLowerCase().includes('truncat'),
        ...(typeof record.__rawLength === 'number' ? { rawLength: record.__rawLength } : {}),
      }
    }
    if (raw === true) {
      const extraReason = typeof record.__parseErrorMessage === 'string'
        ? record.__parseErrorMessage
        : typeof record.__error === 'string'
          ? record.__error
          : 'Malformed or truncated tool-call JSON.'
      return {
        markerKey: key,
        reason: extraReason.slice(0, 240),
        truncated: record.__truncated === true || /truncat|unterminated|unexpected end|eof|max_tokens/i.test(extraReason) || key.toLowerCase().includes('truncat'),
        ...(typeof record.__rawLength === 'number' ? { rawLength: record.__rawLength } : {}),
      }
    }
    if (typeof raw === 'object' && !Array.isArray(raw)) {
      const objVal = raw as Record<string, unknown>
      const reasonRaw = [objVal.message, objVal.error, objVal.reason, objVal.parseError]
        .find((v): v is string => typeof v === 'string' && v.trim().length > 0)
        ?? 'Malformed or truncated tool-call JSON.'
      const rawLength = typeof objVal.rawLength === 'number'
        ? objVal.rawLength
        : typeof objVal.length === 'number'
          ? objVal.length
          : undefined
      return {
        markerKey: key,
        reason: reasonRaw.trim().slice(0, 240),
        truncated: objVal.truncated === true || /truncat|unterminated|unexpected end|eof|max_tokens/i.test(reasonRaw),
        ...(rawLength !== undefined ? { rawLength } : {}),
      }
    }
  }
  return null
}

export function formatMalformedToolArgsError(toolName: string, diag: MalformedToolArgsDiagnostic): string {
  const lenSuffix = diag.rawLength !== undefined ? ` (${diag.rawLength} chars)` : ''
  const kind = diag.truncated ? 'truncated/malformed JSON' : 'malformed JSON'
  return `Tool ${toolName} call arguments were ${kind}${lenSuffix}: ${diag.reason} Keep the payload/script concise or split into smaller steps and retry with valid JSON.`
}

/** Fail-closed guard + repair for truncated/malformed tool-call JSON (runs before settlement gating). */
export const malformedToolArgsMiddleware: TurnMiddleware = Object.freeze<TurnMiddleware>({
  name: 'malformed-tool-args',
  beforeTool({ call }) {
    const malformed = detectMalformedToolCallArgs(call.arguments)
    return malformed ? formatMalformedToolArgsError(call.name, malformed) : undefined
  },
  afterTool(ctx) {
    const malformed = detectMalformedToolCallArgs(ctx.call.arguments)
    if (!malformed) return
    const message = formatMalformedToolArgsError(ctx.call.name, malformed)
    ctx.replaceResult({
      ...ctx.result,
      isError: true,
      output: [{ type: 'text' as const, text: message }],
      diagnostics: [{ severity: 'error' as const, code: 'malformed_tool_args', message }],
    })
  },
})

/** Per-run tool-result size / spill telemetry for top-level calls (observer: failures are isolated). */
export function createToolResultTelemetryMiddleware(runId: string): TurnMiddleware {
  return {
    name: 'tool-result-telemetry',
    onError: 'isolate',
    afterTool(ctx) {
      if (ctx.call.parent) return
      const text = ctx.resultText()
      recordToolResultSizeTelemetry({
        runId,
        toolName: ctx.call.name,
        bytes: Buffer.byteLength(text, 'utf8'),
        spilled: text.includes('full redacted output spilled to '),
      })
    },
  }
}

export interface TraceMiddlewareOptions {
  trace: AgentTrace
  runId: string
  assignmentId: string
  specialistProfile: string
  /** Live completed-turn counter (already incremented when `afterTurn` runs). */
  turnsUsed: () => number
  model: string
  thinkingLevel: string
  /** Resolved request max tokens (settings value or provider default). */
  maxTokens: number
  protocol: string
}

/**
 * Opt-in agentic trace middleware pair sharing one per-session state: `turn` records request
 * prefix/delta + tool start times (place it before guards that may block a call) and assistant turns;
 * `toolResult` records committed tool results (place it after result-repair middleware).
 */
export function createTraceMiddleware(opts: TraceMiddlewareOptions): { turn: TurnMiddleware; toolResult: TurnMiddleware } {
  let lastTraceMessageCount = 0
  let pendingTurnTrace: { turnIdx: number; startedAtMs: number; promptPrefixHash: string | null; deltaMessages: TraceableMessage[] } | undefined
  const toolStartedAt = new Map<string, number>()
  const turn: TurnMiddleware = {
    name: 'agent-trace-turn',
    onError: 'isolate',
    beforeTurn({ messages }) {
      pendingTurnTrace = {
        turnIdx: opts.turnsUsed() + 1,
        startedAtMs: Date.now(),
        promptPrefixHash: promptPrefixHashFor(messages as readonly TraceableMessage[]),
        deltaMessages: deltaMessagesFor(messages as readonly TraceableMessage[], lastTraceMessageCount),
      }
      lastTraceMessageCount = messages.length
    },
    beforeTool({ call }) {
      if (!call.parent) toolStartedAt.set(call.id, Date.now())
      return undefined
    },
    afterTurn({ message }) {
      const pending = pendingTurnTrace
      pendingTurnTrace = undefined
      const assistant = message as unknown as {
        content?: unknown
        model?: string
        thinkingLevel?: string | null
        usage?: { input?: number; cacheRead?: number; output?: number; reasoning?: number; cost?: { total?: number } }
        stopReason?: string | null
        durationMs?: number
      }
      const turnsUsed = opts.turnsUsed()
      opts.trace.recordTurn({
        runId: opts.runId,
        assignmentId: opts.assignmentId,
        specialistProfile: opts.specialistProfile,
        turnIdx: pending?.turnIdx ?? turnsUsed,
        promptPrefixHash: pending?.promptPrefixHash ?? undefined,
        deltaMessages: pending?.deltaMessages,
        model: assistant.model ?? opts.model,
        modelParams: {
          temperature: null,
          thinkingLevel: assistant.thinkingLevel ?? opts.thinkingLevel,
          maxTokens: opts.maxTokens,
          protocol: opts.protocol,
        },
        ttftMs: null,
        latencyMs: assistant.durationMs ?? (pending ? Date.now() - pending.startedAtMs : null),
        usage: {
          input: assistant.usage?.input ?? 0,
          cachedInput: assistant.usage?.cacheRead ?? 0,
          output: assistant.usage?.output ?? 0,
          reasoning: assistant.usage?.reasoning ?? 0,
          costUsd: assistant.usage?.cost?.total ?? 0,
        },
        stopReason: assistant.stopReason ?? null,
        outputText: assistantOutputText(assistant),
        toolCalls: assistantToolCalls(assistant),
      })
    },
  }
  const toolResult: TurnMiddleware = {
    name: 'agent-trace-tool-result',
    onError: 'isolate',
    afterTool(ctx) {
      if (ctx.call.parent) return
      const startedAt = toolStartedAt.get(ctx.call.id)
      toolStartedAt.delete(ctx.call.id)
      const summary = toolResultSummary(ctx.resultText())
      const diagnostic = (ctx.result.diagnostics ?? []).find(item => item.severity === 'error')
      opts.trace.recordToolResult({
        assignmentId: opts.assignmentId,
        turnIdx: Math.max(1, opts.turnsUsed()),
        callId: ctx.call.id,
        name: ctx.call.name,
        durationMs: startedAt === undefined ? null : Date.now() - startedAt,
        ok: !ctx.result.isError,
        errorCode: diagnostic?.code ?? null,
        summaryJson: summary,
        exchangeIds: idListFrom(summary, ['exchangeIds', 'exchangeId']),
        factIds: idListFrom(summary, ['factIds', 'factId']),
        findingIds: idListFrom(summary, ['findingIds', 'findingId']),
        verifierFeedback: verifierFeedbackFrom(summary),
      })
    },
  }
  return { turn, toolResult }
}

/** Structural view of a pi-ai message, so tracing does not depend on the provider package types. */
interface TraceableMessage {
  role: string
  content?: unknown
  timestamp?: number
}

function traceMessageText(content: unknown): string {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content
    .map((part) => {
      if (typeof part === 'string') return part
      if (part && typeof part === 'object' && typeof (part as { text?: unknown }).text === 'string') {
        return (part as { text: string }).text
      }
      return ''
    })
    .join('')
}

function promptPrefixHashFor(messages: readonly TraceableMessage[]): string | null {
  const systemText = messages
    .filter(message => message.role === 'system')
    .map(message => traceMessageText(message.content))
    .filter(text => text.length > 0)
    .join('\n')
  // Providers keep instructions outside the message list; fall back to the stable leading text.
  const prefix = systemText || messages
    .map(message => traceMessageText(message.content))
    .find(text => text.length > 0) || ''
  if (!prefix) return null
  return createHash('sha256').update(prefix, 'utf8').digest('hex')
}

function deltaMessagesFor(messages: readonly TraceableMessage[], previousCount: number): TraceableMessage[] {
  const delta = messages.length >= previousCount ? messages.slice(previousCount) : messages
  return delta.map(message => ({
    role: message.role,
    content: message.content,
    ...(message.timestamp !== undefined ? { timestamp: message.timestamp } : {}),
  }))
}

function assistantToolCalls(assistant: { content?: unknown }): Array<{ callId: string; name: string; args: unknown }> {
  if (!Array.isArray(assistant.content)) return []
  return assistant.content
    .filter((part): part is { type: 'toolCall'; id: string; name: string; arguments?: unknown } =>
      Boolean(part && typeof part === 'object' && (part as { type?: unknown }).type === 'toolCall'))
    .map(part => ({ callId: part.id, name: part.name, args: part.arguments ?? {} }))
}

function assistantOutputText(assistant: { content?: unknown }): string {
  if (!Array.isArray(assistant.content)) return ''
  return assistant.content
    .filter((part): part is { type: 'text'; text: string } =>
      Boolean(part && typeof part === 'object' && (part as { type?: unknown }).type === 'text'))
    .map(part => part.text)
    .join('\n')
    .trim()
}

function toolResultSummary(text: string): unknown {
  const trimmed = text.trim()
  if (!trimmed) return null
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed)
    } catch {
      // Truncated or non-JSON output: keep a bounded preview instead.
    }
  }
  return { text: trimmed.slice(0, 2000) }
}

function idListFrom(summary: unknown, keys: readonly string[]): string[] {
  if (!summary || typeof summary !== 'object') return []
  const record = summary as Record<string, unknown>
  const ids: string[] = []
  for (const key of keys) {
    const value = record[key]
    if (typeof value === 'string' && value) ids.push(value)
    else if (Array.isArray(value)) {
      for (const entry of value) if (typeof entry === 'string' && entry) ids.push(entry)
    }
  }
  return [...new Set(ids)]
}

function verifierFeedbackFrom(summary: unknown): unknown {
  if (!summary || typeof summary !== 'object') return undefined
  const record = summary as Record<string, unknown>
  if (isPlainRecord(record.repair)) return record.repair
  for (const key of verifierFeedbackKeys) {
    if (isPlainRecord(record[key])) return record[key]
  }
  if (verifierRepairFeedback(record)) return record
  return undefined
}

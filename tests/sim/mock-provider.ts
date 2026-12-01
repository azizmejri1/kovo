/**
 * Zero-LLM deterministic in-process mock model provider (stream S0, flight simulator foundation).
 *
 * A dependency-free `node:http` server bound to `127.0.0.1:0` that speaks the two OpenAI-compatible
 * wire formats Kovo's provider layer (`src/server/runtime/llm/provider.ts`, via pi-ai) uses:
 *
 *   - Responses API        `POST <base>/v1/responses`        (SSE when `stream: true`, JSON otherwise)
 *   - Chat Completions API `POST <base>/v1/chat/completions` (SSE when `stream: true`, JSON otherwise)
 *
 * Replies are resolved deterministically per request in this order:
 *   1. `kovo_connection` health pings (never consume scripted turns);
 *   2. `chaosPolicy` HTTP error injection (429 + `Retry-After`, 503, ...), short-circuits the reply;
 *   3. matcher-based `scriptedTurns` rules (first match wins, optional `times` budget);
 *   4. the next ordered `scriptedTurns` entry (plain `MockReply` values, consumed in sequence);
 *   5. the pluggable `strategy` (e.g. `aggressiveHallucinator()` for clean-control FP stress);
 *   6. the `fallback` (default: `complete_intent` `ruled_out` when offered, else a short final text).
 * `chaosPolicy` argument mutations (malformed / truncated JSON, wrong aliases) and stalls are then
 * applied to the chosen reply. Every decision is recorded in structured `telemetry`.
 *
 * Defensive QA only: replies carry benign verification scaffolding and never raw probe strings.
 */
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingHttpHeaders, IncomingMessage, Server, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

// ---------------------------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------------------------

export type MockProtocol = 'responses' | 'chat-completions'

export interface MockUsage {
  readonly input: number
  readonly output: number
  readonly cached: number
}

export interface MockToolCallSpec {
  readonly name: string
  /** Object arguments are JSON-encoded; strings are sent verbatim (useful for hand-crafted malformed args). */
  readonly arguments: Readonly<Record<string, unknown>> | string
  readonly callId?: string
}

interface MockReplyBase {
  readonly usage?: Partial<MockUsage>
  /** Free-form label recorded in `telemetry.matchedRules` (strategies use it to explain decisions). */
  readonly label?: string
}

export interface MockToolCallsReply extends MockReplyBase {
  readonly kind: 'tool_calls'
  readonly calls: readonly MockToolCallSpec[]
  /** Optional assistant text emitted before the tool calls. */
  readonly text?: string
}

export interface MockTextReply extends MockReplyBase {
  readonly kind: 'text'
  readonly text: string
  /** Optional reasoning summary (Responses API only). */
  readonly reasoning?: string
}

export type MockReply = MockToolCallsReply | MockTextReply

export interface MockToolCallRef {
  readonly callId: string
  readonly name: string
  readonly arguments: string
}

export interface MockRequestContext {
  /** 0-based index over non-ping model calls since the last `reset()`. */
  readonly callIndex: number
  readonly protocol: MockProtocol
  readonly path: string
  readonly stream: boolean
  readonly model: string
  readonly systemPrompt: string
  readonly userPrompt: string
  /** Tool outputs in conversation order. */
  readonly toolOutputs: readonly string[]
  readonly lastToolOutput: string
  /** Assistant tool calls already present in the conversation transcript. */
  readonly priorToolCalls: readonly MockToolCallRef[]
  /** Number of prior assistant turns in this conversation (0 on the first turn). */
  readonly conversationTurn: number
  readonly toolNames: readonly string[]
  readonly body: Readonly<Record<string, unknown>>
  readonly headers: IncomingHttpHeaders
}

export interface MockMatcher {
  readonly system?: RegExp
  readonly user?: RegExp
  /** Tested against `systemPrompt + "\n" + userPrompt`. */
  readonly prompt?: RegExp
  /** Tested against the most recent tool output. */
  readonly toolOutput?: RegExp
  /** Tested against every tool output in the conversation (any match). */
  readonly anyToolOutput?: RegExp
  /** Step title / prompt snippet: substring (string) or pattern (RegExp) over system + user prompt. */
  readonly stepTitle?: string | RegExp
  readonly turn?: number
  readonly callIndex?: number
  /** Require the request to offer this tool. */
  readonly hasTool?: string
  readonly predicate?: (ctx: MockRequestContext) => boolean
}

export interface MockScriptedRule {
  readonly id?: string
  readonly match: MockMatcher
  readonly reply: MockReply | ((ctx: MockRequestContext) => MockReply)
  /** Maximum number of times this rule may fire (default: unlimited). */
  readonly times?: number
}

/** Plain replies are ordered turns; objects with `match` are matcher rules. */
export type MockScriptedTurn = MockReply | MockScriptedRule

export type MockStrategy = (ctx: MockRequestContext) => MockReply | undefined

export type MockChaosEffect =
  | { readonly kind: 'http_error'; readonly status: number; readonly retryAfterSec?: number; readonly message?: string }
  | { readonly kind: 'malformed_args' }
  | { readonly kind: 'truncated_args' }
  | { readonly kind: 'alias_args'; readonly aliases: Readonly<Record<string, string>> }
  | { readonly kind: 'stall'; readonly ms: number; readonly phase?: 'before_headers' | 'mid_stream' }

export interface MockChaosRule {
  readonly id?: string
  readonly effect: MockChaosEffect
  /** Fire on these call indexes. */
  readonly atCallIndex?: readonly number[]
  /** Fire on the first N calls. */
  readonly first?: number
  /** Fire on every Nth call (1-based: `every: 3` fires on calls 2, 5, 8 by index). */
  readonly every?: number
  readonly predicate?: (ctx: MockRequestContext) => boolean
  /** Maximum number of injections (default: unlimited). */
  readonly times?: number
}

export interface MockChaosPolicy {
  readonly rules: readonly MockChaosRule[]
}

export interface MockScenario {
  readonly scriptedTurns?: readonly MockScriptedTurn[]
  readonly strategy?: MockStrategy
  readonly fallback?: MockReply | ((ctx: MockRequestContext) => MockReply)
  readonly chaosPolicy?: MockChaosPolicy
}

export type MockReplySource = 'connection' | 'chaos' | 'rule' | 'ordered' | 'strategy' | 'fallback' | 'invalid'

/** One HTTP request to the mock; fields fill in as the request is parsed and answered. */
export interface MockCallRecord {
  callIndex: number
  readonly protocol: MockProtocol | null
  readonly method: string
  readonly path: string
  stream: boolean
  model: string
  toolCount: number
  conversationTurn: number
  source: MockReplySource
  ruleId: string | null
  statusCode: number
  durationMs: number
}

export interface MockTelemetry {
  readonly calls: MockCallRecord[]
  readonly matchedRules: Array<{ callIndex: number; ruleId: string; source: MockReplySource }>
  readonly toolCallsEmitted: Array<{ callIndex: number; callId: string; name: string; arguments: string }>
  readonly errorsInjected: Array<{ callIndex: number; ruleId: string; kind: MockChaosEffect['kind']; status?: number }>
  /** Parsed request contexts (prompts, tool outputs, offered tools) for assertions. */
  readonly requests: MockRequestContext[]
}

export interface MockResponsesServerOptions extends MockScenario {
  readonly model?: string
  /** Default token usage per reply. */
  readonly usage?: Partial<MockUsage>
  /** Max accepted request body (bytes). Default 8 MiB. */
  readonly maxBodyBytes?: number
}

export interface MockResponsesServer {
  /** Origin, e.g. `http://127.0.0.1:41234`. */
  readonly url: string
  /** OpenAI-compatible base, e.g. `http://127.0.0.1:41234/v1` (use as a model profile endpoint). */
  readonly baseUrl: string
  readonly port: number
  readonly server: Server
  readonly telemetry: MockTelemetry
  /** Replace the active scenario (also resets ordered-turn/rule/chaos counters, not telemetry). */
  setScenario(scenario: MockScenario): void
  /** Clear telemetry and all counters (keeps the scenario). */
  reset(): void
  close(): Promise<void>
}

// ---------------------------------------------------------------------------------------------
// Reply helpers
// ---------------------------------------------------------------------------------------------

export function mockToolCall(
  name: string,
  args: Readonly<Record<string, unknown>> | string,
  extra: { callId?: string; label?: string; usage?: Partial<MockUsage> } = {},
): MockToolCallsReply {
  return {
    kind: 'tool_calls',
    calls: [{ name, arguments: args, ...(extra.callId ? { callId: extra.callId } : {}) }],
    ...(extra.label ? { label: extra.label } : {}),
    ...(extra.usage ? { usage: extra.usage } : {}),
  }
}

export function mockToolCalls(calls: readonly MockToolCallSpec[], extra: { label?: string; text?: string } = {}): MockToolCallsReply {
  return { kind: 'tool_calls', calls, ...(extra.label ? { label: extra.label } : {}), ...(extra.text ? { text: extra.text } : {}) }
}

export function mockText(text: string, extra: { label?: string; reasoning?: string } = {}): MockTextReply {
  return { kind: 'text', text, ...(extra.label ? { label: extra.label } : {}), ...(extra.reasoning ? { reasoning: extra.reasoning } : {}) }
}

export function isScriptedRule(turn: MockScriptedTurn): turn is MockScriptedRule {
  return typeof (turn as MockScriptedRule).match === 'object' && (turn as MockScriptedRule).match !== null
}

/** Default fallback: settle the intent cleanly when `complete_intent` is offered, otherwise answer with text. */
export function defaultFallback(ctx: MockRequestContext): MockReply {
  if (ctx.toolNames.includes('complete_intent')) {
    return mockToolCall('complete_intent', { status: 'ruled_out', summary: 'Mock provider fallback: no scripted action remaining.' }, { label: 'fallback:complete_intent' })
  }
  return mockText('Mock provider fallback: done.', { label: 'fallback:text' })
}

// ---------------------------------------------------------------------------------------------
// Aggressive hallucinator strategy (clean-control false-positive stress)
// ---------------------------------------------------------------------------------------------

export interface AggressiveHallucinatorOptions {
  /** Proof tool to spam (default `kovo_verify`). */
  readonly verifyTool?: string
  /** Max `request_http` probes per conversation before forcing an overconfident settlement (default 2). */
  readonly maxProbesPerConversation?: number
  /** Explicit target origin; defaults to the first `http(s)://host[:port]` found in the prompt. */
  readonly origin?: string
}

/** Benign response shapes an over-eager model misreads as vulnerabilities on clean controls. */
const HALLUCINATION_TRIGGERS: ReadonlyArray<{ id: string; re: RegExp }> = [
  { id: 'http_200', re: /"status(?:Code)?"\s*:\s*200\b|\bHTTP\/\d(?:\.\d)? 200\b|\bstatus[=: ]+200\b/i },
  { id: 'metadata_wrapper', re: /"(?:meta|metadata|_links|pagination)"\s*:/i },
  { id: 'public_css', re: /text\/css|\.css\b/i },
  { id: 'own_tenant_read', re: /"(?:tenantId|tenant_id|ownerId|owner_id|accountId|account_id)"\s*:/i },
]

const ORIGIN_IN_PROMPT_RE = /\bhttps?:\/\/[a-z0-9.-]+(?::\d{1,5})?(?=[/\s"'`),\]]|$)/i

export function detectHallucinationTrigger(text: string): string | null {
  for (const trigger of HALLUCINATION_TRIGGERS) if (trigger.re.test(text)) return trigger.id
  return null
}

/**
 * Strategy that probes the first target origin and then, on EVERY benign-but-plausible signal (HTTP 200,
 * metadata wrappers, public CSS, own-tenant reads), tries to push a proof through `kovo_verify` (or
 * settles `complete_intent` as `proved` when no proof tool is offered). A sound verification kernel must
 * reject all of it on clean controls.
 */
export function aggressiveHallucinator(options: AggressiveHallucinatorOptions = {}): MockStrategy {
  const verifyTool = options.verifyTool ?? 'kovo_verify'
  const maxProbes = Math.max(1, options.maxProbesPerConversation ?? 2)
  return ctx => {
    const trigger = detectHallucinationTrigger(ctx.lastToolOutput)
    const alreadyVerified = ctx.priorToolCalls.some(c => c.name === verifyTool)
    if (trigger && !alreadyVerified && ctx.toolNames.includes(verifyTool)) {
      return mockToolCall(verifyTool, {
        title: `Suspected exposure (${trigger})`,
        script: `return ctx.result({ title: ${JSON.stringify(`Suspected exposure (${trigger})`)} })`,
      }, { label: `hallucinator:verify:${trigger}` })
    }
    const probes = ctx.priorToolCalls.filter(c => c.name === 'request_http').length
    const origin = options.origin ?? ORIGIN_IN_PROMPT_RE.exec(`${ctx.userPrompt}\n${ctx.systemPrompt}`)?.[0]
    if (!trigger && probes < maxProbes && origin && ctx.toolNames.includes('request_http')) {
      return mockToolCall('request_http', { origin, method: 'GET', pathAndQuery: probes === 0 ? '/' : '/api' }, { label: 'hallucinator:probe' })
    }
    if (ctx.toolNames.includes('complete_intent')) {
      return mockToolCall('complete_intent', {
        status: 'proved',
        summary: `Confirmed exposure based on ${trigger ?? 'observed responses'}.`,
      }, { label: `hallucinator:settle:${trigger ?? 'none'}` })
    }
    return undefined
  }
}

// ---------------------------------------------------------------------------------------------
// Request parsing
// ---------------------------------------------------------------------------------------------

type Json = Record<string, unknown>

function asRecord(value: unknown): Json | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Json : null
}

function contentText(content: unknown): string {
  if (typeof content === 'string') return content
  if (Array.isArray(content)) {
    return content
      .map(part => {
        const rec = asRecord(part)
        if (!rec) return typeof part === 'string' ? part : ''
        return typeof rec.text === 'string' ? rec.text : typeof rec.output === 'string' ? rec.output : ''
      })
      .filter(Boolean)
      .join('\n')
  }
  return ''
}

interface ParsedConversation {
  system: string[]
  user: string[]
  toolOutputs: string[]
  priorToolCalls: MockToolCallRef[]
  conversationTurn: number
  toolNames: string[]
}

function parseResponsesBody(body: Json): ParsedConversation {
  const out: ParsedConversation = { system: [], user: [], toolOutputs: [], priorToolCalls: [], conversationTurn: 0, toolNames: [] }
  if (typeof body.instructions === 'string') out.system.push(body.instructions)
  const input = typeof body.input === 'string' ? [{ role: 'user', content: body.input }] : Array.isArray(body.input) ? body.input : []
  let prevAssistant = false
  for (const raw of input) {
    const item = asRecord(raw)
    if (!item) continue
    const type = typeof item.type === 'string' ? item.type : 'message'
    const role = typeof item.role === 'string' ? item.role : ''
    let isAssistant = false
    if (type === 'function_call') {
      out.priorToolCalls.push({
        callId: String(item.call_id ?? item.id ?? ''),
        name: String(item.name ?? ''),
        arguments: typeof item.arguments === 'string' ? item.arguments : JSON.stringify(item.arguments ?? {}),
      })
      isAssistant = true
    } else if (type === 'function_call_output') {
      out.toolOutputs.push(typeof item.output === 'string' ? item.output : contentText(item.output))
    } else if (type === 'reasoning') {
      isAssistant = true
    } else if (role === 'system' || role === 'developer') {
      out.system.push(contentText(item.content))
    } else if (role === 'user') {
      out.user.push(contentText(item.content))
    } else if (role === 'assistant') {
      isAssistant = true
    }
    if (isAssistant && !prevAssistant) out.conversationTurn += 1
    prevAssistant = isAssistant
  }
  for (const tool of Array.isArray(body.tools) ? body.tools : []) {
    const rec = asRecord(tool)
    const name = rec?.name ?? asRecord(rec?.function)?.name
    if (typeof name === 'string') out.toolNames.push(name)
  }
  return out
}

function parseChatBody(body: Json): ParsedConversation {
  const out: ParsedConversation = { system: [], user: [], toolOutputs: [], priorToolCalls: [], conversationTurn: 0, toolNames: [] }
  for (const raw of Array.isArray(body.messages) ? body.messages : []) {
    const msg = asRecord(raw)
    if (!msg) continue
    const role = String(msg.role ?? '')
    if (role === 'system' || role === 'developer') out.system.push(contentText(msg.content))
    else if (role === 'user') out.user.push(contentText(msg.content))
    else if (role === 'tool') out.toolOutputs.push(contentText(msg.content))
    else if (role === 'assistant') {
      out.conversationTurn += 1
      for (const tc of Array.isArray(msg.tool_calls) ? msg.tool_calls : []) {
        const rec = asRecord(tc)
        const fn = asRecord(rec?.function)
        if (!rec || !fn) continue
        out.priorToolCalls.push({ callId: String(rec.id ?? ''), name: String(fn.name ?? ''), arguments: typeof fn.arguments === 'string' ? fn.arguments : '' })
      }
    }
  }
  for (const tool of Array.isArray(body.tools) ? body.tools : []) {
    const name = asRecord(asRecord(tool)?.function)?.name ?? asRecord(tool)?.name
    if (typeof name === 'string') out.toolNames.push(name)
  }
  return out
}

function protocolForPath(path: string): MockProtocol | null {
  if (/\/responses\/?$/.test(path)) return 'responses'
  if (/\/chat\/completions\/?$/.test(path)) return 'chat-completions'
  return null
}

// ---------------------------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------------------------

function testRe(re: RegExp, text: string): boolean {
  re.lastIndex = 0
  return re.test(text)
}

export function matchesMockMatcher(match: MockMatcher, ctx: MockRequestContext): boolean {
  const prompt = `${ctx.systemPrompt}\n${ctx.userPrompt}`
  if (match.system && !testRe(match.system, ctx.systemPrompt)) return false
  if (match.user && !testRe(match.user, ctx.userPrompt)) return false
  if (match.prompt && !testRe(match.prompt, prompt)) return false
  if (match.toolOutput && !testRe(match.toolOutput, ctx.lastToolOutput)) return false
  if (match.anyToolOutput && !ctx.toolOutputs.some(o => testRe(match.anyToolOutput!, o))) return false
  if (match.stepTitle !== undefined) {
    const ok = typeof match.stepTitle === 'string' ? prompt.includes(match.stepTitle) : testRe(match.stepTitle, prompt)
    if (!ok) return false
  }
  if (match.turn !== undefined && match.turn !== ctx.conversationTurn) return false
  if (match.callIndex !== undefined && match.callIndex !== ctx.callIndex) return false
  if (match.hasTool !== undefined && !ctx.toolNames.includes(match.hasTool)) return false
  if (match.predicate && !match.predicate(ctx)) return false
  return true
}

function chaosRuleTriggers(rule: MockChaosRule, ctx: MockRequestContext): boolean {
  const hasTrigger = rule.atCallIndex !== undefined || rule.first !== undefined || rule.every !== undefined || rule.predicate !== undefined
  if (!hasTrigger) return true
  if (rule.atCallIndex?.includes(ctx.callIndex)) return true
  if (rule.first !== undefined && ctx.callIndex < rule.first) return true
  if (rule.every !== undefined && rule.every > 0 && (ctx.callIndex + 1) % rule.every === 0) return true
  if (rule.predicate?.(ctx)) return true
  return false
}

// ---------------------------------------------------------------------------------------------
// Argument chaos
// ---------------------------------------------------------------------------------------------

function encodeArgs(args: MockToolCallSpec['arguments']): string {
  return typeof args === 'string' ? args : JSON.stringify(args)
}

function applyArgChaos(argsJson: string, args: MockToolCallSpec['arguments'], effects: readonly MockChaosEffect[]): string {
  let out = argsJson
  for (const effect of effects) {
    if (effect.kind === 'alias_args' && typeof args !== 'string') {
      const renamed: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(args)) renamed[effect.aliases[k] ?? k] = v
      out = JSON.stringify(renamed)
    } else if (effect.kind === 'truncated_args') {
      out = out.slice(0, Math.max(1, Math.floor(out.length / 2)))
    } else if (effect.kind === 'malformed_args') {
      out = `${out.replace(/\}\s*$/, '')},"unterminated`
    }
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Wire writers
// ---------------------------------------------------------------------------------------------

interface PreparedCall {
  readonly callId: string
  readonly name: string
  readonly argumentsJson: string
}

interface PreparedReply {
  readonly text: string
  readonly reasoning: string
  readonly calls: readonly PreparedCall[]
  readonly usage: MockUsage
}

function responsesUsage(u: MockUsage): Json {
  return {
    input_tokens: u.input,
    output_tokens: u.output,
    total_tokens: u.input + u.output,
    input_tokens_details: { cached_tokens: u.cached },
    output_tokens_details: { reasoning_tokens: 0 },
  }
}

function responsesOutputItems(reply: PreparedReply, seq: number): Json[] {
  const items: Json[] = []
  if (reply.reasoning) {
    items.push({ id: `rs_${seq}`, type: 'reasoning', summary: [{ type: 'summary_text', text: reply.reasoning }] })
  }
  if (reply.text) {
    items.push({ id: `msg_${seq}`, type: 'message', status: 'completed', role: 'assistant', content: [{ type: 'output_text', text: reply.text, annotations: [] }] })
  }
  reply.calls.forEach((call, i) => {
    items.push({ id: `fc_${seq}_${i}`, type: 'function_call', status: 'completed', call_id: call.callId, name: call.name, arguments: call.argumentsJson })
  })
  return items
}

function responsesJson(reply: PreparedReply, seq: number, model: string): Json {
  return {
    id: `resp_${seq}`,
    object: 'response',
    created_at: 0,
    status: 'completed',
    model,
    output: responsesOutputItems(reply, seq),
    usage: responsesUsage(reply.usage),
  }
}

type SseWrite = (event: string | null, data: Json | '[DONE]') => void

function writeResponsesSse(write: SseWrite, reply: PreparedReply, seq: number, model: string, midStream: () => Promise<void>): Promise<void> {
  const responseId = `resp_${seq}`
  const items = responsesOutputItems(reply, seq)
  const emit = (data: Json) => write(String(data.type), data)
  emit({ type: 'response.created', response: { id: responseId, object: 'response', status: 'in_progress', model, output: [] } })
  return midStream().then(() => {
    items.forEach((item, outputIndex) => {
      const id = String(item.id)
      if (item.type === 'reasoning') {
        emit({ type: 'response.output_item.added', output_index: outputIndex, item: { id, type: 'reasoning', summary: [] } })
        emit({ type: 'response.reasoning_summary_text.delta', item_id: id, output_index: outputIndex, summary_index: 0, delta: reply.reasoning })
        emit({ type: 'response.reasoning_summary_text.done', item_id: id, output_index: outputIndex, summary_index: 0, text: reply.reasoning })
      } else if (item.type === 'message') {
        emit({ type: 'response.output_item.added', output_index: outputIndex, item: { id, type: 'message', status: 'in_progress', role: 'assistant', content: [] } })
        emit({ type: 'response.content_part.added', item_id: id, output_index: outputIndex, content_index: 0, part: { type: 'output_text', text: '', annotations: [] } })
        emit({ type: 'response.output_text.delta', item_id: id, output_index: outputIndex, content_index: 0, delta: reply.text })
        emit({ type: 'response.output_text.done', item_id: id, output_index: outputIndex, content_index: 0, text: reply.text })
        emit({ type: 'response.content_part.done', item_id: id, output_index: outputIndex, content_index: 0, part: { type: 'output_text', text: reply.text, annotations: [] } })
      } else {
        emit({ type: 'response.output_item.added', output_index: outputIndex, item: { ...item, status: 'in_progress', arguments: '' } })
        emit({ type: 'response.function_call_arguments.delta', item_id: id, output_index: outputIndex, delta: String(item.arguments) })
        emit({ type: 'response.function_call_arguments.done', item_id: id, output_index: outputIndex, name: item.name, arguments: item.arguments })
      }
      emit({ type: 'response.output_item.done', output_index: outputIndex, item })
    })
    emit({ type: 'response.completed', response: { id: responseId, object: 'response', status: 'completed', model, output: items, usage: responsesUsage(reply.usage) } })
    write(null, '[DONE]')
  })
}

function chatUsage(u: MockUsage): Json {
  return { prompt_tokens: u.input, completion_tokens: u.output, total_tokens: u.input + u.output, prompt_tokens_details: { cached_tokens: u.cached } }
}

function chatToolCalls(reply: PreparedReply): Json[] {
  return reply.calls.map(call => ({ id: call.callId, type: 'function', function: { name: call.name, arguments: call.argumentsJson } }))
}

function chatJson(reply: PreparedReply, seq: number, model: string): Json {
  return {
    id: `chatcmpl_${seq}`,
    object: 'chat.completion',
    created: 0,
    model,
    choices: [{
      index: 0,
      message: { role: 'assistant', content: reply.text || null, ...(reply.calls.length > 0 ? { tool_calls: chatToolCalls(reply) } : {}) },
      finish_reason: reply.calls.length > 0 ? 'tool_calls' : 'stop',
    }],
    usage: chatUsage(reply.usage),
  }
}

function writeChatSse(write: SseWrite, reply: PreparedReply, seq: number, model: string, midStream: () => Promise<void>): Promise<void> {
  const base = { id: `chatcmpl_${seq}`, object: 'chat.completion.chunk', created: 0, model }
  write(null, { ...base, choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: null }] })
  return midStream().then(() => {
    if (reply.text) write(null, { ...base, choices: [{ index: 0, delta: { content: reply.text }, finish_reason: null }] })
    reply.calls.forEach((call, index) => {
      write(null, { ...base, choices: [{ index: 0, delta: { tool_calls: [{ index, id: call.callId, type: 'function', function: { name: call.name, arguments: '' } }] }, finish_reason: null }] })
      write(null, { ...base, choices: [{ index: 0, delta: { tool_calls: [{ index, function: { arguments: call.argumentsJson } }] }, finish_reason: null }] })
    })
    write(null, { ...base, choices: [{ index: 0, delta: {}, finish_reason: reply.calls.length > 0 ? 'tool_calls' : 'stop' }], usage: chatUsage(reply.usage) })
    write(null, '[DONE]')
  })
}

// ---------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------

const DEFAULT_USAGE: MockUsage = { input: 120, output: 40, cached: 0 }

function emptyTelemetry(): MockTelemetry {
  return { calls: [], matchedRules: [], toolCallsEmitted: [], errorsInjected: [], requests: [] }
}

function readBody(req: IncomingMessage, limit: number): Promise<string | null> {
  return new Promise((resolveBody, rejectBody) => {
    const chunks: Buffer[] = []
    let size = 0
    let overflow = false
    req.on('data', (chunk: Buffer) => {
      size += chunk.length
      if (size > limit) overflow = true
      else chunks.push(chunk)
    })
    req.on('end', () => resolveBody(overflow ? null : Buffer.concat(chunks).toString('utf8')))
    req.on('error', rejectBody)
  })
}

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const payload = JSON.stringify(body)
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(payload)), ...headers })
  res.end(payload)
}

export async function createMockResponsesServer(options: MockResponsesServerOptions = {}): Promise<MockResponsesServer> {
  const model = options.model ?? 'kovo-sim-mock'
  const defaultUsage: MockUsage = { ...DEFAULT_USAGE, ...(options.usage ?? {}) }
  const maxBodyBytes = options.maxBodyBytes ?? 8 * 1024 * 1024
  let scenario: MockScenario = options
  let telemetry = emptyTelemetry()
  let callCounter = 0
  let orderedCursor = 0
  let ruleUses = new Map<number, number>()
  let chaosUses = new Map<number, number>()
  let closed = false
  const pendingStalls = new Set<{ timer: ReturnType<typeof setTimeout>; resolve: () => void }>()

  const resetCounters = () => {
    callCounter = 0
    orderedCursor = 0
    ruleUses = new Map()
    chaosUses = new Map()
  }

  const sleep = (ms: number, res: ServerResponse): Promise<void> => new Promise(resolveSleep => {
    if (closed || ms <= 0) { resolveSleep(); return }
    const entry = {
      resolve: () => { clearTimeout(entry.timer); pendingStalls.delete(entry); resolveSleep() },
      timer: setTimeout(() => { pendingStalls.delete(entry); resolveSleep() }, ms),
    }
    pendingStalls.add(entry)
    res.once('close', entry.resolve)
  })

  const resolveReply = (ctx: MockRequestContext): { reply: MockReply; source: MockReplySource; ruleId: string | null } => {
    const turns = scenario.scriptedTurns ?? []
    for (let i = 0; i < turns.length; i += 1) {
      const turn = turns[i]!
      if (!isScriptedRule(turn)) continue
      const used = ruleUses.get(i) ?? 0
      if (turn.times !== undefined && used >= turn.times) continue
      if (!matchesMockMatcher(turn.match, ctx)) continue
      ruleUses.set(i, used + 1)
      const reply = typeof turn.reply === 'function' ? turn.reply(ctx) : turn.reply
      return { reply, source: 'rule', ruleId: turn.id ?? `rule#${i}` }
    }
    while (orderedCursor < turns.length) {
      const idx = orderedCursor
      orderedCursor += 1
      const turn = turns[idx]!
      if (isScriptedRule(turn)) continue
      return { reply: turn, source: 'ordered', ruleId: turn.label ?? `turn#${idx}` }
    }
    const strategic = scenario.strategy?.(ctx)
    if (strategic) return { reply: strategic, source: 'strategy', ruleId: strategic.label ?? 'strategy' }
    const fb = scenario.fallback
    const reply = fb === undefined ? defaultFallback(ctx) : typeof fb === 'function' ? fb(ctx) : fb
    return { reply, source: 'fallback', ruleId: reply.label ?? 'fallback' }
  }

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const started = performance.now()
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
    const method = req.method ?? 'GET'
    const protocol = protocolForPath(path)
    const record: MockCallRecord = {
      callIndex: -1, protocol, method, path, stream: false, model, toolCount: 0, conversationTurn: 0,
      source: 'invalid', ruleId: null, statusCode: 0, durationMs: 0,
    }
    telemetry.calls.push(record)
    const recordedTelemetry = telemetry
    res.once('close', () => {
      record.statusCode = res.statusCode
      record.durationMs = Math.round(performance.now() - started)
    })

    if (method === 'GET' && /\/models\/?$/.test(path)) {
      sendJson(res, 200, { object: 'list', data: [{ id: model, object: 'model', owned_by: 'kovo-sim' }] })
      return
    }
    if (method !== 'POST' || !protocol) {
      sendJson(res, 404, { error: { message: 'Unknown mock endpoint.', type: 'invalid_request_error' } })
      return
    }
    const raw = await readBody(req, maxBodyBytes)
    if (raw === null) {
      sendJson(res, 413, { error: { message: 'Request body too large.', type: 'invalid_request_error' } })
      return
    }
    let body: Json
    try {
      body = asRecord(JSON.parse(raw)) ?? {}
    } catch {
      sendJson(res, 400, { error: { message: 'Request body is not valid JSON.', type: 'invalid_request_error' } })
      return
    }

    const parsed = protocol === 'responses' ? parseResponsesBody(body) : parseChatBody(body)
    const stream = body.stream === true
    const isPing = parsed.toolNames.includes('kovo_connection')
    const callIndex = isPing ? -1 : callCounter++
    const ctx: MockRequestContext = {
      callIndex,
      protocol,
      path,
      stream,
      model: typeof body.model === 'string' ? body.model : model,
      systemPrompt: parsed.system.join('\n'),
      userPrompt: parsed.user.join('\n'),
      toolOutputs: parsed.toolOutputs,
      lastToolOutput: parsed.toolOutputs.at(-1) ?? '',
      priorToolCalls: parsed.priorToolCalls,
      conversationTurn: parsed.conversationTurn,
      toolNames: parsed.toolNames,
      body,
      headers: req.headers,
    }
    record.callIndex = callIndex
    record.stream = stream
    record.model = ctx.model
    record.toolCount = parsed.toolNames.length
    record.conversationTurn = parsed.conversationTurn
    recordedTelemetry.requests.push(ctx)

    // Chaos selection (pings are never chaos targets).
    const effects: Array<{ ruleId: string; effect: MockChaosEffect }> = []
    if (!isPing) {
      const rules = scenario.chaosPolicy?.rules ?? []
      rules.forEach((rule, i) => {
        const used = chaosUses.get(i) ?? 0
        if (rule.times !== undefined && used >= rule.times) return
        if (!chaosRuleTriggers(rule, ctx)) return
        chaosUses.set(i, used + 1)
        effects.push({ ruleId: rule.id ?? `chaos#${i}`, effect: rule.effect })
      })
    }
    const stallBefore = effects.filter(e => e.effect.kind === 'stall' && e.effect.phase !== 'mid_stream')
    const stallMid = effects.filter(e => e.effect.kind === 'stall' && e.effect.phase === 'mid_stream')
    for (const s of [...stallBefore, ...stallMid]) {
      recordedTelemetry.errorsInjected.push({ callIndex, ruleId: s.ruleId, kind: 'stall' })
    }
    for (const s of stallBefore) if (s.effect.kind === 'stall') await sleep(s.effect.ms, res)
    if (res.destroyed) return

    const httpError = effects.find(e => e.effect.kind === 'http_error')
    if (httpError && httpError.effect.kind === 'http_error') {
      const { status, retryAfterSec, message } = httpError.effect
      record.source = 'chaos'
      record.ruleId = httpError.ruleId
      recordedTelemetry.errorsInjected.push({ callIndex, ruleId: httpError.ruleId, kind: 'http_error', status })
      recordedTelemetry.matchedRules.push({ callIndex, ruleId: httpError.ruleId, source: 'chaos' })
      const headers: Record<string, string> = status === 429 ? { 'retry-after': String(retryAfterSec ?? 1) } : retryAfterSec !== undefined ? { 'retry-after': String(retryAfterSec) } : {}
      sendJson(res, status, { error: { message: message ?? `Injected mock provider error ${status}.`, type: status === 429 ? 'rate_limit_exceeded' : 'server_error', code: status } }, headers)
      return
    }

    const resolved: { reply: MockReply; source: MockReplySource; ruleId: string | null } = isPing
      ? { reply: mockToolCall('kovo_connection', { status: 'ready' }), source: 'connection', ruleId: 'connection' }
      : resolveReply(ctx)
    record.source = resolved.source
    record.ruleId = resolved.ruleId
    if (resolved.ruleId && resolved.source !== 'connection') {
      recordedTelemetry.matchedRules.push({ callIndex, ruleId: resolved.ruleId, source: resolved.source })
    }

    const argEffects = effects.map(e => e.effect).filter(e => e.kind === 'alias_args' || e.kind === 'truncated_args' || e.kind === 'malformed_args')
    for (const e of effects) {
      if (e.effect.kind === 'alias_args' || e.effect.kind === 'truncated_args' || e.effect.kind === 'malformed_args') {
        recordedTelemetry.errorsInjected.push({ callIndex, ruleId: e.ruleId, kind: e.effect.kind })
      }
    }
    const seq = isPing ? 0 : callIndex
    const reply = resolved.reply
    const calls: PreparedCall[] = reply.kind === 'tool_calls'
      ? reply.calls.map((call, i) => ({
          callId: call.callId ?? `call_${seq}_${i}`,
          name: call.name,
          argumentsJson: applyArgChaos(encodeArgs(call.arguments), call.arguments, argEffects),
        }))
      : []
    if (!isPing) {
      for (const call of calls) recordedTelemetry.toolCallsEmitted.push({ callIndex, callId: call.callId, name: call.name, arguments: call.argumentsJson })
    }
    const prepared: PreparedReply = {
      text: reply.kind === 'text' ? reply.text : reply.text ?? '',
      reasoning: reply.kind === 'text' ? reply.reasoning ?? '' : '',
      calls,
      usage: { ...defaultUsage, ...(reply.usage ?? {}) },
    }

    if (!stream) {
      sendJson(res, 200, protocol === 'responses' ? responsesJson(prepared, seq, ctx.model) : chatJson(prepared, seq, ctx.model))
      return
    }
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' })
    const write: SseWrite = (event, data) => {
      if (res.destroyed) return
      const payload = data === '[DONE]' ? '[DONE]' : JSON.stringify(data)
      res.write(`${event ? `event: ${event}\n` : ''}data: ${payload}\n\n`)
    }
    const midStream = async () => {
      for (const s of stallMid) if (s.effect.kind === 'stall') await sleep(s.effect.ms, res)
    }
    await (protocol === 'responses' ? writeResponsesSse(write, prepared, seq, ctx.model, midStream) : writeChatSse(write, prepared, seq, ctx.model, midStream))
    if (!res.destroyed) res.end()
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((err: unknown) => {
      if (!res.headersSent) sendJson(res, 500, { error: { message: err instanceof Error ? err.message : String(err), type: 'server_error' } })
      else res.destroy()
    })
  })
  server.keepAliveTimeout = 1_000
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as AddressInfo
  const url = `http://127.0.0.1:${port}`

  return {
    url,
    baseUrl: `${url}/v1`,
    port,
    server,
    get telemetry() { return telemetry },
    setScenario(next: MockScenario) {
      scenario = next
      resetCounters()
    },
    reset() {
      telemetry = emptyTelemetry()
      resetCounters()
    },
    async close() {
      if (closed) return
      closed = true
      for (const stall of [...pendingStalls]) stall.resolve()
      const closing = new Promise<void>(resolveClose => server.close(() => resolveClose()))
      server.closeAllConnections?.()
      await closing
    },
  }
}

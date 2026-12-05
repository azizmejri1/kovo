/**
 * Spec-exact OpenAI `/v1/responses` SSE serializer + 3-layer fault executor for Synth-LLM.
 *
 *   L1 HTTP:  429 (numeric / HTTP-date `Retry-After`), 429 quota body, 400 reasoning-unsupported, 502/503,
 *             non-SSE 200, before-headers TTFB stall.
 *   L2 SSE:   byte / UTF-8 / CRLF frame splits, `:comment` keepalives, mid-stream idle stall, `response.incomplete`
 *             (`max_output_tokens`) truncated tool JSON, mid-stream `response.failed` / `error`, premature TCP reset,
 *             illegal post-terminal data frame.
 *   (L3 argument faults are applied by `schema-synth.mutateToolCalls` before serialization.)
 */
import { createHash } from 'node:crypto'
import type { ServerResponse } from 'node:http'
import type {
  HttpFault,
  JsonRecord,
  SseFault,
  SynthKvConfig,
  SynthKvMode,
  SynthToolCall,
} from './types.ts'

export interface WireUsage {
  readonly input: number
  readonly output: number
  readonly cached: number
  /** Anthropic-style breakpoint cache counters (serialized only when defined). */
  readonly cacheRead?: number
  readonly cacheWrite?: number
}

export interface PreparedCall {
  readonly callId: string
  readonly itemId: string
  readonly name: string
  readonly argumentsJson: string
}

export interface WireReply {
  readonly responseId: string
  readonly model: string
  readonly text: string
  /** Optional reasoning summary, serialized as a leading `reasoning` output item. */
  readonly reasoning?: string
  readonly calls: readonly PreparedCall[]
  readonly usage: WireUsage
}

export type Sleep = (ms: number) => Promise<void>

/** Assign paired `call_<n>` / `fc_<n>` ids (explicit call ids win, e.g. duplicate-id faults). */
export function prepareCalls(calls: readonly SynthToolCall[], seq: number): PreparedCall[] {
  return calls.map((call, i) => ({
    callId: call.callId ?? `call_${seq}_${i}`,
    itemId: `fc_${seq}_${i}`,
    name: call.name,
    argumentsJson:
      typeof call.arguments === 'string' ? call.arguments : JSON.stringify(call.arguments),
  }))
}

function usageJson(u: WireUsage): JsonRecord {
  return {
    input_tokens: u.input,
    output_tokens: u.output,
    total_tokens: u.input + u.output,
    input_tokens_details: { cached_tokens: u.cached },
    output_tokens_details: { reasoning_tokens: 0 },
    ...(u.cacheRead === undefined ? {} : { cache_read_input_tokens: u.cacheRead }),
    ...(u.cacheWrite === undefined ? {} : { cache_creation_input_tokens: u.cacheWrite }),
  }
}

function outputItems(reply: WireReply, truncateArgs: boolean): JsonRecord[] {
  const items: JsonRecord[] = []
  if (reply.reasoning) {
    const summary = [{ type: 'summary_text', text: reply.reasoning }]
    items.push({ id: `rs_${reply.responseId}`, type: 'reasoning', summary })
  }
  if (reply.text) {
    const content = [{ type: 'output_text', text: reply.text, annotations: [] }]
    items.push({
      id: `msg_${reply.responseId}`,
      type: 'message',
      status: 'completed',
      role: 'assistant',
      content,
    })
  }
  for (const c of reply.calls) {
    const args = truncateArgs
      ? c.argumentsJson.slice(0, Math.max(1, c.argumentsJson.length >> 1))
      : c.argumentsJson
    items.push({
      id: c.itemId,
      type: 'function_call',
      status: 'completed',
      call_id: c.callId,
      name: c.name,
      arguments: args,
    })
  }
  return items
}

function frame(data: JsonRecord): string {
  return `event: ${String(data.type)}\ndata: ${JSON.stringify(data)}\n\n`
}

/** Split a string into `n` roughly equal chunks (arbitrary-chunked deltas). */
export function chunkString(text: string, n: number): string[] {
  const parts = Math.max(1, Math.min(n, text.length || 1))
  const size = Math.ceil(text.length / parts) || 1
  const out: string[] = []
  for (let i = 0; i < text.length; i += size) out.push(text.slice(i, i + size))
  return out.length > 0 ? out : ['']
}

export type SseTerminal = 'completed' | 'incomplete'

/** Build the ordered SSE frames for one reply (no transport faults applied). */
export function buildSseFrames(
  reply: WireReply,
  opts: { deltaChunks?: number; terminal?: SseTerminal } = {},
): string[] {
  const terminal = opts.terminal ?? 'completed'
  const truncate = terminal === 'incomplete'
  const items = outputItems(reply, truncate)
  const base = { id: reply.responseId, object: 'response', model: reply.model }
  const frames = [
    frame({ type: 'response.created', response: { ...base, status: 'in_progress', output: [] } }),
  ]
  items.forEach((item, outputIndex) => {
    const id = String(item.id)
    if (item.type === 'reasoning') {
      const text = reply.reasoning ?? ''
      const at = { item_id: id, output_index: outputIndex, summary_index: 0 }
      frames.push(
        frame({
          type: 'response.output_item.added',
          output_index: outputIndex,
          item: { id, type: 'reasoning', summary: [] },
        }),
      )
      frames.push(frame({ type: 'response.reasoning_summary_text.delta', ...at, delta: text }))
      frames.push(frame({ type: 'response.reasoning_summary_text.done', ...at, text }))
    } else if (item.type === 'message') {
      frames.push(
        frame({
          type: 'response.output_item.added',
          output_index: outputIndex,
          item: { ...item, status: 'in_progress', content: [] },
        }),
      )
      const part = { type: 'output_text', text: '', annotations: [] }
      frames.push(
        frame({
          type: 'response.content_part.added',
          item_id: id,
          output_index: outputIndex,
          content_index: 0,
          part,
        }),
      )
      for (const delta of chunkString(reply.text, opts.deltaChunks ?? 1)) {
        frames.push(
          frame({
            type: 'response.output_text.delta',
            item_id: id,
            output_index: outputIndex,
            content_index: 0,
            delta,
          }),
        )
      }
      frames.push(
        frame({
          type: 'response.output_text.done',
          item_id: id,
          output_index: outputIndex,
          content_index: 0,
          text: reply.text,
        }),
      )
      const donePart = { ...part, text: reply.text }
      frames.push(
        frame({
          type: 'response.content_part.done',
          item_id: id,
          output_index: outputIndex,
          content_index: 0,
          part: donePart,
        }),
      )
    } else {
      frames.push(
        frame({
          type: 'response.output_item.added',
          output_index: outputIndex,
          item: { ...item, status: 'in_progress', arguments: '' },
        }),
      )
      for (const delta of chunkString(String(item.arguments), opts.deltaChunks ?? 1)) {
        frames.push(
          frame({
            type: 'response.function_call_arguments.delta',
            item_id: id,
            output_index: outputIndex,
            delta,
          }),
        )
      }
      if (truncate) return
      frames.push(
        frame({
          type: 'response.function_call_arguments.done',
          item_id: id,
          output_index: outputIndex,
          name: item.name,
          arguments: item.arguments,
        }),
      )
    }
    frames.push(frame({ type: 'response.output_item.done', output_index: outputIndex, item }))
  })
  if (truncate) {
    const incomplete = {
      ...base,
      status: 'incomplete',
      incomplete_details: { reason: 'max_output_tokens' },
      output: items,
      usage: usageJson(reply.usage),
    }
    frames.push(frame({ type: 'response.incomplete', response: incomplete }))
  } else {
    frames.push(
      frame({
        type: 'response.completed',
        response: { ...base, status: 'completed', output: items, usage: usageJson(reply.usage) },
      }),
    )
  }
  frames.push('data: [DONE]\n\n')
  return frames
}

/** Non-streaming `/v1/responses` JSON body. */
export function responsesJson(reply: WireReply): JsonRecord {
  return {
    id: reply.responseId,
    object: 'response',
    created_at: 0,
    status: 'completed',
    model: reply.model,
    output: outputItems(reply, false),
    usage: usageJson(reply.usage),
  }
}

export function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': String(Buffer.byteLength(payload)),
    ...headers,
  })
  res.end(payload)
}

/** Execute an L1 HTTP fault. Returns `'continue'` when the fault only delays (TTFB stall) and the reply proceeds. */
export async function executeHttpFault(
  res: ServerResponse,
  fault: HttpFault,
  sleep: Sleep,
): Promise<'handled' | 'continue'> {
  const err = (message: string, type: string, code: string | number) => ({
    error: { message, type, code },
  })
  switch (fault.kind) {
    case 'ttfb_stall':
      await sleep(fault.ms)
      return 'continue'
    case 'http_429': {
      const retryAfter =
        fault.retryAfter === 'numeric'
          ? String(fault.seconds)
          : new Date(Date.now() + fault.seconds * 1000).toUTCString()
      sendJson(res, 429, err('Synth rate limit.', 'rate_limit_exceeded', 'rate_limit_exceeded'), {
        'retry-after': retryAfter,
      })
      return 'handled'
    }
    case 'http_429_quota':
      sendJson(
        res,
        429,
        err('Synth quota exhausted for this key.', 'insufficient_quota', 'insufficient_quota'),
      )
      return 'handled'
    case 'http_400_reasoning':
      sendJson(
        res,
        400,
        err(
          'Synth: reasoning is not supported by this model.',
          'invalid_request_error',
          'unsupported_parameter',
        ),
      )
      return 'handled'
    case 'http_5xx':
      sendJson(
        res,
        fault.status,
        err(`Synth upstream ${fault.status}.`, 'server_error', fault.status),
      )
      return 'handled'
    case 'non_sse_200':
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end('<html><body>synth gateway page</body></html>')
      return 'handled'
  }
}

export interface SseWriteResult {
  readonly frames: number
  readonly completed: boolean
}

function writeBytes(res: ServerResponse, text: string, chunkBytes: number): void {
  const buf = Buffer.from(text, 'utf8')
  for (let i = 0; i < buf.length; i += chunkBytes) res.write(buf.subarray(i, i + chunkBytes))
}

/** Stream one reply as SSE, applying an optional L2 framing fault. */
export async function writeSseReply(
  res: ServerResponse,
  reply: WireReply,
  fault: SseFault | undefined,
  opts: { sleep: Sleep; deltaChunks?: number },
): Promise<SseWriteResult> {
  const terminal: SseTerminal = fault?.kind === 'incomplete_truncated' ? 'incomplete' : 'completed'
  const frames = buildSseFrames(reply, { deltaChunks: opts.deltaChunks ?? 1, terminal })
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
    connection: 'keep-alive',
  })
  const kind = fault?.kind
  if (kind === 'midstream_failed' || kind === 'midstream_error' || kind === 'tcp_reset') {
    for (const f of frames.slice(0, 2)) res.write(f)
    if (kind === 'tcp_reset') {
      res.socket?.destroy()
      return { frames: 2, completed: false }
    }
    const failure =
      kind === 'midstream_failed'
        ? {
            type: 'response.failed',
            response: {
              id: reply.responseId,
              status: 'failed',
              error: { code: 'server_error', message: 'Synth mid-stream failure.' },
            },
          }
        : {
            type: 'error',
            code: 'server_error',
            message: 'Synth mid-stream error event.',
            param: null,
          }
    res.end(frame(failure))
    return { frames: 3, completed: false }
  }
  if (kind === 'split_frames') {
    const body = fault!.mode === 'crlf' ? frames.join('').split('\n').join('\r\n') : frames.join('')
    writeBytes(res, body, fault!.mode === 'utf8' ? 3 : 7)
  } else if (kind === 'idle_stall') {
    for (const f of frames.slice(0, 2)) res.write(f)
    await opts.sleep(fault!.ms)
    if (res.destroyed) return { frames: 2, completed: false }
    for (const f of frames.slice(2)) res.write(f)
  } else if (kind === 'post_terminal_frame') {
    for (const f of frames.slice(0, -1)) res.write(f)
    res.write(
      frame({
        type: 'response.output_text.delta',
        item_id: 'msg_post_terminal',
        output_index: 0,
        content_index: 0,
        delta: 'x',
      }),
    )
    res.write(frames.at(-1)!)
  } else {
    for (const f of frames) {
      res.write(f)
      if (kind === 'keepalive_comments') res.write(': synth keepalive\n\n')
    }
  }
  res.end()
  return { frames: frames.length, completed: terminal === 'completed' }
}

// ---------------------------------------------------------------------------------------------------------------
// Realistic-KV simulation (deterministic, structural: serialized JSON segments only)
// ---------------------------------------------------------------------------------------------------------------

/** Anthropic's documented limits: 4 explicit breakpoints, 20-block lookback per breakpoint. */
export const KV_MAX_BREAKPOINTS = 4
export const KV_LOOKBACK_BLOCKS = 20
const DEFAULT_KV_BLOCK_TOKENS = 64
const DEFAULT_KV_CHARS_PER_TOKEN = 4

interface KvSegment {
  readonly text: string
  readonly breakpoint: boolean
}

export type KvOutcome =
  | {
      readonly kind: 'ok'
      readonly mode: Exclude<SynthKvMode, 'auto'>
      readonly inputTokens: number
      readonly cachedTokens: number
      readonly cacheWriteTokens: number
      readonly invalidated: boolean
    }
  | { readonly kind: 'context_overflow'; readonly inputTokens: number; readonly limit: number }
  | { readonly kind: 'too_many_breakpoints'; readonly breakpoints: number }

const isEphemeral = (v: unknown): boolean =>
  typeof v === 'object' && v !== null && (v as JsonRecord).type === 'ephemeral'

/** Deep copy without `cache_control` keys (marker placement never changes the cached content hash). */
function stripCacheControl(v: unknown): { value: unknown; marked: boolean } {
  if (Array.isArray(v)) {
    let marked = false
    const value = v.map(x => {
      const r = stripCacheControl(x)
      marked ||= r.marked
      return r.value
    })
    return { value, marked }
  }
  if (typeof v !== 'object' || v === null) return { value: v, marked: false }
  let marked = false
  const out: JsonRecord = {}
  for (const [k, x] of Object.entries(v as JsonRecord)) {
    if (k === 'cache_control') {
      marked ||= isEphemeral(x)
      continue
    }
    const r = stripCacheControl(x)
    marked ||= r.marked
    out[k] = r.value
  }
  return { value: out, marked }
}

/** Ordered cache segments: tools -> instructions (system) -> input items (Anthropic prefix order). */
export function kvSegments(body: JsonRecord): KvSegment[] {
  const seg = (v: unknown): KvSegment => {
    const r = stripCacheControl(v)
    return { text: JSON.stringify(r.value ?? null), breakpoint: r.marked }
  }
  const tools = Array.isArray(body.tools) ? body.tools : []
  const input =
    typeof body.input === 'string'
      ? [{ role: 'user', content: body.input }]
      : Array.isArray(body.input)
        ? body.input
        : []
  return [...tools.map(seg), seg({ instructions: body.instructions ?? '' }), ...input.map(seg)]
}

function commonPrefixChars(a: string, b: string): number {
  const n = Math.min(a.length, b.length)
  let i = 0
  while (i < n && a.charCodeAt(i) === b.charCodeAt(i)) i++
  return i
}

/** Per-session-key KV cache state: previous request segments (prefix mode) + written breakpoint prefixes. */
export class KvCacheSimulator {
  readonly #prev = new Map<string, readonly string[]>()
  readonly #written = new Map<string, Set<string>>()
  readonly #lastWrite = new Map<string, number>()
  readonly #cfg: Required<Omit<SynthKvConfig, 'contextWindowTokens'>> & {
    contextWindowTokens?: number
  }

  constructor(cfg: SynthKvConfig = {}) {
    this.#cfg = {
      mode: cfg.mode ?? 'auto',
      blockTokens: Math.max(1, cfg.blockTokens ?? DEFAULT_KV_BLOCK_TOKENS),
      charsPerToken: Math.max(1, cfg.charsPerToken ?? DEFAULT_KV_CHARS_PER_TOKEN),
      ...(cfg.contextWindowTokens ? { contextWindowTokens: cfg.contextWindowTokens } : {}),
    }
  }

  tokens(chars: number): number {
    return Math.ceil(chars / this.#cfg.charsPerToken)
  }

  simulate(body: JsonRecord, sessionKey: string): KvOutcome {
    const segs = kvSegments(body)
    const lens = segs.map(s => this.tokens(s.text.length))
    const inputTokens = lens.reduce((a, b) => a + b, 0)
    const limit = this.#cfg.contextWindowTokens
    if (limit !== undefined && inputTokens > limit)
      return { kind: 'context_overflow', inputTokens, limit }
    const breakpoints = segs.flatMap((s, i) => (s.breakpoint ? [i] : []))
    const mode =
      this.#cfg.mode === 'auto'
        ? breakpoints.length > 0
          ? 'anthropic-breakpoints'
          : 'prefix-block'
        : this.#cfg.mode
    if (mode === 'prefix-block') return this.#prefixBlock(segs, inputTokens, sessionKey)
    if (breakpoints.length > KV_MAX_BREAKPOINTS)
      return { kind: 'too_many_breakpoints', breakpoints: breakpoints.length }
    return this.#breakpoints(segs, lens, breakpoints, inputTokens, sessionKey)
  }

  #prefixBlock(segs: readonly KvSegment[], inputTokens: number, key: string): KvOutcome {
    const cur = segs.map(s => s.text)
    const prev = this.#prev.get(key)
    this.#prev.set(key, cur)
    let chars = 0
    let full = prev !== undefined && prev.length <= cur.length
    for (let i = 0; prev && i < Math.min(prev.length, cur.length); i++) {
      if (prev[i] === cur[i]) {
        chars += cur[i]!.length + 1
        continue
      }
      chars += commonPrefixChars(prev[i]!, cur[i]!)
      full = false
      break
    }
    const block = this.#cfg.blockTokens
    const cachedTokens = Math.min(
      inputTokens,
      Math.floor(Math.floor(chars / this.#cfg.charsPerToken) / block) * block,
    )
    return {
      kind: 'ok',
      mode: 'prefix-block',
      inputTokens,
      cachedTokens,
      cacheWriteTokens: 0,
      invalidated: prev !== undefined && !full,
    }
  }

  #breakpoints(
    segs: readonly KvSegment[],
    lens: readonly number[],
    breakpoints: readonly number[],
    inputTokens: number,
    key: string,
  ): KvOutcome {
    const written = this.#written.get(key) ?? new Set<string>()
    this.#written.set(key, written)
    const hashes: string[] = []
    const cum: number[] = []
    let h = ''
    let total = 0
    segs.forEach((s, i) => {
      h = createHash('sha256').update(h).update('\u0000').update(s.text).digest('hex')
      hashes.push(h)
      total += lens[i]!
      cum.push(total)
    })
    let read = 0
    for (const b of breakpoints) {
      for (let j = b; j >= 0 && j > b - KV_LOOKBACK_BLOCKS; j--) {
        if (written.has(hashes[j]!)) {
          read = Math.max(read, cum[j]!)
          break
        }
      }
    }
    const last = breakpoints.at(-1)
    const write = last === undefined ? 0 : Math.max(0, cum[last]! - read)
    for (const b of breakpoints) written.add(hashes[b]!)
    const prevWrite = this.#lastWrite.get(key)
    if (last !== undefined) this.#lastWrite.set(key, cum[last]!)
    return {
      kind: 'ok',
      mode: 'anthropic-breakpoints',
      inputTokens,
      cachedTokens: read,
      cacheWriteTokens: write,
      invalidated: prevWrite !== undefined && read < prevWrite,
    }
  }
}

/** Realistic provider error for a KV-simulation rejection (context overflow / breakpoint limit). */
export function sendKvRejection(
  res: ServerResponse,
  outcome: Exclude<KvOutcome, { kind: 'ok' }>,
): void {
  const message =
    outcome.kind === 'context_overflow'
      ? `This model's maximum context length is ${outcome.limit} tokens. However, your messages resulted in ` +
        `${outcome.inputTokens} tokens. Please reduce the length of the messages.`
      : `A maximum of ${KV_MAX_BREAKPOINTS} blocks with cache_control may be provided. Found ${outcome.breakpoints}.`
  const code = outcome.kind === 'context_overflow' ? 'context_length_exceeded' : 'invalid_request'
  sendJson(res, 400, { error: { message, type: 'invalid_request_error', param: 'input', code } })
}

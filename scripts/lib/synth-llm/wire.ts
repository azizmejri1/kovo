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
import type { ServerResponse } from 'node:http'
import type { HttpFault, JsonRecord, SseFault, SynthToolCall } from './types.ts'

export interface WireUsage {
  readonly input: number
  readonly output: number
  readonly cached: number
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

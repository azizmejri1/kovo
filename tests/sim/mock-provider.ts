/**
 * Prompt-aware zero-LLM test model for suites whose scripts branch on host prompt text (asset owners, fork directives,
 * evidence digests, world-seeder stages). Wire framing is delegated to Synth-LLM's spec-exact `/v1/responses`
 * serializer (`scripts/lib/synth-llm/wire.ts`): one SSE writer in the repo. Structural, fault, property, and replay
 * suites use `createSynthLlmServer` directly (its policies never read prompt prose).
 */
import { createServer, type IncomingHttpHeaders, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import {
  prepareCalls,
  responsesJson,
  sendJson,
  writeSseReply,
  type WireUsage,
} from '../../scripts/lib/synth-llm/wire.ts'
import { CONNECTION_PING_TOOL } from '../../scripts/lib/synth-llm/world-tracker.ts'

type Json = Record<string, unknown>

export interface MockToolCallSpec {
  readonly name: string
  /** Object arguments are JSON-encoded; strings are sent verbatim (hand-crafted malformed args). */
  readonly arguments: Readonly<Record<string, unknown>> | string
  readonly callId?: string
}

interface MockReplyBase {
  readonly label?: string
  readonly reasoning?: string
  readonly usage?: Partial<WireUsage>
}

export type MockReply =
  | (MockReplyBase & { readonly kind: 'tool_calls'; readonly calls: readonly MockToolCallSpec[]; readonly text?: string })
  | (MockReplyBase & { readonly kind: 'text'; readonly text: string })

export interface MockRequestContext {
  /** 0-based index over non-ping model calls. */
  readonly callIndex: number
  /** Provider session key (`prompt_cache_key`, else the system prompt). */
  readonly sessionKey: string
  /** 0-based request count on this session key (drivers window history, so this beats counting `input`). */
  readonly sessionStep: number
  readonly stream: boolean
  readonly model: string
  readonly systemPrompt: string
  readonly userPrompt: string
  readonly toolOutputs: readonly string[]
  readonly lastToolOutput: string
  readonly conversationTurn: number
  readonly toolNames: readonly string[]
  readonly body: Readonly<Json>
  readonly headers: IncomingHttpHeaders
}

export type MockStrategy = (ctx: MockRequestContext) => MockReply | undefined

export interface MockResponsesServerOptions {
  readonly strategy?: MockStrategy
  readonly model?: string
  readonly usage?: Partial<WireUsage>
}

export interface MockResponsesServer {
  readonly url: string
  /** OpenAI-compatible base (`<url>/v1`), used as a model profile endpoint. */
  readonly baseUrl: string
  readonly port: number
  /** Parsed request contexts, in arrival order (pings included). */
  readonly telemetry: { readonly requests: MockRequestContext[] }
  close(): Promise<void>
}

const asRecord = (v: unknown): Json | null => (v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : null)

function contentText(content: unknown): string {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content.map(part => asRecord(part)?.text ?? asRecord(part)?.output ?? (typeof part === 'string' ? part : ''))
    .filter((t): t is string => typeof t === 'string' && t.length > 0).join('\n')
}

function parseConversation(body: Json): Pick<MockRequestContext, 'systemPrompt' | 'userPrompt' | 'toolOutputs' | 'conversationTurn' | 'toolNames'> {
  const system = typeof body.instructions === 'string' ? [body.instructions] : [], user: string[] = [], toolOutputs: string[] = []
  const input = typeof body.input === 'string' ? [{ role: 'user', content: body.input }] : Array.isArray(body.input) ? body.input : []
  let conversationTurn = 0, prevAssistant = false
  for (const item of input.map(asRecord)) {
    if (!item) continue
    const type = typeof item.type === 'string' ? item.type : 'message'
    const assistant = type === 'function_call' || type === 'reasoning' || item.role === 'assistant'
    if (type === 'function_call_output') toolOutputs.push(typeof item.output === 'string' ? item.output : contentText(item.output))
    else if (item.role === 'system' || item.role === 'developer') system.push(contentText(item.content))
    else if (item.role === 'user') user.push(contentText(item.content))
    if (assistant && !prevAssistant) conversationTurn += 1
    prevAssistant = assistant
  }
  const toolNames = (Array.isArray(body.tools) ? body.tools : [])
    .map(t => asRecord(t)?.name ?? asRecord(asRecord(t)?.function)?.name).filter((n): n is string => typeof n === 'string')
  return { systemPrompt: system.join('\n'), userPrompt: user.join('\n'), toolOutputs, conversationTurn, toolNames }
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

const FALLBACK: MockReply = { kind: 'text', text: 'Mock provider fallback: done.', label: 'fallback:text' }

/** Start the prompt-aware mock on `127.0.0.1:0`. */
export async function createMockResponsesServer(options: MockResponsesServerOptions = {}): Promise<MockResponsesServer> {
  const requests: MockRequestContext[] = [], steps = new Map<string, number>()
  let callCounter = 0
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
    const models = { object: 'list', data: [{ id: options.model ?? 'kovo-sim-mock', object: 'model' }] }
    if (req.method === 'GET' && path.endsWith('/models')) return sendJson(res, 200, models)
    void readBody(req).then(async raw => {
      let body: Json | null = null
      try { body = asRecord(JSON.parse(raw)) } catch { body = null }
      if (req.method !== 'POST' || !path.endsWith('/responses') || !body) {
        return sendJson(res, 400, { error: { message: 'Mock accepts only JSON POST /v1/responses.', type: 'invalid_request_error' } })
      }
      const parsed = parseConversation(body)
      const isPing = parsed.toolNames.includes(CONNECTION_PING_TOOL)
      const sessionKey = typeof body.prompt_cache_key === 'string' && body.prompt_cache_key ? body.prompt_cache_key : parsed.systemPrompt
      const sessionStep = isPing ? 0 : steps.get(sessionKey) ?? 0
      if (!isPing) steps.set(sessionKey, sessionStep + 1)
      const model = typeof body.model === 'string' && body.model ? body.model : options.model ?? 'kovo-sim-mock'
      const ctx: MockRequestContext = {
        ...parsed, callIndex: isPing ? -1 : callCounter++, sessionKey, sessionStep, stream: body.stream === true, model,
        lastToolOutput: parsed.toolOutputs.at(-1) ?? '', body, headers: req.headers,
      }
      requests.push(ctx)
      const reply: MockReply = isPing
        ? { kind: 'tool_calls', calls: [{ name: CONNECTION_PING_TOOL, arguments: { status: 'ready' } }] }
        : options.strategy?.(ctx) ?? FALLBACK
      const seq = Math.max(0, ctx.callIndex)
      const wire = {
        responseId: `resp_${seq}`, model, text: reply.text ?? '', ...(reply.reasoning ? { reasoning: reply.reasoning } : {}),
        calls: prepareCalls(reply.kind === 'tool_calls' ? reply.calls : [], seq),
        usage: { input: 120, output: 40, cached: 0, ...options.usage, ...reply.usage },
      }
      if (!ctx.stream) return sendJson(res, 200, responsesJson(wire))
      await writeSseReply(res, wire, undefined, { sleep: async () => undefined })
    }).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: { message: 'mock handler failure', type: 'server_error' } })
      else res.destroy()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port, url = `http://127.0.0.1:${port}`
  return {
    url, baseUrl: `${url}/v1`, port, telemetry: { requests },
    close: async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) },
  }
}

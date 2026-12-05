/**
 * Pure structural `/v1/responses` request parser + per-request wire invariants for Synth-LLM.
 *
 * Extracts the session key (`x-session-id` / `prompt_cache_key` / prefix hash, with the run id stripped), the
 * conversation turn, the live `body.tools[]` JSON Schemas, and paired `function_call` + `function_call_output` JSON
 * results. Never reads prompt prose: only wire structure and JSON fields.
 */
import { createHash } from 'node:crypto'
import type {
  AdvertisedToolSchema,
  JsonRecord,
  JsonSchemaNode,
  ObservedToolCall,
  ObservedToolResult,
  SynthRequestView,
} from './types.ts'

export const CONNECTION_PING_TOOL = 'kovo_connection'

export function asRecord(value: unknown): JsonRecord | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as JsonRecord)
    : null
}

function sha(text: string): string {
  return createHash('sha256').update(text).digest('hex').slice(0, 16)
}

function headerValue(headers: Readonly<Record<string, unknown>>, name: string): string {
  const raw = headers[name]
  const v = Array.isArray(raw) ? raw[0] : raw
  return typeof v === 'string' ? v.trim() : ''
}

/** Strip the run id segment of `kovo:<runId>:<rest>` keys so seeds replay identically across runs. */
export function stripRunId(raw: string): string {
  const parts = raw.split(':')
  if (parts.length >= 3 && parts[0] === 'kovo') return parts.slice(2).join(':')
  return raw
}

function normalizeTool(raw: unknown): AdvertisedToolSchema | null {
  const rec = asRecord(raw)
  const fn = asRecord(rec?.function)
  const name = rec?.name ?? fn?.name
  if (typeof name !== 'string' || !name) return null
  const parameters = (asRecord(rec?.parameters ?? fn?.parameters) ?? {}) as JsonSchemaNode
  const properties = Object.keys(asRecord(parameters.properties) ?? {})
  const required = Array.isArray(parameters.required)
    ? parameters.required.filter((k): k is string => typeof k === 'string')
    : []
  return { name, parameters, properties, required }
}

function outputText(output: unknown): string {
  if (typeof output === 'string') return output
  if (Array.isArray(output)) {
    return output
      .map(part => {
        const rec = asRecord(part)
        return typeof rec?.text === 'string' ? rec.text : typeof part === 'string' ? part : ''
      })
      .join('')
  }
  return output === undefined ? '' : JSON.stringify(output)
}

function stringList(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  return value
    .map(v => (typeof v === 'string' ? v : (asRecord(v)?.id ?? asRecord(v)?.capabilityId)))
    .filter((v): v is string => typeof v === 'string')
}

function optString(value: unknown): string | undefined {
  return typeof value === 'string' && value ? value : undefined
}

export function extractResult(
  callId: string,
  toolName: string,
  output: string,
): ObservedToolResult {
  let json: JsonRecord | null = null
  try {
    json = asRecord(JSON.parse(output))
  } catch {
    json = null
  }
  const status = json?.status
  const verified =
    typeof json?.verified === 'boolean'
      ? json.verified
      : typeof json?.confirmed === 'boolean'
        ? json.confirmed
        : undefined
  const err = asRecord(json?.error)
  return {
    callId,
    toolName,
    output,
    json,
    ...(optString(json?.exchangeId) ? { exchangeId: optString(json?.exchangeId) } : {}),
    ...(optString(json?.arm) ? { arm: optString(json?.arm) } : {}),
    ...(typeof status === 'string' || typeof status === 'number' ? { status } : {}),
    ...(verified !== undefined ? { verified } : {}),
    mintedCapabilities: stringList(json?.mintedCapabilities),
    missingFacts: stringList(json?.missingFacts),
    ...(optString(json?.errorCode ?? err?.code)
      ? { errorCode: optString(json?.errorCode ?? err?.code) }
      : {}),
    ...(optString(json?.reasonCode) ? { reasonCode: optString(json?.reasonCode) } : {}),
  }
}

export interface ParseResponsesRequestInput {
  readonly body: JsonRecord
  readonly headers?: Readonly<Record<string, unknown>>
}

/** Parse one `/v1/responses` request body into a pure structural view. */
export function parseResponsesRequest(input: ParseResponsesRequestInput): SynthRequestView {
  const { body } = input
  const headers = input.headers ?? {}
  const tools = (Array.isArray(body.tools) ? body.tools : [])
    .map(normalizeTool)
    .filter((t): t is AdvertisedToolSchema => t !== null)
  const items =
    typeof body.input === 'string'
      ? [{ role: 'user', content: body.input }]
      : Array.isArray(body.input)
        ? body.input
        : []
  const priorCalls: ObservedToolCall[] = []
  const outputs: Array<{ callId: string; output: string }> = []
  const itemHashes: string[] = []
  let conversationTurn = 0
  let prevAssistant = false
  for (const raw of items) {
    const item = asRecord(raw)
    if (!item) continue
    itemHashes.push(sha(JSON.stringify(item)))
    const type = typeof item.type === 'string' ? item.type : 'message'
    let assistant = false
    if (type === 'function_call') {
      const args =
        typeof item.arguments === 'string' ? item.arguments : JSON.stringify(item.arguments ?? {})
      priorCalls.push({
        callId: String(item.call_id ?? item.id ?? ''),
        name: String(item.name ?? ''),
        argumentsJson: args,
      })
      assistant = true
    } else if (type === 'function_call_output') {
      outputs.push({ callId: String(item.call_id ?? ''), output: outputText(item.output) })
    } else if (type === 'reasoning' || item.role === 'assistant') {
      assistant = true
    }
    if (assistant && !prevAssistant) conversationTurn += 1
    prevAssistant = assistant
  }
  const nameByCall = new Map(priorCalls.map(c => [c.callId, c.name]))
  const results = outputs.map(o =>
    extractResult(o.callId, nameByCall.get(o.callId) ?? '', o.output),
  )
  const answered = new Set(outputs.map(o => o.callId))
  const unpairedCallIds = priorCalls.filter(c => !answered.has(c.callId)).map(c => c.callId)
  const rawKey =
    headerValue(headers, 'x-session-id') ||
    (typeof body.prompt_cache_key === 'string' ? body.prompt_cache_key : '') ||
    `prefix:${sha(`${String(body.instructions ?? '')}\u0000${JSON.stringify(items[0] ?? null)}`)}`
  const toolNames = tools.map(t => t.name)
  return {
    sessionKey: stripRunId(rawKey),
    conversationTurn,
    stream: body.stream === true,
    model: typeof body.model === 'string' ? body.model : '',
    isPing: toolNames.includes(CONNECTION_PING_TOOL),
    tools,
    toolNames,
    priorCalls,
    results,
    exchangeIds: results
      .map(r => r.exchangeId)
      .filter((id): id is string => typeof id === 'string'),
    prefixHeadHash: sha(
      `${String(body.instructions ?? '')}\u0000${JSON.stringify(body.tools ?? [])}`,
    ),
    itemHashes,
    unpairedCallIds,
  }
}

/** Per-session KV-prefix tracker: a later turn must extend (never rewrite) the previous turn's item prefix. */
export class PrefixMonitor {
  readonly #last = new Map<string, { turn: number; head: string; items: readonly string[] }>()

  /** Returns true when this request drifted from the session's previously observed stable prefix. */
  observe(view: SynthRequestView): boolean {
    // A turn-0 request (no assistant items yet) opens a fresh conversation — e.g. a wave-2 branch whose brief changed —
    // and resets the baseline. Otherwise the system prompt + tool head must stay byte-stable; a retry or branch
    // compaction (`0 < conversationTurn <= prev.turn`) may rewrite later history but must keep the first item pinned;
    // a later turn must extend the prior items (the previous request's trailing item is an ephemeral tail — a turn
    // nudge — that may be replaced without a cache miss upstream).
    const prev = view.conversationTurn === 0 ? undefined : this.#last.get(view.sessionKey)
    let drift = prev !== undefined && prev.head !== view.prefixHeadHash
    if (prev && view.conversationTurn <= prev.turn) {
      drift ||= prev.items.length > 0 && prev.items[0] !== view.itemHashes[0]
    } else if (prev) {
      for (let i = 0; i < prev.items.length - 1 && !drift; i += 1)
        drift = prev.items[i] !== view.itemHashes[i]
    }
    this.#last.set(view.sessionKey, {
      turn: view.conversationTurn,
      head: view.prefixHeadHash,
      items: view.itemHashes,
    })
    return drift
  }
}

/** Count configured secrets (persona tokens, API keys) that appear verbatim in a raw request body. */
export function countSecretLeaks(rawBody: string, secrets: readonly string[]): number {
  let leaks = 0
  for (const secret of secrets) if (secret.length >= 8 && rawBody.includes(secret)) leaks += 1
  return leaks
}

/** True when a tool output is structured (JSON object) and carries no unhandled runtime-exception marker. */
export function isStructuredToolResult(result: ObservedToolResult): boolean {
  return result.json !== null && !result.output.includes('TypeError')
}

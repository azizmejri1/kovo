/**
 * V9-B Option 7 model client — minimal, non-streaming OpenAI Responses-API caller used by the
 * Option 7 coordinator when the investigator is driven by a real provider HTTP endpoint
 * (e.g. `tests/sim/mock-provider.ts`) instead of an injected turn driver.
 *
 * Every call routes through the caller-supplied circuit-breaker selection callback so provider
 * health is recorded outside this module. Typed records in, typed actions out; zero regexes.
 */
import type { InvestigatorAction, Option7HttpTransport, Option7ModelClient } from './option7-coordinator.ts'
import type { ContextMessage } from './context-fork.ts'
import type { ProviderCircuitFailureInput } from './provider-circuit-breaker.ts'

export interface ModelCallRecord {
  readonly providerId: string
  readonly status: number
  readonly ok: boolean
  readonly turns: number
}

function trimTrailingSlashes(value: string): string {
  let out = value
  while (out.length > 0 && out.charAt(out.length - 1) === '/') out = out.slice(0, -1)
  return out
}

/** Structural entries for the Responses wire format (input items + tool declarations). */
interface ResponsesInputItem {
  readonly type?: string
  readonly role?: string
  readonly call_id?: string
  readonly name?: string
  readonly arguments?: string
  readonly output?: string
  readonly content?: ReadonlyArray<{ type: string; text: string }>
}

interface ResponsesFunctionCallItem {
  readonly type: 'function_call'
  readonly call_id?: string
  readonly name?: string
  readonly arguments?: string
}

interface ResponsesOutputItem {
  readonly type?: string
  readonly call_id?: string
  readonly name?: string
  readonly arguments?: string
  readonly content?: ReadonlyArray<{ type?: string; text?: string }>
}

function messageToInputItems(message: ContextMessage): ResponsesInputItem[] {
  if (message.role === 'system') return []
  if (message.role === 'user') {
    return [{ role: 'user', content: [{ type: 'input_text', text: message.content }] }]
  }
  if (message.role === 'assistant') {
    // Engine-encoded structured action call: content is the JSON `{tool, arguments}` envelope.
    let parsed: { tool?: unknown; arguments?: unknown } | null = null
    try {
      parsed = JSON.parse(message.content) as { tool?: unknown; arguments?: unknown }
    } catch {
      parsed = null
    }
    if (parsed === null || typeof parsed.tool !== 'string') {
      return [{ role: 'assistant', content: [{ type: 'output_text', text: message.content }] }]
    }
    const args = parsed.arguments === undefined ? '{}' : JSON.stringify(parsed.arguments)
    return [{ type: 'function_call', call_id: message.name ?? 'call_0', name: parsed.tool, arguments: args }]
  }
  return [{ type: 'function_call_output', call_id: message.name ?? 'call_0', output: message.content }]
}

function classifyProviderFailure(status: number): 'rate_limited' | 'auth' | 'server' | 'other' {
  if (status === 429) return 'rate_limited'
  if (status === 401 || status === 403) return 'auth'
  if (status >= 500) return 'server'
  return 'other'
}

function parseRetryAfterMs(headerValue: string | null): number | null {
  if (headerValue === null) return null
  const seconds = Number.parseFloat(headerValue)
  return Number.isFinite(seconds) && seconds > 0 ? Math.floor(seconds * 1000) : null
}

function outputText(items: readonly ResponsesOutputItem[]): string {
  const parts: string[] = []
  for (const item of items) {
    for (const part of item.content ?? []) {
      if (typeof part.text === 'string' && part.text.length > 0) parts.push(part.text)
    }
  }
  return parts.join('\n')
}

/**
 * Create the Responses-API model client. `select` resolves the provider id through the engine's
 * circuit-breaker router; `record` reports success/failure back to it.
 */
export function createResponsesModelClient(config: {
  readonly endpoint: string
  readonly modelName: string
  readonly transport: Option7HttpTransport
  readonly toolDeclarations: ReadonlyArray<Record<string, unknown>>
  readonly select: () => { providerId: string; probe: boolean }
  readonly recordSuccess: (providerId: string) => void
  readonly recordFailure: (providerId: string, input: Pick<ProviderCircuitFailureInput, 'kind' | 'status' | 'retryAfterMs'>) => void
}): Option7ModelClient {
  const base = trimTrailingSlashes(config.endpoint)
  const parsedTarget = new URL(`${base}/responses`)
  const targetOrigin = parsedTarget.origin
  const targetPath = `${parsedTarget.pathname}${parsedTarget.search}`
  let callSeq = 0
  return {
    async requestTurn(input: { system: string; messages: readonly ContextMessage[] }): Promise<readonly InvestigatorAction[]> {
      callSeq += 1
      const decision = config.select()
      const wireItems: ResponsesInputItem[] = []
      for (const message of input.messages) wireItems.push(...messageToInputItems(message))
      const payload = {
        model: config.modelName,
        instructions: input.system,
        input: wireItems,
        tools: config.toolDeclarations,
        stream: false,
      }
      let response: Awaited<ReturnType<Option7HttpTransport>>
      try {
        response = await config.transport({
          origin: targetOrigin,
          method: 'POST',
          path: targetPath,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload),
        })
      } catch (err) {
        config.recordFailure(decision.providerId, { kind: 'other', status: 0, retryAfterMs: parseRetryAfterMs(null) })
        throw new Error(`Option 7 model endpoint unreachable: ${err instanceof Error ? err.message : String(err)}`)
      }
      if (response.status < 200 || response.status >= 300) {
        const retryAfter = response.headers?.['retry-after'] ?? response.headers?.['Retry-After'] ?? null
        config.recordFailure(decision.providerId, {
          kind: classifyProviderFailure(response.status),
          status: response.status,
          retryAfterMs: parseRetryAfterMs(retryAfter),
        })
        throw new Error(`Option 7 model endpoint answered HTTP ${response.status}.`)
      }
      config.recordSuccess(decision.providerId)
      const body = (response.bodyText ? JSON.parse(response.bodyText) : {}) as { output?: ResponsesOutputItem[] }
      const items = (body.output ?? []).filter((item): item is ResponsesFunctionCallItem => item.type === 'function_call')
      if (items.length === 0) {
        return [{ tool: 'complete', summary: outputText(body.output ?? []) || 'model settled without a tool call.' }]
      }
      const actions: InvestigatorAction[] = []
      for (const item of items) {
        let args: Record<string, unknown> = {}
        try {
          args = typeof item.arguments === 'string' ? (JSON.parse(item.arguments) as Record<string, unknown>) : {}
        } catch {
          args = {}
        }
        const toolName = typeof item.name === 'string' && item.name.length > 0
          ? item.name
          : (typeof args.tool === 'string' ? args.tool : '')
        actions.push({ ...args, tool: toolName, callId: item.call_id ?? `call_${callSeq}` } as InvestigatorAction)
      }
      return actions
    },
  }
}

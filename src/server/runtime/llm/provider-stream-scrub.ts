/**
 * Shared structural copy-on-write content-leaf walker for provider payloads (R3-H-10 / R4-H-17):
 * null-prototype-safe record patching, exact-secret / provider-text redaction primitives, and the
 * content-block / structured-item scrubbers used by both outbound requests and inbound frames.
 */
import { createEgressSanitizer, redactSecrets } from '../../boundary/egress/sanitizer.ts'
import type { NamedSecret } from '../../redact.ts'

export type Fields = Record<string, unknown>
export type Fragment = { owner: Fields; field: string; text: string }
export type Prepared = WeakMap<Fields, Map<string, string>>

export type SecretSource = readonly NamedSecret[] | (() => readonly NamedSecret[])

export function resolveSecretSource(source?: SecretSource): readonly NamedSecret[] {
  return typeof source === 'function' ? source() : (source ?? [])
}

export function fields(value: unknown): Fields | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Fields) : undefined
}

export function redactProviderText(value: string, key: string, secrets: SecretSource = []): string {
  return createEgressSanitizer({
    providerKey: key,
    secrets: resolveSecretSource(secrets),
  }).redactText(value, 'llm_context')
}

export function fragment(owner: Fields | undefined, field: string): Fragment | undefined {
  const text = owner?.[field]
  return owner && typeof text === 'string' ? { owner, field, text } : undefined
}

/**
 * Redacts only the exact provider API key and registered vault/persona secrets (including
 * URL-encoded, base64/base64url, JSON-escaped, and HTML-entity variants) via EgressSanitizer
 * without applying heuristic credential regexes (H-25).
 */
export function redactExactSecrets(value: string, key: string, secrets: SecretSource = []): string {
  return redactSecrets(value, resolveSecretSource(secrets), { providerKey: key })
}

/**
 * Null-prototype-safe own data property setter (never mutates prototype on `__proto__` or
 * crashes on reserved keys such as `constructor` / `toString` / `hasOwnProperty`).
 */
export function setOwnProperty(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  })
}

export function ownValue(record: Fields, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(record, key) ? record[key] : undefined
}

export function patchRecord(record: Fields, patches: ReadonlyMap<string, unknown>): Fields {
  if (patches.size === 0) return record
  const out: Fields = {}
  for (const key of Object.keys(record)) {
    setOwnProperty(out, key, patches.has(key) ? patches.get(key) : record[key])
  }
  return out
}

/**
 * Copy-on-write recursive exact-secret scrubber over arbitrary JSON values that scrubs ONLY
 * string leaf values and NEVER mutates object keys (R3-H-10). Safe with null-prototype objects
 * and reserved keys (`__proto__`, `constructor`, `toString`).
 */
export function scrubStringValuesOnly(
  node: unknown,
  scrubString: (value: string) => string,
): unknown {
  if (typeof node === 'string') return scrubString(node)
  if (Array.isArray(node)) {
    let changed = false
    const mapped = node.map(item => {
      const next = scrubStringValuesOnly(item, scrubString)
      if (next !== item) changed = true
      return next
    })
    return changed ? mapped : node
  }
  const rec = fields(node)
  if (!rec) return node
  let changed = false
  const out: Fields = {}
  for (const key of Object.keys(rec)) {
    const val = rec[key]
    const nextVal = scrubStringValuesOnly(val, scrubString)
    if (nextVal !== val) changed = true
    setOwnProperty(out, key, nextVal)
  }
  return changed ? out : node
}

/**
 * Scrubs exact secrets ONLY inside JSON string values of a serialized tool-call `arguments`
 * payload, never mutating JSON object keys or structure. Preserves exact original string when
 * unchanged. Falls back to string scrubbing only when `raw` is not valid JSON.
 */
function scrubJsonStringValues(raw: string, scrubString: (value: string) => string): string {
  if (!raw) return raw
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return scrubString(raw)
  }
  if (typeof parsed === 'string') {
    const next = scrubString(parsed)
    return next === parsed ? raw : JSON.stringify(next)
  }
  if (!parsed || typeof parsed !== 'object') return raw
  const next = scrubStringValuesOnly(parsed, scrubString)
  return next === parsed ? raw : JSON.stringify(next)
}

export interface ProviderScrubHooks {
  scrubText: (value: string) => string
  scrubExact: (value: string) => string
  scrubJsonArgs: (raw: string) => string
  scrubToolInput: (value: unknown) => unknown
  scrubSignature: boolean
  joinMessageContent?: boolean
  prepared?: Prepared
}

export function createOutboundScrubHooks(
  scrubExact: (value: string) => string,
): ProviderScrubHooks {
  return {
    scrubText: scrubExact,
    scrubExact,
    scrubJsonArgs: raw => scrubJsonStringValues(raw, scrubExact),
    scrubToolInput: value => scrubStringValuesOnly(value, scrubExact),
    scrubSignature: false,
  }
}

export function scrubContentBlock(block: unknown, hooks: ProviderScrubHooks): unknown {
  if (typeof block === 'string') return hooks.scrubText(block)
  const rec = fields(block)
  if (!rec) return block
  const blockType = ownValue(rec, 'type')
  const type = typeof blockType === 'string' ? blockType : ''

  // Protocol / opaque / binary blocks: never mutate.
  if (
    type === 'redacted_thinking' ||
    type === 'input_image' ||
    type === 'image' ||
    type === 'tool_addition' ||
    type === 'tool_removal'
  ) {
    return block
  }

  const preparedForRec = hooks.prepared?.get(rec)
  const scrubLeaf = (fieldName: string, raw: string, fn: (v: string) => string): string => {
    if (preparedForRec?.has(fieldName)) return preparedForRec.get(fieldName)!
    return fn(raw)
  }

  const patches = new Map<string, unknown>()
  if (
    type === 'text' ||
    type === 'input_text' ||
    type === 'output_text' ||
    type === 'summary_text'
  ) {
    const text = ownValue(rec, 'text')
    if (typeof text === 'string') {
      const next = scrubLeaf('text', text, hooks.scrubText)
      if (next !== text) patches.set('text', next)
    }
    return patchRecord(rec, patches)
  }

  if (type === 'refusal') {
    const refusal = ownValue(rec, 'refusal')
    if (typeof refusal === 'string') {
      const next = scrubLeaf('refusal', refusal, hooks.scrubText)
      if (next !== refusal) patches.set('refusal', next)
    }
    return patchRecord(rec, patches)
  }

  if (type === 'thinking') {
    // Scrub thinking prose; outbound NEVER touches opaque signature, inbound uses exact-only.
    const thinking = ownValue(rec, 'thinking')
    if (typeof thinking === 'string') {
      const next = scrubLeaf('thinking', thinking, hooks.scrubText)
      if (next !== thinking) patches.set('thinking', next)
    }
    if (hooks.scrubSignature) {
      const signature = ownValue(rec, 'signature')
      if (typeof signature === 'string') {
        const next = scrubLeaf('signature', signature, hooks.scrubExact)
        if (next !== signature) patches.set('signature', next)
      }
    }
    return patchRecord(rec, patches)
  }

  if (type === 'tool_use') {
    // Scrub only string values inside `input`; NEVER mutate keys, `type`, `id`, or `name`.
    const input = ownValue(rec, 'input')
    if (input !== undefined) {
      const next = hooks.scrubToolInput(input)
      if (next !== input) patches.set('input', next)
    }
    return patchRecord(rec, patches)
  }

  if (type === 'tool_result') {
    const content = ownValue(rec, 'content')
    if (typeof content === 'string') {
      const next = scrubLeaf('content', content, hooks.scrubText)
      if (next !== content) patches.set('content', next)
    } else if (Array.isArray(content)) {
      const next = scrubContentBlocks(content, hooks)
      if (next !== content) patches.set('content', next)
    }
    return patchRecord(rec, patches)
  }

  if (type === 'document') {
    for (const fieldName of ['title', 'context'] as const) {
      const val = ownValue(rec, fieldName)
      if (typeof val === 'string') {
        const next = scrubLeaf(fieldName, val, hooks.scrubText)
        if (next !== val) patches.set(fieldName, next)
      }
    }
    const source = fields(ownValue(rec, 'source'))
    if (source && ownValue(source, 'type') === 'text') {
      const data = ownValue(source, 'data')
      if (typeof data === 'string') {
        const nextData = hooks.scrubText(data)
        if (nextData !== data) {
          patches.set('source', patchRecord(source, new Map([['data', nextData]])))
        }
      }
    }
    return patchRecord(rec, patches)
  }

  // Fallback for unknown content blocks: scrub only a `text` string leaf if present; never keys/type.
  const fallbackText = ownValue(rec, 'text')
  if (typeof fallbackText === 'string') {
    const next = scrubLeaf('text', fallbackText, hooks.scrubText)
    if (next !== fallbackText) patches.set('text', next)
  }
  return patchRecord(rec, patches)
}

export function scrubContentBlocks(blocks: unknown[], hooks: ProviderScrubHooks): unknown[] {
  let changed = false
  const mapped = blocks.map(block => {
    const next = scrubContentBlock(block, hooks)
    if (next !== block) changed = true
    return next
  })
  return changed ? mapped : blocks
}

function scrubChatToolCalls(toolCalls: unknown[], hooks: ProviderScrubHooks): unknown[] {
  let changed = false
  const mapped = toolCalls.map(entry => {
    const tc = fields(entry)
    if (!tc) return entry
    const fn = fields(ownValue(tc, 'function'))
    if (!fn) return entry
    const args = ownValue(fn, 'arguments')
    if (typeof args !== 'string') return entry
    const nextArgs = hooks.scrubJsonArgs(args)
    if (nextArgs === args) return entry
    changed = true
    return patchRecord(
      tc,
      new Map([['function', patchRecord(fn, new Map([['arguments', nextArgs]]))]]),
    )
  })
  return changed ? mapped : toolCalls
}

export function scrubStructuredItem(item: unknown, hooks: ProviderScrubHooks): unknown {
  if (typeof item === 'string') return hooks.scrubText(item)
  const rec = fields(item)
  if (!rec) return item
  const itemType = ownValue(rec, 'type')
  const type = typeof itemType === 'string' ? itemType : ''

  // Protocol-only items (tool definitions, effort updates, tool search): never touch.
  if (
    type === 'additional_tools' ||
    type === 'configuration_update' ||
    type === 'tool_search_call' ||
    type === 'tool_search_output' ||
    type === 'tool_addition' ||
    type === 'tool_removal'
  ) {
    return item
  }

  const preparedForRec = hooks.prepared?.get(rec)
  const patches = new Map<string, unknown>()

  if (type === 'function_call') {
    const args = ownValue(rec, 'arguments')
    if (typeof args === 'string') {
      const next = preparedForRec?.has('arguments')
        ? preparedForRec.get('arguments')!
        : hooks.scrubJsonArgs(args)
      if (next !== args) patches.set('arguments', next)
    } else if (args && typeof args === 'object') {
      const next = hooks.scrubToolInput(args)
      if (next !== args) patches.set('arguments', next)
    }
    return patchRecord(rec, patches)
  }

  if (type === 'custom_tool_call') {
    const input = ownValue(rec, 'input')
    if (typeof input === 'string') {
      const next = preparedForRec?.has('input')
        ? preparedForRec.get('input')!
        : hooks.scrubExact(input)
      if (next !== input) patches.set('input', next)
    } else if (input && typeof input === 'object') {
      const next = hooks.scrubToolInput(input)
      if (next !== input) patches.set('input', next)
    }
    return patchRecord(rec, patches)
  }

  if (type === 'function_call_output' || type === 'custom_tool_call_output') {
    const output = ownValue(rec, 'output')
    if (typeof output === 'string') {
      const next = hooks.scrubText(output)
      if (next !== output) patches.set('output', next)
    } else if (Array.isArray(output)) {
      const next = scrubContentBlocks(output, hooks)
      if (next !== output) patches.set('output', next)
    }
    return patchRecord(rec, patches)
  }

  if (type === 'reasoning') {
    // Scrub human-readable summary text only; NEVER touch `encrypted_content`, `id`, `status`, `type`.
    const summary = ownValue(rec, 'summary')
    if (Array.isArray(summary)) {
      const next = scrubContentBlocks(summary, hooks)
      if (next !== summary) patches.set('summary', next)
    }
    return patchRecord(rec, patches)
  }

  // Message items (OpenAI Responses `type: 'message'` or `role`, Anthropic Messages `role`).
  const role = ownValue(rec, 'role')
  if (type === 'message' || typeof role === 'string') {
    const content = ownValue(rec, 'content')
    if (typeof content === 'string') {
      const next = hooks.scrubText(content)
      if (next !== content) patches.set('content', next)
    } else if (Array.isArray(content)) {
      if (hooks.joinMessageContent && content.length > 1) {
        const localPrepared: Prepared = new WeakMap()
        const parts = content.flatMap(entry => {
          const part = fields(entry)
          const text = fragment(part, part?.type === 'refusal' ? 'refusal' : 'text')
          return text ? [text] : []
        })
        if (parts.length > 1) {
          const joined = parts.map(p => p.text).join('')
          const safe = hooks.scrubText(joined)
          let offset = 0
          for (const [idx, part] of parts.entries()) {
            const end = idx === parts.length - 1 ? undefined : offset + part.text.length
            let map = localPrepared.get(part.owner)
            if (!map) {
              map = new Map<string, string>()
              localPrepared.set(part.owner, map)
            }
            map.set(part.field, safe.slice(offset, end))
            offset += part.text.length
          }
          const next = scrubContentBlocks(content, { ...hooks, prepared: localPrepared })
          if (next !== content) patches.set('content', next)
        } else {
          const next = scrubContentBlocks(content, hooks)
          if (next !== content) patches.set('content', next)
        }
      } else {
        const next = scrubContentBlocks(content, hooks)
        if (next !== content) patches.set('content', next)
      }
    }
    const toolCalls = ownValue(rec, 'tool_calls')
    if (Array.isArray(toolCalls)) {
      const next = scrubChatToolCalls(toolCalls, hooks)
      if (next !== toolCalls) patches.set('tool_calls', next)
    }
    return patchRecord(rec, patches)
  }

  return item
}

export function isProviderRequestPayload(value: unknown): value is Record<string, unknown> {
  const rec = fields(value)
  if (!rec) return false
  return (
    typeof ownValue(rec, 'model') === 'string' ||
    Array.isArray(ownValue(rec, 'input')) ||
    Array.isArray(ownValue(rec, 'messages')) ||
    typeof ownValue(rec, 'instructions') === 'string' ||
    Array.isArray(ownValue(rec, 'tools')) ||
    ownValue(rec, 'tool_choice') !== undefined ||
    ownValue(rec, 'reasoning') !== undefined
  )
}

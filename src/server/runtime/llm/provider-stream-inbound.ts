/**
 * Inbound provider stream helpers: SSE frame parsing, cross-frame delta fragment preparation, and
 * the content-only delta / response / error sanitizers behind `sanitizeProviderValue` (R4-H-17, H-25).
 */
import type { ProviderSettings } from '../../../domain.ts'
import { redactSecrets } from '../../boundary/egress/sanitizer.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  fields,
  fragment,
  ownValue,
  patchRecord,
  redactExactSecrets,
  redactProviderText,
  scrubStructuredItem,
  setOwnProperty,
  type Fields,
  type Fragment,
  type Prepared,
  type ProviderScrubHooks,
} from './provider-stream-scrub.ts'

export type Frame = { lines: string[]; data: Fields | '[DONE]' | undefined }

export const replacement = '[redacted]'
const rawCookieField = /^(?:cookie|set-cookie)$/i
const toolArgHeaderMapKeys = new Set(['headers', 'reqHeaders', 'requestHeaders', 'upgradeHeaders'])
type FragmentMode = 'text' | 'json_args' | 'raw_args'
const messageEvents = new Set([
  'message_start',
  'message_delta',
  'message_stop',
  'content_block_start',
  'content_block_delta',
  'content_block_stop',
])
const responseChannels = new Map([
  ['response.output_text.delta', 'text'],
  ['response.refusal.delta', 'text'],
  ['response.reasoning_text.delta', 'thinking'],
  ['response.reasoning_summary_text.delta', 'thinking'],
  ['response.function_call_arguments.delta', 'arguments'],
  ['response.custom_tool_call_input.delta', 'input'],
])
const messageDeltaFields = new Map([
  ['text_delta', 'text'],
  ['thinking_delta', 'thinking'],
  ['signature_delta', 'signature'],
  ['input_json_delta', 'partial_json'],
])

/**
 * Sanitizes model tool-call argument values (`llm_tool_args` channel, H-25):
 * - Exact-known-secret scrubbing ONLY (zero heuristic keyword regexes on code, scripts, tokens,
 *   or auth probes).
 * - Preserves `headers.Cookie` (and `reqHeaders`/`requestHeaders`/`upgradeHeaders`) so HTTP probe
 *   tool calls can supply explicit probe cookies without clobbering, while still redacting any
 *   exact registered vault/session/provider secrets inside them.
 */
function sanitizeToolArgumentValue(
  value: unknown,
  key: string,
  secrets: readonly NamedSecret[] = [],
  inHeadersMap = false,
): unknown {
  if (typeof value === 'string') return redactSecrets(value, secrets, { providerKey: key })
  if (Array.isArray(value))
    return value.map(item => sanitizeToolArgumentValue(item, key, secrets, inHeadersMap))
  const rec = fields(value)
  if (!rec) return value
  const out: Record<string, unknown> = {}
  for (const fieldKey of Object.keys(rec)) {
    const item = rec[fieldKey]
    if (!inHeadersMap && rawCookieField.test(fieldKey) && typeof item === 'string') {
      setOwnProperty(out, fieldKey, replacement)
      continue
    }
    const childInHeaders = inHeadersMap || toolArgHeaderMapKeys.has(fieldKey)
    setOwnProperty(out, fieldKey, sanitizeToolArgumentValue(item, key, secrets, childInHeaders))
  }
  return out
}

function redactArguments(value: string, key: string, secrets: readonly NamedSecret[]): string {
  if (!value.trim()) return value
  let parsed: unknown
  try {
    parsed = JSON.parse(value)
  } catch {
    return '{}'
  }
  const safe = JSON.stringify(sanitizeToolArgumentValue(parsed, key, secrets))
  return safe === JSON.stringify(parsed) ? value : safe
}

export const STRUCTURED_ITEM_TYPES = new Set([
  'message',
  'function_call',
  'custom_tool_call',
  'function_call_output',
  'custom_tool_call_output',
  'reasoning',
  'additional_tools',
  'configuration_update',
  'tool_search_call',
  'tool_search_output',
  'tool_addition',
  'tool_removal',
])

export const CONTENT_BLOCK_TYPES = new Set([
  'text',
  'input_text',
  'output_text',
  'summary_text',
  'refusal',
  'thinking',
  'redacted_thinking',
  'tool_use',
  'tool_result',
  'document',
  'image',
  'input_image',
])

function prepareFragments(
  items: Fragment[],
  key: string,
  prepared: Prepared,
  secrets: readonly NamedSecret[],
  mode: FragmentMode = 'text',
) {
  if (!items.length) return
  const joined = items.map(item => item.text).join('')
  const safe =
    mode === 'json_args'
      ? redactArguments(joined, key, secrets)
      : mode === 'raw_args'
        ? redactExactSecrets(joined, key, secrets)
        : redactProviderText(joined, key, secrets)
  let offset = 0
  for (const [index, item] of items.entries()) {
    const end = index === items.length - 1 ? undefined : offset + item.text.length
    let ownerMap = prepared.get(item.owner)
    if (!ownerMap) {
      ownerMap = new Map<string, string>()
      prepared.set(item.owner, ownerMap)
    }
    ownerMap.set(item.field, safe.slice(offset, end))
    offset += item.text.length
  }
}

export function createInboundScrubHooks(
  key: string,
  resolved: readonly NamedSecret[],
  prepared: Prepared,
): ProviderScrubHooks {
  return {
    scrubText: text => redactProviderText(text, key, resolved),
    scrubExact: text => redactExactSecrets(text, key, resolved),
    scrubJsonArgs: raw => redactArguments(raw, key, resolved),
    scrubToolInput: value => sanitizeToolArgumentValue(value, key, resolved),
    scrubSignature: true,
    joinMessageContent: true,
    prepared,
  }
}

function sanitizeChatCompletionDeltaToolCalls(
  toolCalls: unknown[],
  hooks: ProviderScrubHooks,
): unknown[] {
  let changed = false
  const mapped = toolCalls.map(entry => {
    const tc = fields(entry)
    if (!tc) return entry
    const tcPatches = new Map<string, unknown>()
    const fn = fields(ownValue(tc, 'function'))
    if (fn) {
      const args = ownValue(fn, 'arguments')
      if (typeof args === 'string') {
        const preparedFn = hooks.prepared?.get(fn)
        const nextArgs = preparedFn?.has('arguments')
          ? preparedFn.get('arguments')!
          : hooks.scrubJsonArgs(args)
        if (nextArgs !== args)
          tcPatches.set('function', patchRecord(fn, new Map([['arguments', nextArgs]])))
      }
    }
    const custom = fields(ownValue(tc, 'custom'))
    if (custom) {
      const input = ownValue(custom, 'input')
      if (typeof input === 'string') {
        const preparedCustom = hooks.prepared?.get(custom)
        const nextInput = preparedCustom?.has('input')
          ? preparedCustom.get('input')!
          : hooks.scrubExact(input)
        if (nextInput !== input)
          tcPatches.set('custom', patchRecord(custom, new Map([['input', nextInput]])))
      }
    }
    if (tcPatches.size === 0) return entry
    changed = true
    return patchRecord(tc, tcPatches)
  })
  return changed ? mapped : toolCalls
}

export function sanitizeInboundDelta(delta: Fields, hooks: ProviderScrubHooks): Fields {
  const deltaType =
    typeof ownValue(delta, 'type') === 'string' ? String(ownValue(delta, 'type')) : ''
  const preparedForDelta = hooks.prepared?.get(delta)
  const patches = new Map<string, unknown>()

  if (deltaType === 'text_delta') {
    const text = ownValue(delta, 'text')
    if (typeof text === 'string') {
      const next = preparedForDelta?.has('text')
        ? preparedForDelta.get('text')!
        : hooks.scrubText(text)
      if (next !== text) patches.set('text', next)
    }
    return patchRecord(delta, patches)
  }
  if (deltaType === 'thinking_delta') {
    const thinking = ownValue(delta, 'thinking')
    if (typeof thinking === 'string') {
      const next = preparedForDelta?.has('thinking')
        ? preparedForDelta.get('thinking')!
        : hooks.scrubText(thinking)
      if (next !== thinking) patches.set('thinking', next)
    }
    return patchRecord(delta, patches)
  }
  if (deltaType === 'signature_delta') {
    const sig = ownValue(delta, 'signature')
    if (typeof sig === 'string') {
      const next = preparedForDelta?.has('signature')
        ? preparedForDelta.get('signature')!
        : hooks.scrubExact(sig)
      if (next !== sig) patches.set('signature', next)
    }
    return patchRecord(delta, patches)
  }
  if (deltaType === 'input_json_delta') {
    const partial = ownValue(delta, 'partial_json')
    if (typeof partial === 'string') {
      const next = preparedForDelta?.has('partial_json')
        ? preparedForDelta.get('partial_json')!
        : hooks.scrubJsonArgs(partial)
      if (next !== partial) patches.set('partial_json', next)
    }
    return patchRecord(delta, patches)
  }
  if (!deltaType) {
    for (const fieldName of [
      'content',
      'refusal',
      'reasoning_content',
      'reasoning',
      'reasoning_text',
    ] as const) {
      const val = ownValue(delta, fieldName)
      if (typeof val === 'string') {
        const next = preparedForDelta?.has(fieldName)
          ? preparedForDelta.get(fieldName)!
          : hooks.scrubText(val)
        if (next !== val) patches.set(fieldName, next)
      }
    }
    const toolCalls = ownValue(delta, 'tool_calls')
    if (Array.isArray(toolCalls)) {
      const nextToolCalls = sanitizeChatCompletionDeltaToolCalls(toolCalls, hooks)
      if (nextToolCalls !== toolCalls) patches.set('tool_calls', nextToolCalls)
    }
    return patchRecord(delta, patches)
  }
  // e.g. `message_delta.delta` (`{ stop_reason, stop_sequence }`): protocol-only, untouched.
  return delta
}

export function sanitizeInboundErrorObject(errObj: Fields, hooks: ProviderScrubHooks): Fields {
  const msg = ownValue(errObj, 'message')
  if (typeof msg !== 'string') return errObj
  const next = hooks.scrubText(msg)
  if (next === msg) return errObj
  return patchRecord(errObj, new Map([['message', next]]))
}

export function sanitizeInboundResponseObject(respObj: Fields, hooks: ProviderScrubHooks): Fields {
  const patches = new Map<string, unknown>()
  const output = ownValue(respObj, 'output')
  if (Array.isArray(output)) {
    let changed = false
    const mapped = output.map(item => {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) changed = true
      return next
    })
    if (changed) patches.set('output', mapped)
  }
  const outputText = ownValue(respObj, 'output_text')
  if (typeof outputText === 'string') {
    const next = hooks.scrubText(outputText)
    if (next !== outputText) patches.set('output_text', next)
  }
  const instructions = ownValue(respObj, 'instructions')
  if (typeof instructions === 'string') {
    const next = hooks.scrubText(instructions)
    if (next !== instructions) patches.set('instructions', next)
  }
  const errObj = fields(ownValue(respObj, 'error'))
  if (errObj) {
    const nextErr = sanitizeInboundErrorObject(errObj, hooks)
    if (nextErr !== errObj) patches.set('error', nextErr)
  }
  return patchRecord(respObj, patches)
}

function collectChatCompletionChoiceFragments(
  choices: unknown[],
  add: (
    protocol: ProviderSettings['protocol'],
    index: unknown,
    channel: string,
    part: Fragment | undefined,
  ) => void,
): void {
  for (let ci = 0; ci < choices.length; ci += 1) {
    const choice = fields(choices[ci])
    const delta = fields(choice?.delta)
    if (!delta) continue
    const choiceIdx = typeof choice?.index === 'number' ? choice.index : ci
    for (const field of [
      'content',
      'refusal',
      'reasoning_content',
      'reasoning',
      'reasoning_text',
    ] as const) {
      add('chat-completions', [choiceIdx, field], field, fragment(delta, field))
    }
    if (Array.isArray(delta.tool_calls)) {
      for (let ti = 0; ti < delta.tool_calls.length; ti += 1) {
        const tc = fields(delta.tool_calls[ti])
        if (!tc) continue
        const tcIdx = typeof tc.index === 'number' ? tc.index : ti
        add(
          'chat-completions',
          [choiceIdx, 'tool_call', tcIdx],
          'arguments',
          fragment(fields(tc.function), 'arguments'),
        )
        add(
          'chat-completions',
          [choiceIdx, 'tool_call_custom', tcIdx],
          'input',
          fragment(fields(tc.custom), 'input'),
        )
      }
    }
  }
}

export function prepareDeltas(
  frames: Frame[],
  key: string,
  secrets: readonly NamedSecret[],
): Prepared {
  const groups = new Map<string, { mode: FragmentMode; parts: Fragment[] }>()
  function add(
    protocol: ProviderSettings['protocol'],
    index: unknown,
    channel: string,
    part: Fragment | undefined,
  ) {
    if (!part) return
    const id = JSON.stringify([protocol, index, channel])
    let group = groups.get(id)
    if (!group) {
      const mode: FragmentMode =
        channel === 'arguments' || channel === 'partial_json'
          ? 'json_args'
          : channel === 'input' || channel === 'signature'
            ? 'raw_args'
            : 'text'
      group = { mode, parts: [] }
      groups.set(id, group)
    }
    group.parts.push(part)
  }
  for (const { data } of frames) {
    if (!data || data === '[DONE]') continue
    if (Array.isArray(data.choices)) {
      collectChatCompletionChoiceFragments(data.choices, add)
      continue
    }
    const type = String(data.type)
    const channel = responseChannels.get(type)
    if (channel) add('responses', data.output_index, channel, fragment(data, 'delta'))
    else if (type === 'response.output_item.added') {
      const item = fields(data.item)
      if (item?.type === 'function_call')
        add('responses', data.output_index, 'arguments', fragment(item, 'arguments'))
      if (item?.type === 'custom_tool_call')
        add('responses', data.output_index, 'input', fragment(item, 'input'))
    } else if (type === 'content_block_delta') {
      const delta = fields(data.delta)
      const field = messageDeltaFields.get(String(delta?.type))
      if (field) add('messages', data.index, field, fragment(delta, field))
    } else if (type === 'content_block_start') {
      const block = fields(data.content_block)
      for (const field of ['text', 'thinking', 'signature'])
        add('messages', data.index, field, fragment(block, field))
    }
  }
  const prepared: Prepared = new WeakMap()
  for (const group of groups.values())
    prepareFragments(group.parts, key, prepared, secrets, group.mode)
  return prepared
}

export function isData(line: string): boolean {
  return line === 'data' || line.startsWith('data:')
}

export function readFrame(text: string, protocol: ProviderSettings['protocol']): Frame {
  const lines = text.split('\n')
  const values = lines.filter(isData).map(line => line.slice(5).replace(/^ /, ''))
  if (!values.length) return { lines, data: undefined }
  const raw = values.join('\n')
  if (raw === '[DONE]') return { lines, data: raw }
  let data: Fields | undefined
  try {
    data = fields(JSON.parse(raw))
  } catch {
    /* Keep the provider's payload out of parse errors. */
  }
  if (!data) throw new Error('The model returned invalid streaming data.')
  if (protocol === 'messages') {
    const event =
      lines
        .findLast(line => line === 'event' || line.startsWith('event:'))
        ?.slice(6)
        .replace(/^ /, '') ?? ''
    if ((messageEvents.has(event) || messageEvents.has(String(data.type))) && data.type !== event) {
      throw new Error('The model returned a mismatched Messages event.')
    }
  }
  return { lines, data }
}

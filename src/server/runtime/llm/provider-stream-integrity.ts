/**
 * Fail-closed structural integrity verifiers for locally scrubbed provider payloads: outbound
 * requests (R3-H-10) and inbound SSE frames (R4-H-17) must keep keys, protected protocol fields,
 * and placeholder-free protocol metadata intact.
 */
import { fields, ownValue } from './provider-stream-scrub.ts'

const REDACTION_PLACEHOLDER_RE = /\[persona:[^\]]+\]|\[redacted(?::[^\]]+)?\]/

function valueHasRedactionPlaceholder(value: unknown): boolean {
  if (typeof value === 'string') return REDACTION_PLACEHOLDER_RE.test(value)
  if (Array.isArray(value)) return value.some(valueHasRedactionPlaceholder)
  const rec = fields(value)
  if (!rec) return false
  for (const key of Object.keys(rec)) {
    if (REDACTION_PLACEHOLDER_RE.test(key) || valueHasRedactionPlaceholder(rec[key])) return true
  }
  return false
}

function stableJsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true
  try {
    return JSON.stringify(a) === JSON.stringify(b)
  } catch {
    return false
  }
}

const PROTECTED_TOP_LEVEL_FIELDS = [
  'model',
  'tool_choice',
  'reasoning',
  'thinking',
  'output_config',
  'tools',
  'stream',
  'store',
  'include',
  'betas',
  'fallbacks',
  'thread',
  'service_tier',
] as const

const PLACEHOLDER_FORBIDDEN_TOP_LEVEL_FIELDS = [
  'model',
  'tool_choice',
  'reasoning',
  'thinking',
  'output_config',
] as const

const PROTECTED_ITEM_FIELDS = [
  'type',
  'role',
  'id',
  'call_id',
  'name',
  'status',
  'phase',
  'namespace',
  'output_config',
  'encrypted_content',
] as const

const PROTECTED_BLOCK_FIELDS = [
  'type',
  'id',
  'name',
  'tool_use_id',
  'is_error',
  'cache_control',
  'signature',
] as const

function verifyBlocksIntegrity(
  origBlocks: unknown[],
  nextBlocks: unknown[],
  basePath: string,
): string | null {
  if (origBlocks.length !== nextBlocks.length) return `${basePath}.length`
  for (let j = 0; j < origBlocks.length; j++) {
    const origBlock = fields(origBlocks[j])
    const nextBlock = fields(nextBlocks[j])
    if (!origBlock || !nextBlock) continue
    for (const fieldName of PROTECTED_BLOCK_FIELDS) {
      const ov = ownValue(origBlock, fieldName)
      const nv = ownValue(nextBlock, fieldName)
      if (!stableJsonEqual(ov, nv)) return `${basePath}[${j}].${fieldName}`
      if (nv !== undefined && valueHasRedactionPlaceholder(nv))
        return `${basePath}[${j}].${fieldName}`
    }
    if (ownValue(origBlock, 'type') === 'redacted_thinking') {
      if (!stableJsonEqual(ownValue(origBlock, 'data'), ownValue(nextBlock, 'data'))) {
        return `${basePath}[${j}].data`
      }
    }
    const origChild = ownValue(origBlock, 'content')
    const nextChild = ownValue(nextBlock, 'content')
    if (Array.isArray(origChild) && Array.isArray(nextChild)) {
      const nested = verifyBlocksIntegrity(origChild, nextChild, `${basePath}[${j}].content`)
      if (nested) return nested
    }
  }
  return null
}

/**
 * Verifies that local outbound scrubbing never mutated protected protocol/structural fields
 * or introduced redaction placeholders into protocol metadata (R3-H-10).
 * Returns `null` when intact, or the violated field path when corrupted.
 */
export function verifyOutboundProviderRequestIntegrity(
  original: Record<string, unknown>,
  scrubbed: Record<string, unknown>,
): string | null {
  const origRec = fields(original)
  const nextRec = fields(scrubbed)
  if (!origRec || !nextRec) return 'payload'

  const origKeys = Object.keys(origRec)
  const nextKeys = Object.keys(nextRec)
  if (origKeys.length !== nextKeys.length || origKeys.some((k, idx) => nextKeys[idx] !== k)) {
    return 'top-level keys'
  }

  for (const fieldName of PROTECTED_TOP_LEVEL_FIELDS) {
    if (!stableJsonEqual(ownValue(origRec, fieldName), ownValue(nextRec, fieldName))) {
      return fieldName
    }
  }
  for (const fieldName of PLACEHOLDER_FORBIDDEN_TOP_LEVEL_FIELDS) {
    const val = ownValue(nextRec, fieldName)
    if (val !== undefined && valueHasRedactionPlaceholder(val)) {
      return fieldName
    }
  }

  const origSystem = ownValue(origRec, 'system')
  const nextSystem = ownValue(nextRec, 'system')
  if (Array.isArray(origSystem) && Array.isArray(nextSystem)) {
    const sysErr = verifyBlocksIntegrity(origSystem, nextSystem, 'system')
    if (sysErr) return sysErr
  }

  for (const listKey of ['input', 'messages'] as const) {
    const origList = ownValue(origRec, listKey)
    const nextList = ownValue(nextRec, listKey)
    if (!Array.isArray(origList) || !Array.isArray(nextList)) continue
    if (origList.length !== nextList.length) return `${listKey}.length`
    for (let i = 0; i < origList.length; i++) {
      const origItem = fields(origList[i])
      const nextItem = fields(nextList[i])
      if (!origItem || !nextItem) continue
      for (const fieldName of PROTECTED_ITEM_FIELDS) {
        const ov = ownValue(origItem, fieldName)
        const nv = ownValue(nextItem, fieldName)
        if (!stableJsonEqual(ov, nv)) return `${listKey}[${i}].${fieldName}`
        if (nv !== undefined && valueHasRedactionPlaceholder(nv))
          return `${listKey}[${i}].${fieldName}`
      }
      const origContent = ownValue(origItem, 'content')
      const nextContent = ownValue(nextItem, 'content')
      if (Array.isArray(origContent) && Array.isArray(nextContent)) {
        const blockErr = verifyBlocksIntegrity(origContent, nextContent, `${listKey}[${i}].content`)
        if (blockErr) return blockErr
      }
      const origOutput = ownValue(origItem, 'output')
      const nextOutput = ownValue(nextItem, 'output')
      if (Array.isArray(origOutput) && Array.isArray(nextOutput)) {
        const outErr = verifyBlocksIntegrity(origOutput, nextOutput, `${listKey}[${i}].output`)
        if (outErr) return outErr
      }
    }
  }
  return null
}

export const PROTECTED_INBOUND_PROTOCOL_FIELDS = new Set<string>([
  'type',
  'event',
  'id',
  'item_id',
  'response_id',
  'call_id',
  'tool_use_id',
  'index',
  'output_index',
  'content_index',
  'summary_index',
  'sequence_number',
  'status',
  'role',
  'model',
  'name',
  'stop_reason',
  'finish_reason',
  'stop_sequence',
  'object',
  'phase',
  'namespace',
  'service_tier',
  'created',
  'created_at',
  'encrypted_content',
  'obfuscation',
  'code',
  'param',
  'is_error',
  'cache_control',
  'tool_choice',
  'tools',
  'usage',
  'incomplete_details',
  'display',
  'effort',
])

const INBOUND_INTEGRITY_CONTAINER_FIELDS = [
  'response',
  'message',
  'item',
  'part',
  'delta',
  'content_block',
  'error',
] as const

const INBOUND_INTEGRITY_LIST_FIELDS = ['output', 'content', 'summary', 'choices'] as const

export function verifyInboundNodeIntegrity(
  origNode: unknown,
  nextNode: unknown,
  path: string,
): string | null {
  const origRec = fields(origNode)
  const nextRec = fields(nextNode)
  if (!origRec || !nextRec) return null

  const origKeys = Object.keys(origRec)
  const nextKeys = Object.keys(nextRec)
  if (origKeys.length !== nextKeys.length || origKeys.some((k, idx) => nextKeys[idx] !== k)) {
    return `${path}.keys`
  }

  for (const fieldName of PROTECTED_INBOUND_PROTOCOL_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(origRec, fieldName)) continue
    const ov = ownValue(origRec, fieldName)
    const nv = ownValue(nextRec, fieldName)
    if (!stableJsonEqual(ov, nv)) return `${path}.${fieldName}`
    if (nv !== undefined && !valueHasRedactionPlaceholder(ov) && valueHasRedactionPlaceholder(nv)) {
      return `${path}.${fieldName}`
    }
  }

  for (const containerKey of INBOUND_INTEGRITY_CONTAINER_FIELDS) {
    const ov = ownValue(origRec, containerKey)
    const nv = ownValue(nextRec, containerKey)
    if (fields(ov) && fields(nv)) {
      const nested = verifyInboundNodeIntegrity(ov, nv, `${path}.${containerKey}`)
      if (nested) return nested
    }
  }

  for (const listKey of INBOUND_INTEGRITY_LIST_FIELDS) {
    const ov = ownValue(origRec, listKey)
    const nv = ownValue(nextRec, listKey)
    if (Array.isArray(ov) && Array.isArray(nv)) {
      if (ov.length !== nv.length) return `${path}.${listKey}.length`
      for (let i = 0; i < ov.length; i++) {
        const nested = verifyInboundNodeIntegrity(ov[i], nv[i], `${path}.${listKey}[${i}]`)
        if (nested) return nested
      }
    }
  }

  return null
}

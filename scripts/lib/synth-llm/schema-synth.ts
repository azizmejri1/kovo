/**
 * Dynamic JSON-Schema argument synthesizer + one-edit structural L3 argument mutator.
 *
 * Driven 100% by the live `body.tools[]` JSON Schemas: zero hardcoded tool lists, zero key-name heuristics. Day-0
 * tools are covered the moment they are advertised. Every choice flows through the `TurnTape` so a seed replays
 * byte-identically and the shrinker can collapse values toward the canonical (draw `0`) partition.
 */
import type { TurnTape } from './choice-tape.ts'
import type {
  AdvertisedToolSchema,
  ArgFaultKind,
  JsonRecord,
  JsonSchemaNode,
  SynthToolCall,
} from './types.ts'

export interface SchemaSynthOptions {
  /** Include every optional property (schema explorer) instead of tape-chosen optional subsets. */
  readonly allOptional?: boolean
  /** Benign free-text values the synthesizer may draw for string fields. */
  readonly stringPool?: readonly string[]
  readonly maxDepth?: number
}

const MAX_ARRAY_ITEMS = 3
const DEFAULT_MAX_DEPTH = 4

/** String value partitions; index 0 is the canonical (shortest, well-formed) value. */
const STRING_PARTITIONS = ['canonical', 'pool', 'unicode', 'long', 'empty'] as const

function primaryType(node: JsonSchemaNode): string {
  if (Array.isArray(node.type))
    return String(node.type.find(t => t !== 'null') ?? node.type[0] ?? 'string')
  if (typeof node.type === 'string') return node.type
  if (node.properties) return 'object'
  if (node.items) return 'array'
  return 'string'
}

function literalOptions(node: JsonSchemaNode): unknown[] | null {
  if (node.const !== undefined) return [node.const]
  if (Array.isArray(node.enum) && node.enum.length > 0) return [...node.enum]
  const variants = node.anyOf ?? node.oneOf
  if (
    variants &&
    variants.length > 0 &&
    variants.every(v => v.const !== undefined || Array.isArray(v.enum))
  ) {
    return variants.flatMap(v => (v.const !== undefined ? [v.const] : [...(v.enum ?? [])]))
  }
  return null
}

function synthString(
  tape: TurnTape,
  site: string,
  node: JsonSchemaNode,
  opts: SchemaSynthOptions,
): string {
  const pool = opts.stringPool ?? []
  const part = STRING_PARTITIONS[tape.pick(`${site}#part`, STRING_PARTITIONS.length)]!
  const cap = typeof node.maxLength === 'number' ? node.maxLength : 4096
  let value: string
  if (part === 'pool' && pool.length > 0) value = pool[tape.pick(`${site}#pool`, pool.length)]!
  else if (part === 'unicode') value = `synth-é中-${tape.pick(`${site}#n`, 1000)}`
  else if (part === 'long') value = 'synth-'.padEnd(Math.min(cap, 512), 'x')
  else if (part === 'empty') value = ''
  else value = `synth-${tape.pick(`${site}#n`, 1000)}`
  return value.slice(0, cap)
}

function synthNumber(tape: TurnTape, site: string, node: JsonSchemaNode, integer: boolean): number {
  const min = typeof node.minimum === 'number' ? node.minimum : 0
  const max = typeof node.maximum === 'number' ? node.maximum : min + 100
  const span = Math.max(0, max - min)
  const raw = min + tape.unit(site) * span
  return integer ? Math.round(raw) : Math.round(raw * 1000) / 1000
}

/** Synthesize one value for a schema node (recursive, depth-bounded). */
export function synthesizeValue(
  node: JsonSchemaNode,
  tape: TurnTape,
  site: string,
  opts: SchemaSynthOptions = {},
  depth = 0,
): unknown {
  const literals = literalOptions(node)
  if (literals) return literals[tape.pick(`${site}#lit`, literals.length)]
  const variants = node.anyOf ?? node.oneOf
  if (variants && variants.length > 0) {
    const idx = tape.pick(`${site}#variant`, variants.length)
    return synthesizeValue(variants[idx]!, tape, `${site}|${idx}`, opts, depth + 1)
  }
  const type = primaryType(node)
  const maxDepth = opts.maxDepth ?? DEFAULT_MAX_DEPTH
  if (type === 'object')
    return depth >= maxDepth ? {} : synthesizeObject(node, tape, site, opts, depth + 1)
  if (type === 'array') {
    if (depth >= maxDepth || !node.items) return []
    const min = Math.max(0, node.minItems ?? 0)
    const max = Math.max(min, Math.min(node.maxItems ?? MAX_ARRAY_ITEMS, MAX_ARRAY_ITEMS))
    const len = Math.max(min, Math.min(max, 1 + tape.pick(`${site}#len`, max)))
    return Array.from({ length: len }, (_, i) =>
      synthesizeValue(node.items!, tape, `${site}[${i}]`, opts, depth + 1),
    )
  }
  if (type === 'integer') return synthNumber(tape, site, node, true)
  if (type === 'number') return synthNumber(tape, site, node, false)
  if (type === 'boolean') return tape.pick(`${site}#bool`, 2) === 1
  if (type === 'null') return null
  return synthString(tape, site, node, opts)
}

function synthesizeObject(
  node: JsonSchemaNode,
  tape: TurnTape,
  site: string,
  opts: SchemaSynthOptions,
  depth: number,
): JsonRecord {
  const out: JsonRecord = {}
  const required = new Set(node.required ?? [])
  for (const [key, child] of Object.entries(node.properties ?? {})) {
    const include =
      required.has(key) || opts.allOptional === true || tape.pick(`${site}.${key}#opt`, 2) === 1
    if (include) out[key] = synthesizeValue(child, tape, `${site}.${key}`, opts, depth)
  }
  return out
}

/** Synthesize a full argument object for an advertised tool from its live JSON Schema. */
export function synthesizeArgsFromSchema(
  tool: AdvertisedToolSchema,
  tape: TurnTape,
  opts: SchemaSynthOptions = {},
): JsonRecord {
  return synthesizeObject(tool.parameters, tape, `args:${tool.name}`, opts, 0)
}

export const ARG_FAULT_KINDS: readonly ArgFaultKind[] = [
  'unknown_keys',
  'missing_required',
  'type_swap',
  'oversize_field',
  'duplicate_call_id',
  'unoffered_tool',
]

function swapType(value: unknown): unknown {
  if (typeof value === 'string') return value.length
  if (typeof value === 'number') return String(value)
  if (typeof value === 'boolean') return value ? 'true' : 0
  if (Array.isArray(value)) return { items: value }
  if (value && typeof value === 'object') return [value]
  return 'null'
}

/**
 * Apply exactly one structural edit to a planned call list. Edits target the first call only, so the fault is
 * attributable; `duplicate_call_id` appends a twin call sharing its id, `unoffered_tool` renames it.
 */
export function mutateToolCalls(
  calls: readonly SynthToolCall[],
  fault: ArgFaultKind,
  tool: AdvertisedToolSchema | undefined,
  tape: TurnTape,
): SynthToolCall[] {
  if (calls.length === 0) return []
  const [first, ...rest] = calls
  const args: JsonRecord = typeof first!.arguments === 'string' ? {} : { ...first!.arguments }
  const keys = Object.keys(args)
  const pickKey = (pool: readonly string[]): string | undefined =>
    pool.length > 0 ? pool[tape.pick(`argfault:${fault}#key`, pool.length)] : undefined
  if (fault === 'unknown_keys') {
    args[`synthUnknown${tape.pick('argfault:unknown#n', 100)}`] = 'synth'
  } else if (fault === 'missing_required') {
    const key = pickKey(tool?.required.filter(k => k in args) ?? keys)
    if (key) delete args[key]
  } else if (fault === 'type_swap') {
    const key = pickKey(keys)
    if (key) args[key] = swapType(args[key])
  } else if (fault === 'oversize_field') {
    const key = pickKey(keys) ?? 'synthOversize'
    args[key] = 'x'.repeat(64 * 1024)
  } else if (fault === 'duplicate_call_id') {
    const callId = first!.callId ?? 'call_dup'
    return [{ ...first!, callId }, { ...first!, callId }, ...rest]
  } else if (fault === 'unoffered_tool') {
    return [{ ...first!, name: `${first!.name}_unoffered_synth` }, ...rest]
  }
  return [{ ...first!, arguments: args }, ...rest]
}

/** Top-level argument keys a call exercised (schema-property coverage accounting). */
export function exercisedKeys(call: SynthToolCall): string[] {
  return typeof call.arguments === 'string' ? [] : Object.keys(call.arguments)
}

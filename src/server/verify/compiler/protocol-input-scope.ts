/**
 * Unified protocol input scope for the non-AuthZ authority-twin choreography and fact-log projection.
 *
 * One parser for every request envelope a mutation input object (DTO) rides in:
 *   - plain JSON object (REST)                 -> whole object, no frame
 *   - GraphQL `{ query, variables }`           -> the `variables` member object with the most scalar leaves
 *   - tRPC / SuperJSON `{ json, meta? }`       -> `json` (transport frame `['json']`)
 *   - tRPC POST batch `{ "0": { json } }`      -> the richest index-keyed member DTO (frame `['0', 'json']`); members
 *     with no object input (`{ "json": null }` / scalar `json`) ride along untouched
 *   - tRPC GET query `?batch=1&input=<url-encoded batch or { json }>` -> the same envelope, re-encoded by
 *     `encodeProtocolQueryInput` (other params kept verbatim)
 *   - root JSON array `[{ ...dto }]`           -> the array element DTO (frame `['<i>']`; Next.js Server Actions,
 *     positional args such as `[id, { ...dto }]`, tRPC array batches)
 *
 * Twin edits always mutate the parsed `root` and re-encode it verbatim (`JSON.stringify(root)`), so the original
 * array / batch frame is preserved on the wire. Kernel paths are DTO-relative: the transport `frame` prefix is
 * stripped from write/benign paths and from arm `requestJson`, and readback bodies (JSON, Next.js Flight
 * `text/x-component`, tRPC result envelopes on tRPC frames) are decoded into the same DTO coordinates.
 * Pure structural logic: zero app-specific vocabulary; every verdict still comes from the untouched kernel.
 */
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { parseJsonSafe } from '../inline/verify-prove-handlers-shared.ts'
import { readJsonPath, scalarLeaves, toProtocolArm } from './non-authz-choreo-primitives.ts'

export type ProtocolInputKind = 'object' | 'graphql' | 'trpc' | 'array'

export interface ProtocolInputScope {
  readonly kind: ProtocolInputKind
  /** Parsed body root; an array root is an index-keyed record (re-encoded verbatim by `JSON.stringify`). */
  readonly root: Record<string, unknown>
  /** Leaf-path prefix every twin edit is confined to (`null` = the whole plain object). */
  readonly scope: readonly string[] | null
  /** Transport frame prefix stripped from kernel paths (`[]` for plain-object / GraphQL bodies). */
  readonly frame: readonly string[]
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const leafCount = (v: unknown): number => (isPlainObject(v) ? scalarLeaves(v).length : 0)

/** SuperJSON / tRPC wire envelope: only `json` (+ optional `meta`) members, `json` a plain object. */
const isSuperJsonEnvelope = (v: unknown): v is { json: Record<string, unknown> } =>
  isPlainObject(v) &&
  isPlainObject(v.json) &&
  Object.keys(v).every(k => k === 'json' || k === 'meta')

/** Any SuperJSON wire member (`json` may be `null` / scalar for no-input or primitive-input procedures). */
const isSuperJsonWire = (v: unknown): v is { json: unknown; meta?: unknown } =>
  isPlainObject(v) && 'json' in v && Object.keys(v).every(k => k === 'json' || k === 'meta')

/** Frame of the richest DTO among index-keyed members (array elements or `{ "0": ... }` batch members). */
function indexedDtoFrame(members: readonly [string, unknown][]): readonly string[] | null {
  let best: readonly string[] | null = null
  let most = 0
  for (const [k, v] of members) {
    const [frame, n] = isSuperJsonWire(v) ? [[k, 'json'], leafCount(v.json)] : [[k], leafCount(v)]
    if (n > most) [best, most] = [frame, n]
  }
  return best
}

/** GraphQL `variables` input object (most scalar leaves), else `variables` itself. */
function graphqlScope(variables: Record<string, unknown>): readonly string[] {
  let scope: readonly string[] = ['variables']
  let most = 0
  for (const [k, v] of Object.entries(variables)) {
    const n = leafCount(v)
    if (n > most) [scope, most] = [['variables', k], n]
  }
  return scope
}

const INDEX_KEY = /^(?:0|[1-9]\d*)$/

/**
 * Locate the mutation input DTO inside any supported request envelope (`null` for non-JSON bodies, scalar roots,
 * or arrays / batches without an object member). Fails closed on the registered leaf-depth ceiling.
 */
export function extractProtocolInputScope(
  raw: string | null | undefined,
): ProtocolInputScope | null {
  const parsed = parseJsonSafe(raw ?? '')
  if (Array.isArray(parsed)) {
    const frame = indexedDtoFrame(parsed.map((v, i) => [String(i), v]))
    if (!frame) return null
    const kind = frame.length > 1 ? 'trpc' : 'array'
    return { kind, root: parsed as unknown as Record<string, unknown>, scope: frame, frame }
  }
  if (!isPlainObject(parsed)) return null
  scalarLeaves(parsed) // depth ceiling before any edit
  if (typeof parsed.query === 'string' && isPlainObject(parsed.variables))
    return { kind: 'graphql', root: parsed, scope: graphqlScope(parsed.variables), frame: [] }
  if (isSuperJsonEnvelope(parsed))
    return { kind: 'trpc', root: parsed, scope: ['json'], frame: ['json'] }
  const entries = Object.entries(parsed)
  if (entries.length > 0 && entries.every(([k, v]) => INDEX_KEY.test(k) && isSuperJsonWire(v))) {
    const frame = indexedDtoFrame(entries)
    if (frame) return { kind: 'trpc', root: parsed, scope: frame, frame }
  }
  return { kind: 'object', root: parsed, scope: null, frame: [] }
}

interface QueryInputSlot {
  readonly path: string
  readonly entries: readonly string[]
  readonly index: number
  readonly value: string
}

const safeDecode = (raw: string): string | null => {
  try {
    return decodeURIComponent(raw.replace(/\+/g, ' '))
  } catch {
    return null
  }
}

/** The (first) tRPC `input=` query entry of a path-and-query (`#` fragment dropped). */
function queryInputSlot(pathAndQuery: string): QueryInputSlot | null {
  const q = pathAndQuery.split('#', 1)[0] ?? ''
  const at = q.indexOf('?')
  if (at < 0) return null
  const entries = q.slice(at + 1).split('&')
  const index = entries.findIndex(e => e.startsWith('input='))
  const value = index >= 0 ? safeDecode(entries[index]!.slice('input='.length)) : null
  return value === null ? null : { path: q.slice(0, at), entries, index, value }
}

/** Re-encode an (edited) query input `root` into `pathAndQuery`, keeping every other query entry verbatim. */
export function encodeProtocolQueryInput(pathAndQuery: string, root: unknown): string | null {
  const slot = queryInputSlot(pathAndQuery)
  if (!slot) return null
  const entries = [...slot.entries]
  entries[slot.index] = `input=${encodeURIComponent(JSON.stringify(root))}`
  return `${slot.path}?${entries.join('&')}`
}

/** `[frame, envelope]` pairs of every SuperJSON wire envelope in a single / batched / array tRPC root. */
function superJsonEnvelopes(root: unknown): [string, Record<string, unknown>][] {
  if (isSuperJsonWire(root)) return [['', root]]
  if (!isPlainObject(root) && !Array.isArray(root)) return []
  return Object.entries(root).flatMap(([k, v]) =>
    INDEX_KEY.test(k) && isSuperJsonWire(v) ? [[k, v] as [string, Record<string, unknown>]] : [],
  )
}

const jsonKind = (v: unknown): string =>
  v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v

/** True when every scalar leaf keeps its JSON type (an ID rebind, not a value-kind change). */
function sameLeafKinds(a: unknown, b: unknown): boolean {
  if (isPlainObject(a) && isPlainObject(b)) {
    const ka = Object.keys(a)
    return ka.length === Object.keys(b).length && ka.every(k => k in b && sameLeafKinds(a[k], b[k]))
  }
  if (Array.isArray(a) && Array.isArray(b))
    return a.length === b.length && a.every((v, i) => sameLeafKinds(v, b[i]))
  return jsonKind(a) === jsonKind(b)
}

/**
 * Restore the original SuperJSON `meta` (`bigint` / `Date` / `undefined` annotations) on every envelope of a
 * re-encoded tRPC JSON whose `json` leaves kept their types (type-preserving entity rebinds). Envelopes whose
 * leaf kinds changed keep the re-encoded (pruned) `meta`. Returns `encoded` verbatim when nothing changes.
 */
export function restoreSuperJsonMeta(original: string, encoded: string): string {
  const before = parseJsonSafe(original)
  const after = parseJsonSafe(encoded)
  const prior = new Map(superJsonEnvelopes(before))
  let changed = false
  for (const [k, env] of superJsonEnvelopes(after)) {
    const orig = prior.get(k)
    if (!orig || !('meta' in orig) || JSON.stringify(orig.meta) === JSON.stringify(env.meta))
      continue
    if (!sameLeafKinds(orig.json, env.json)) continue
    env.meta = orig.meta
    changed = true
  }
  return changed ? JSON.stringify(after) : encoded
}

/** Query-input variant of `restoreSuperJsonMeta` for tRPC GET `input=` params. */
export function restoreQuerySuperJsonMeta(originalPathAndQuery: string, encoded: string): string {
  const orig = queryInputSlot(originalPathAndQuery)
  const next = queryInputSlot(encoded)
  if (!orig || !next) return encoded
  const restored = restoreSuperJsonMeta(orig.value, next.value)
  return restored === next.value
    ? encoded
    : (encodeProtocolQueryInput(encoded, parseJsonSafe(restored)) ?? encoded)
}

/** DTO-relative kernel path (strips the transport frame; paths outside the frame stay as-is). */
export function unframePath(path: readonly string[], frame: readonly string[]): string[] {
  const inside = frame.every((seg, i) => path[i] === seg)
  return inside ? path.slice(frame.length) : [...path]
}

/** Re-root a readback value into request-root coordinates (`{ "0": value }` for frame `['0']`). */
function frameReadback(value: unknown, frame: readonly string[]): unknown {
  let out = value
  for (const seg of [...frame].reverse()) {
    const wrap: Record<string, unknown> = {}
    Object.defineProperty(wrap, seg, { value: out, enumerable: true, writable: true })
    out = wrap
  }
  return out
}

/** tRPC result / SuperJSON wire envelopes (single-element batches included); error envelopes pass through. */
function unwrapRpcEnvelope(value: unknown): unknown {
  let v = Array.isArray(value) && value.length === 1 ? value[0] : value
  if (isPlainObject(v) && isPlainObject(v.result) && 'data' in v.result) v = v.result.data
  return isSuperJsonEnvelope(v) ? v.json : v
}

/**
 * Readback / response JSON of one host-recorded exchange: plain JSON first, else the first clean data row of a
 * Next.js Flight (`text/x-component`) stream (any error / auth / redirect frame fails closed to `undefined`).
 * tRPC result envelopes are unwrapped only for tRPC-framed writes (`unwrapRpc`).
 */
export function decodeResponseJson(fact: Readonly<HostExchangeFact>, unwrapRpc = false): unknown {
  const body = fact.rawResponseBody ?? ''
  const json = parseJsonSafe(body) ?? extractNextActionFlightData(fact.responseHeaders, body)
  return unwrapRpc ? unwrapRpcEnvelope(json) : json
}

/** Protocol-decoded readback JSON re-rooted into the write's request-root coordinates (twin-edit comparisons). */
export const framedReadback = (
  fact: Readonly<HostExchangeFact>,
  input: ProtocolInputScope,
): unknown => frameReadback(decodeResponseJson(fact, input.kind === 'trpc'), input.frame)

/** Kernel protocol arm with DTO-relative `requestJson` and a protocol-decoded `responseJson`. */
export function protocolArmOf(fact: Readonly<HostExchangeFact>, unwrapRpc = false) {
  const arm = toProtocolArm(fact)
  const input = extractProtocolInputScope(fact.rawRequestBody)
  const requestJson =
    input && input.frame.length > 0 ? readJsonPath(input.root, input.frame).value : arm.requestJson
  return { ...arm, requestJson, responseJson: decodeResponseJson(fact, unwrapRpc) }
}

/**
 * Unified protocol input scope for the non-AuthZ authority-twin choreography and fact-log projection.
 *
 * One parser for every request envelope a mutation input object (DTO) rides in:
 *   - plain JSON object (REST)                 -> whole object, no frame
 *   - GraphQL `{ query, variables }`           -> the `variables` member object with the most scalar leaves
 *   - tRPC / SuperJSON `{ json, meta? }`       -> `json` (transport frame `['json']`)
 *   - tRPC POST batch `{ "0": { json } }`      -> the index-keyed member DTO (frame `['0', 'json']`)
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

/** Frame of the richest DTO among index-keyed members (array elements or `{ "0": ... }` batch members). */
function indexedDtoFrame(members: readonly [string, unknown][]): readonly string[] | null {
  let best: readonly string[] | null = null
  let most = 0
  for (const [k, v] of members) {
    const [frame, n] = isSuperJsonEnvelope(v)
      ? [[k, 'json'], leafCount(v.json)]
      : [[k], leafCount(v)]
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
  if (
    entries.length > 0 &&
    entries.every(([k, v]) => INDEX_KEY.test(k) && isSuperJsonEnvelope(v))
  ) {
    const frame = indexedDtoFrame(entries)
    if (frame) return { kind: 'trpc', root: parsed, scope: frame, frame }
  }
  return { kind: 'object', root: parsed, scope: null, frame: [] }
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

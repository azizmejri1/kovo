/**
 * Request / response envelope helpers for the non-AuthZ authority-twin choreography: the twin-edit input scope
 * (`extractProtocolInputScope` refined for JSON-RPC 2.0 call envelopes such as MCP `tools/call`) and HTTP-2xx refusal
 * envelopes (GraphQL `errors[]`, JSON-RPC `error` / tool `isError`), and the readback-sourced benign leaf a
 * stripped control write falls back to. Pure structural logic: zero app vocabulary.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { parseJsonSafe } from '../inline/verify-prove-handlers-shared.ts'
import {
  benignShape,
  EMAIL_SHAPE_RE,
  isProtoSeg,
  scalarLeaves,
  type ScalarLeaf,
} from './non-authz-choreo-primitives.ts'
import { extractProtocolInputScope } from './protocol-input-scope.ts'

export const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** JSON-RPC 2.0 call envelope (`{ jsonrpc, method, params: { name?, arguments } }`, e.g. MCP `tools/call`). */
export const jsonRpcArgsScope = (root: Record<string, unknown>): readonly string[] | null => {
  if (typeof root.jsonrpc !== 'string' || typeof root.method !== 'string') return null
  const params = root.params
  if (!isPlainObject(params)) return null
  return isPlainObject(params.arguments) ? ['params', 'arguments'] : ['params']
}
export type ChoreoInput = ReturnType<typeof extractProtocolInputScope> & {
  readonly jsonRpc: boolean
}
/**
 * Twin-edit scope of a write: `extractProtocolInputScope`, refined for JSON-RPC envelopes so edits stay inside the
 * call arguments (never `jsonrpc` / `method` / `params.name` / `id`). Frame stays `[]` (kernel paths keep the envelope).
 */
export function choreoInputScope(raw: string | null | undefined): ChoreoInput | null {
  const input = extractProtocolInputScope(raw)
  if (!input) return null
  const rpc = input.kind === 'object' ? jsonRpcArgsScope(input.root) : null
  return rpc ? { ...input, scope: rpc, jsonRpc: true } : { ...input, jsonRpc: false }
}

/** HTTP-2xx JSON-RPC response carrying an `error` member or a tool result flagged `isError` (the call was refused). */
export function hasJsonRpcError(fact: Readonly<HostExchangeFact>): boolean {
  const json = parseJsonSafe(fact.rawResponseBody ?? '')
  if (!isPlainObject(json)) return false
  if (json.error !== undefined && json.error !== null) return true
  return isPlainObject(json.result) && json.result.isError === true
}

/** HTTP-2xx GraphQL envelope carrying a non-empty `errors` array (the write was refused). */
export function hasGraphqlErrors(fact: Readonly<HostExchangeFact>): boolean {
  const json = parseJsonSafe(fact.rawResponseBody ?? '')
  return isPlainObject(json) && Array.isArray(json.errors) && json.errors.length > 0
}

/**
 * Readback leaf a control write (restricted field stripped, no benign field left) re-writes so it stays schema-valid:
 * a non-empty, benign-shaped string that is never a restricted key / value. DTO-overlapping keys first; a strict input
 * (GraphQL input object / JSON-RPC arguments) without DTO overlap only takes scalar siblings of the restricted key on
 * the SAME readback object (that object's own fields), never arbitrary response keys. Non-email values preferred.
 */
export function pickReadbackBenignLeaf(
  beforeJson: unknown,
  restrictedLeaves: readonly ScalarLeaf[],
  dto: { readonly paths: ReadonlyMap<string, readonly string[]>; readonly strict: boolean },
): ScalarLeaf | undefined {
  const restrictedKeys = new Set(restrictedLeaves.map(([p]) => p.at(-1)!))
  const restrictedValues = new Set(restrictedLeaves.map(([, v]) => v))
  const all = scalarLeaves(beforeJson)
  const candidates = all.filter(
    ([p, v]) =>
      typeof v === 'string' &&
      v.trim().length > 0 &&
      benignShape([p, v]) &&
      !p.some(isProtoSeg) &&
      !restrictedKeys.has(p.at(-1)!) &&
      !restrictedValues.has(v),
  )
  const parentKey = (p: readonly string[]) => p.slice(0, -1).join('\u0001')
  const owners = new Set(
    all.filter(([p]) => restrictedKeys.has(p.at(-1)!)).map(([p]) => parentKey(p)),
  )
  const inDto = candidates.filter(([p]) => dto.paths.has(p.at(-1)!))
  const siblings = candidates.filter(([p]) => owners.has(parentKey(p)))
  const pool = inDto.length > 0 ? inDto : dto.strict ? siblings : candidates
  return pool.find(([, v]) => !EMAIL_SHAPE_RE.test(String(v))) ?? pool[0]
}

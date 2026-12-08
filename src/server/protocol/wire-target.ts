/**
 * Synthetic operation-key wire-target translation (non-kernel, pure).
 *
 * Kovo identifies multiplexed operations with a synthetic fragment suffix on the route template
 * (`POST /graphql#gql:query:viewer`, `POST /page#next-action:<hex id>`, `#trpc:`, `#ws:`, `#socketio:`). That suffix is an
 * operation IDENTITY, never part of the wire request-target: a URL fragment is never sent, so a request that keeps it
 * silently drops the operation selector (no `Next-Action` header, no GraphQL document) and probes the bare transport.
 *
 * `translateSyntheticWireTarget` is the one shared primitive every wire egress entrypoint runs (option7 `http_send`
 * normalization, the live broker egress, and the verification RPC bridge):
 *   - `#next-action:<id>` -> strip the suffix and inject `Next-Action: <id>` unless the caller set it explicitly;
 *   - `#gql:<kind>:<field>` -> strip the suffix, optionally re-route to the operation's observed transport mount
 *     (`graphqlMountIndex`, keyed by opId), and fail closed with `SYNTHETIC_OPKEY_NEEDS_GQL_BODY` when a POST carries no
 *     GraphQL document (the suffix never stands in for one);
 *   - `#trpc:` / `#ws:` / `#socketio:` -> strip the suffix (the transport path already selects the procedure / socket);
 *   - any other `#fragment` is left untouched so `RequestBroker` admission rejects it fail-closed.
 * Every translation is recorded as the `protocol.wire_target.synthetic_op_translated` live-trace counter.
 */
import { bumpForkCounter } from './fork-captured-request.ts'
import { isPlainObj, parseJsonSafe } from './slot-codec-framings.ts'

export const WIRE_TARGET_SYNTHETIC_OP_TRANSLATED = 'protocol.wire_target.synthetic_op_translated'

export type SyntheticOpProtocol = 'gql' | 'next-action' | 'trpc' | 'ws' | 'socketio'

export interface SyntheticOpSuffix {
  readonly protocol: SyntheticOpProtocol
  /** Operation id after `<protocol>:` (`query:viewer`, a lowercase action id, `user.byId`, ...). */
  readonly opId: string
}

export type WireTargetErrorCode = 'SYNTHETIC_OPKEY_MALFORMED' | 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY'

export interface WireTargetError {
  readonly ok: false
  readonly errorCode: WireTargetErrorCode
  readonly message: string
  readonly hint: string
}

export type SyntheticFragmentSplit =
  | { readonly ok: true; readonly path: string; readonly suffix: SyntheticOpSuffix | null }
  | WireTargetError

export interface SyntheticWireTargetInput {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string | null
  /** GraphQL opId (`<kind>:<field>` or bare `<field>`) -> observed transport mount (`/metadata`, `/graphql`). */
  readonly graphqlMountIndex?: ReadonlyMap<string, string>
}

export type SyntheticWireTarget =
  | {
      readonly ok: true
      /** Clean wire request-target (no synthetic suffix). */
      readonly path: string
      /** Caller headers plus any protocol header the suffix implies (a fresh object; the input is never mutated). */
      readonly headers: Record<string, string>
      /** The translated suffix, or `null` when the path carried none (unknown fragments stay in `path`). */
      readonly translated: SyntheticOpSuffix | null
    }
  | WireTargetError

const SYNTHETIC_FRAGMENT_RE = /^#(gql|next-action|trpc|ws|socketio):([^\s#?]+)(\?[^#]*)?$/
/** Next.js Server Action ids: a hex digest (40 chars; newer builds prefix a 2-char hex tag). */
const NEXT_ACTION_ID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{2})?$/i
const GQL_OP_ID_RE = /^(?:(?:query|mutation|subscription):)?[_A-Za-z][_0-9A-Za-z]*$/
const SAFE_MOUNT_RE = /^\/(?!\/)[^\s#?]*$/

const malformed = (message: string, hint: string): WireTargetError => ({
  ok: false,
  errorCode: 'SYNTHETIC_OPKEY_MALFORMED',
  message,
  hint,
})

function joinQuery(base: string, trailingQuery: string | undefined): string {
  const path = base.length === 0 ? '/' : base
  if (!trailingQuery || trailingQuery.length <= 1) return path
  return path.includes('?') ? `${path}&${trailingQuery.slice(1)}` : `${path}${trailingQuery}`
}

/**
 * Split a recognized synthetic operation suffix off a wire path. A non-standard query written after the suffix
 * (`/x#trpc:a.b?input=...`) is folded back onto the clean path. Unknown fragments return the path untouched with
 * `suffix: null`; a recognized protocol with a malformed opId fails closed.
 */
export function stripSyntheticOperationFragment(path: string): SyntheticFragmentSplit {
  const hashAt = path.indexOf('#')
  if (hashAt < 0) return { ok: true, path, suffix: null }
  const m = SYNTHETIC_FRAGMENT_RE.exec(path.slice(hashAt))
  if (!m) return { ok: true, path, suffix: null }
  const protocol = m[1] as SyntheticOpProtocol
  const rawOpId = m[2]!
  const clean = joinQuery(path.slice(0, hashAt), m[3])
  if (protocol === 'next-action' && !NEXT_ACTION_ID_RE.test(rawOpId)) {
    return malformed(
      'The #next-action: operation key does not carry a hex Server Action id.',
      `Send POST ${clean} with the Server Action id in the Next-Action header (a hex digest from the page bundle).`,
    )
  }
  if (protocol === 'gql' && !GQL_OP_ID_RE.test(rawOpId)) {
    return malformed(
      'The #gql: operation key is not of the form <query|mutation|subscription>:<rootField>.',
      `Send the GraphQL document in the request body to ${clean}; the #gql: suffix is an operation key, not a path.`,
    )
  }
  const opId = protocol === 'next-action' ? rawOpId.toLowerCase() : rawOpId
  return { ok: true, path: clean, suffix: { protocol, opId } }
}

const hasHeaderCI = (headers: Readonly<Record<string, string>>, lower: string): boolean =>
  Object.keys(headers).some(k => k.toLowerCase() === lower)

/** True when a POST body carries a GraphQL document (`query` string or persisted-query extension, single or batched). */
function hasGraphqlDocument(body: string | null | undefined): boolean {
  if (typeof body !== 'string' || body.trim().length === 0) return false
  const parsed = parseJsonSafe(body)
  // Non-JSON bodies (`application/graphql` raw documents) carry the document verbatim.
  if (!parsed.ok) return true
  const carries = (v: unknown): boolean =>
    isPlainObj(v) &&
    ((typeof v.query === 'string' && v.query.trim().length > 0) ||
      (isPlainObj(v.extensions) && isPlainObj(v.extensions.persistedQuery)))
  return Array.isArray(parsed.value)
    ? parsed.value.length > 0 && parsed.value.every(carries)
    : carries(parsed.value)
}

function routeGraphqlMount(
  clean: string,
  opId: string,
  index: ReadonlyMap<string, string> | undefined,
): string {
  const field = opId.includes(':') ? opId.slice(opId.indexOf(':') + 1) : opId
  const mount = index?.get(opId) ?? index?.get(field)
  if (!mount || !SAFE_MOUNT_RE.test(mount)) return clean
  const q = clean.indexOf('?')
  return q < 0 ? mount : `${mount}${clean.slice(q)}`
}

/** Pure synthetic operation-key -> wire request-target translation (see the module doc). */
export function translateSyntheticWireTarget(input: SyntheticWireTargetInput): SyntheticWireTarget {
  const headers: Record<string, string> = { ...(input.headers ?? {}) }
  const split = stripSyntheticOperationFragment(input.path)
  if (!split.ok) return split
  const { suffix } = split
  if (!suffix) return { ok: true, path: input.path, headers, translated: null }
  let path = split.path
  if (suffix.protocol === 'next-action') {
    if (!hasHeaderCI(headers, 'next-action')) headers['Next-Action'] = suffix.opId
  } else if (suffix.protocol === 'gql') {
    path = routeGraphqlMount(path, suffix.opId, input.graphqlMountIndex)
    if (input.method.trim().toUpperCase() === 'POST' && !hasGraphqlDocument(input.body)) {
      return {
        ok: false,
        errorCode: 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY',
        message: `POST to the #gql:${suffix.opId} operation key has no GraphQL document in the body.`,
        hint: `Send POST ${path} with a JSON body { "query": <document selecting ${suffix.opId}>, "variables": {...} }.`,
      }
    }
  }
  return { ok: true, path, headers, translated: suffix }
}

/** Wire egress seam: `translateSyntheticWireTarget` + the `protocol.wire_target.synthetic_op_translated` counter. */
export function applySyntheticWireTarget(input: SyntheticWireTargetInput): SyntheticWireTarget {
  const out = translateSyntheticWireTarget(input)
  if (out.ok && out.translated) bumpForkCounter(WIRE_TARGET_SYNTHETIC_OP_TRANSLATED)
  return out
}

/** Thrown by egress entrypoints that cannot return a structured tool error; the message carries code + hint. */
export class SyntheticWireTargetError extends Error {
  readonly code: WireTargetErrorCode
  readonly hint: string
  constructor(err: WireTargetError) {
    super(`${err.errorCode}: ${err.message} ${err.hint}`)
    this.name = 'SyntheticWireTargetError'
    this.code = err.errorCode
    this.hint = err.hint
  }
}

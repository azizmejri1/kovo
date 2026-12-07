/**
 * V10-P1 Universal Operation IR — a language-agnostic decode of one HTTP / WS exchange into a canonical
 * logical operation (`OperationKey`) and a semantic outcome (`SemanticOutcome`), independent of the
 * backend stack (Node, Python, Go, Rust, Ruby) and of the transport envelope:
 *
 *   rest         `METHOD /normalized/path`
 *   graphql      `POST /graphql#gql:query:search`
 *   trpc         `GET /api/trpc/recipient.suggestions.find`   (batches: position-preserving, comma-joined procedures)
 *   next-action  `POST /settings#next-action:<actionId>`
 *   jsonrpc      `POST /rpc#jsonrpc:<method>`
 *   ws           `WS /ws#msg:<type>`
 *   socketio     `socketio:EVENT /socket.io#ns:<namespace>#event:<eventName>`   (Engine.IO v3/v4 polling + WebSocket)
 *
 * Multiplexed endpoints (`/graphql`, `/api/trpc/*`, a page receiving several Server Actions, a JSON-RPC
 * dispatcher) therefore never share negative-cache / dedup / route state across distinct operations, and
 * `200 + errors[]` authorization denials decode as `denied`, never as a succeeding read or mutation.
 *
 * Defensive QA framing: outcomes are triage labels for control vs. variant differentials, never verdicts.
 * Pure, synchronous, zero I/O, zero external dependencies — importable by the confirmation kernel.
 */
import { normalizePathTemplate } from '../core/url/path-shape.ts'
import {
  decodeGraphqlRequest, decodeGraphqlResponse, graphqlOverlapSets, graphqlResponseHasTypedTargetDenial,
  inspectGraphqlRequestView, parseGraphqlOperationSelection, type GraphqlSlotInfo, type GraphqlSlotSelection,
} from './codecs/graphql.ts'
import { decodeJsonRpcRequest, decodeJsonRpcResponse, decodeWsRequest, decodeWsResponse, isWebSocketRequest, rpcIdKey } from './codecs/jsonrpc-ws.ts'
import { decodeNextActionRequest, decodeNextActionResponse } from './codecs/next-action.ts'
import { decodeSocketIoRequest, decodeSocketIoResponse, isSocketIoDecodeFailure } from './codecs/socketio.ts'
import {
  decodeFormFields, decodeRestRequest, decodeRestResponse, hasMediaType, headerCI, isOversizedJsonText, isRecord, isSubstantive, parseJsonLoose,
  parseMultipartFields, setArg,
} from './codecs/rest.ts'
import { decodeTrpcRequest, decodeTrpcResponse } from './codecs/trpc.ts'
export type { GraphqlSlotInfo, GraphqlSlotSelection }

export type ProtocolTransport = 'rest' | 'graphql' | 'trpc' | 'next-action' | 'jsonrpc' | 'ws' | 'socketio'
export type SemanticOutcome = 'ok' | 'denied' | 'not_found' | 'invalid' | 'error'

/** Canonical logical operation identity. `origin` is carried for routing but excluded from {@link formatOperationKey}. */
export interface OperationKey {
  readonly origin: string
  readonly transport: ProtocolTransport
  readonly method: string
  readonly pathTemplate: string
  readonly opId: string
}

export interface ArgSlot { readonly name: string; readonly location: 'path' | 'query' | 'body' | 'header'; readonly valueType: string }

export interface DecodedRequest {
  readonly transport: ProtocolTransport
  readonly opId: string
  /** Canonical serialized key ({@link formatOperationKey}); never contains the origin or concrete id values. */
  readonly operationKey: string
  readonly key: OperationKey
  readonly isReadOperation: boolean
  readonly isBatch?: boolean
  readonly subOperations?: string[]
  /** JSON-RPC per-call id keys in request order (`''` = notification) for id-based batch response correlation. */
  readonly rpcIds?: readonly string[]
  readonly args: Record<string, unknown>
  readonly argSlots: ArgSlot[]
}

export interface DecodedResponse {
  readonly transport: ProtocolTransport
  readonly outcome: SemanticOutcome
  readonly denialReason?: string
  readonly hasSubstantiveData: boolean
  readonly dataPayload?: unknown
}

/** Raw request as investigators / brokers record it (`path` may carry a query string; `body` text or parsed JSON). */
export interface ProtocolRequestInput {
  readonly origin?: string
  readonly method?: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
}

export interface ProtocolResponseInput {
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly json?: unknown
}

/** Normalized request view handed to codecs (lowercased headers, merged query, parsed JSON body). */
export interface ProtocolRequestView {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly query: Readonly<Record<string, string>>
  readonly headers: Readonly<Record<string, string>>
  readonly hasDuplicateQueryKey?: boolean
  /** JSON-looking body over the parse bound: decoded as an explicit `#oversized_body` operation, never a silent REST fallback. */
  readonly oversizedBody?: boolean
  readonly bodyText?: string
  readonly bodyJson?: unknown
}

export interface ProtocolResponseView {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly bodyText?: string
  readonly json?: unknown
}

/** Codec request decode before the IR assembles the {@link OperationKey}; `method`/`pathTemplate` override the wire values. */
export interface CodecRequestMatch {
  readonly opId: string
  readonly isReadOperation: boolean
  readonly isBatch?: boolean
  readonly subOperations?: string[]
  readonly rpcIds?: readonly string[]
  readonly args: Record<string, unknown>
  readonly argSlots: ArgSlot[]
  readonly method?: string
  readonly pathTemplate?: string
}

export type CodecResponseDecode = Omit<DecodedResponse, 'transport'>

const ABSOLUTE_URL_PREFIX_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i
const OVERSIZED_OP_ID = 'oversized_body'

function normalizeOrigin(origin: string | undefined): string {
  let o = (origin ?? '').trim().toLowerCase()
  while (o.length > 1 && o.endsWith('/')) o = o.slice(0, -1)
  return o
}

/** Lowercased header bag; case-variant duplicates with differing values are comma-joined (RFC 9110), never last-wins. */
function lowerHeaders(headers: Readonly<Record<string, string>> | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (typeof v !== 'string') continue
    const lk = k.trim().toLowerCase(), prev = hasOwn.call(out, lk) ? out[lk] : undefined
    setArg(out, lk, prev === undefined || prev.trim() === v.trim() ? v : `${prev}, ${v}`)
  }
  return out
}

function toRequestView(req: ProtocolRequestInput): ProtocolRequestView {
  const rawPath = (typeof req.path === 'string' ? req.path : '/').replace(ABSOLUTE_URL_PREFIX_RE, '') || '/'
  const qIdx = rawPath.indexOf('?'), query: Record<string, string> = {}
  let dup = false
  if (qIdx >= 0) {
    for (const [k, v] of new URLSearchParams(rawPath.slice(qIdx + 1).split('#')[0])) { if (hasOwn.call(query, k)) dup = true; setArg(query, k, v) }
  }
  for (const [k, v] of Object.entries(req.query ?? {})) {
    if (typeof v !== 'string') continue
    if (hasOwn.call(query, k) && query[k] !== v) dup = true
    setArg(query, k, v)
  }
  const bodyText = typeof req.body === 'string' ? req.body : undefined
  const bodyJson = req.body !== undefined && req.body !== null && typeof req.body !== 'string' ? req.body : parseJsonLoose(bodyText)
  return {
    origin: normalizeOrigin(req.origin), method: (req.method ?? 'GET').trim().toUpperCase() || 'GET', pathTemplate: normalizePathTemplate(rawPath),
    query, headers: lowerHeaders(req.headers), ...(dup ? { hasDuplicateQueryKey: true } : {}),
    ...(bodyJson === undefined && isOversizedJsonText(bodyText) ? { oversizedBody: true } : {}),
    ...(bodyText !== undefined ? { bodyText } : {}), ...(bodyJson !== undefined ? { bodyJson } : {}),
  }
}

function toResponseView(res: ProtocolResponseInput): ProtocolResponseView {
  const json = res.json !== undefined ? res.json : parseJsonLoose(res.body)
  return { status: res.status, headers: lowerHeaders(res.headers), ...(typeof res.body === 'string' ? { bodyText: res.body } : {}), ...(json !== undefined ? { json } : {}) }
}

/**
 * Canonical string form (origin excluded): REST/tRPC `METHOD /path`, every multiplexed transport `METHOD /path#<opId>`,
 * Socket.IO `socketio:<PACKET KIND> /path#<opId>` (its method is a Socket.IO packet kind, never an HTTP verb).
 */
export function formatOperationKey(key: OperationKey): string {
  if (key.opId === OVERSIZED_OP_ID) return `${key.method} ${key.pathTemplate}#${key.opId}`
  if (key.transport === 'socketio') return `socketio:${key.method} ${key.pathTemplate}#${key.opId}`
  return key.transport === 'rest' || key.transport === 'trpc' ? `${key.method} ${key.pathTemplate}` : `${key.method} ${key.pathTemplate}#${key.opId}`
}

function matchTransport(view: ProtocolRequestView): { transport: ProtocolTransport; match: CodecRequestMatch } {
  const nextAction = decodeNextActionRequest(view)
  if (nextAction) return { transport: 'next-action', match: nextAction }
  const socketio = decodeSocketIoRequest(view)
  if (socketio) return { transport: 'socketio', match: socketio }
  if (isWebSocketRequest(view)) return { transport: 'ws', match: decodeWsRequest(view) }
  if (view.oversizedBody) return { transport: 'rest', match: { opId: OVERSIZED_OP_ID, isReadOperation: false, args: {}, argSlots: [] } }
  const trpc = decodeTrpcRequest(view)
  if (trpc) return { transport: 'trpc', match: trpc }
  const graphql = decodeGraphqlRequest(view)
  if (graphql) return { transport: 'graphql', match: graphql }
  const jsonrpc = decodeJsonRpcRequest(view)
  if (jsonrpc) return { transport: 'jsonrpc', match: jsonrpc }
  return { transport: 'rest', match: decodeRestRequest(view) }
}

/** Decode a request into its canonical logical operation. Pure; never throws on malformed bodies (falls back to REST). */
export function decodeProtocolRequest(req: ProtocolRequestInput): DecodedRequest {
  const view = toRequestView(req)
  const { transport, match } = matchTransport(view)
  const key: OperationKey = { origin: view.origin, transport, method: match.method ?? view.method, pathTemplate: match.pathTemplate ?? view.pathTemplate, opId: match.opId }
  return {
    transport, opId: match.opId, operationKey: formatOperationKey(key), key, isReadOperation: match.isReadOperation,
    ...(match.isBatch ? { isBatch: true } : {}), ...(match.subOperations ? { subOperations: [...match.subOperations] } : {}),
    ...(match.rpcIds ? { rpcIds: [...match.rpcIds] } : {}), args: match.args, argSlots: match.argSlots,
  }
}

function isDecodedRequest(req: ProtocolRequestInput | DecodedRequest): req is DecodedRequest {
  return typeof (req as DecodedRequest).operationKey === 'string' && typeof (req as DecodedRequest).transport === 'string'
}

/**
 * Classify a response against its (raw or already-decoded) request. Fail-closed per transport: GraphQL / tRPC /
 * JSON-RPC / WS error envelopes and Next.js auth-denial Flight frames are never `ok`, whatever the HTTP status.
 */
export function decodeProtocolResponse(req: ProtocolRequestInput | DecodedRequest, res: ProtocolResponseInput): DecodedResponse {
  const decoded = isDecodedRequest(req) ? req : decodeProtocolRequest(req)
  const view = toResponseView(res)
  let body: CodecResponseDecode
  switch (decoded.transport) {
    case 'graphql': body = decodeGraphqlResponse(view); break
    case 'trpc': body = decodeTrpcResponse(view, decoded.isBatch === true); break
    case 'jsonrpc': body = decodeJsonRpcResponse(view, decoded); break
    case 'ws': body = decodeWsResponse(view); break
    case 'socketio': body = decodeSocketIoResponse(view, decoded); break
    case 'next-action': {
      // The decoded action id is authoritative (header or no-JS `$ACTION_ID_` form field) for the Flight classifier.
      const headers = { ...(isDecodedRequest(req) ? {} : lowerHeaders(req.headers)), 'next-action': decoded.opId.slice('next-action:'.length) }
      body = decodeNextActionResponse({ origin: decoded.key.origin, method: decoded.key.method, pathTemplate: decoded.key.pathTemplate, query: {}, headers }, view)
      break
    }
    default: body = decodeRestResponse(view)
  }
  return { transport: decoded.transport, ...body }
}

export function isSemanticDenial(decoded: Pick<DecodedResponse, 'outcome'>): boolean { return decoded.outcome === 'denied' }
export function isSemanticSuccess(decoded: Pick<DecodedResponse, 'outcome'>): boolean { return decoded.outcome === 'ok' }
export function isProtocolReadOperation(decoded: Pick<DecodedRequest, 'isReadOperation'>): boolean { return decoded.isReadOperation }

/** Per-slot GraphQL inspection (resolved fragments, per-slot query/persisted-hash canonical signature). */
export function inspectGraphqlRequestSlots(req: ProtocolRequestInput): GraphqlSlotInfo[] | null {
  return inspectGraphqlRequestView(toRequestView(req))
}

/** B3: True iff every target GraphQL slot/root-field carries a typed denial error bound to that field (`path[0]`, or pathless ONLY when it is the sole root field). */
export function graphqlHasTypedTargetDenial(
  ctrlReqInput: ProtocolRequestInput, ctrlResJson: unknown, isTypedError: (err: unknown) => boolean, probeResJson?: unknown,
): boolean {
  return graphqlResponseHasTypedTargetDenial(inspectGraphqlRequestView(toRequestView(ctrlReqInput)), ctrlResJson, isTypedError, probeResJson)
}

function trpcPrefix(pathTemplate: string): string {
  const segs = pathTemplate.split('/').filter(Boolean)
  const idx = segs.lastIndexOf('trpc')
  return idx >= 0 ? `/${segs.slice(0, idx + 1).join('/')}` : pathTemplate
}

function batchSubOpsWithData(dReq: DecodedRequest, resJson: unknown, requireSubstantive: boolean, creditAmbiguous: boolean): Set<string> {
  const ops = dReq.subOperations ?? [dReq.opId]
  const items = Array.isArray(resJson) ? resJson : [resJson]
  const out = new Set<string>()
  // JSON-RPC batch replies may arrive in any order and omit notifications: correlate by `id`, never by array index. An id
  // repeated in the request or reply is ambiguous: the anon side credits every candidate (fail-closed veto), the probe none.
  const ids = dReq.transport === 'jsonrpc' && dReq.isBatch ? dReq.rpcIds ?? [] : undefined
  for (let i = 0; i < ops.length; i += 1) {
    const id = ids?.[i]
    const cands = ids ? (id ? items.filter(x => rpcIdKey(x) === id) : []) : [items[i]]
    if (ids && !creditAmbiguous && (cands.length > 1 || ids.indexOf(id!) !== ids.lastIndexOf(id!))) continue
    const hasData = (raw: unknown): boolean => {
      const it = isRecord(raw) ? raw : undefined
      const hasErr = it !== undefined && it.error !== undefined && it.error !== null
      const dataVal = dReq.transport === 'trpc'
        ? (it && isRecord(it.result) ? (isRecord(it.result.data) && 'json' in it.result.data ? it.result.data.json : it.result.data) : undefined)
        : (it ? it.result : undefined)
      return !hasErr && (!requireSubstantive || isSubstantive(dataVal))
    }
    if (cands.some(hasData)) out.add(ops[i]!)
  }
  return out
}

/**
 * True when an anonymous successful/data-bearing operation overlaps a probe's data-bearing operation/root-fields
 * for public-route vetoing (B4): splits batches into sub-operations, resolves GraphQL fragment spreads, and checks
 * overlap against probe data-bearing root fields while keeping disjoint operations (e.g. `__typename` vs `getRecord`) separate.
 */
export function protocolOperationsOverlapForPublicVeto(
  anonReqInput: ProtocolRequestInput, anonResInput: ProtocolResponseInput,
  probeReqInput: ProtocolRequestInput, probeResInput: ProtocolResponseInput,
): boolean {
  const anonView = toRequestView(anonReqInput), probeView = toRequestView(probeReqInput)
  const anonReq = decodeProtocolRequest(anonReqInput), probeReq = decodeProtocolRequest(probeReqInput)
  if (anonReq.transport !== probeReq.transport) return false
  if (probeReq.transport === 'rest') return true
  if (probeReq.transport === 'next-action' || probeReq.transport === 'ws') return anonReq.operationKey === probeReq.operationKey
  if (probeReq.transport === 'socketio') return socketIoOperationsOverlap(anonReq, probeReq)
  const anonResView = toResponseView(anonResInput), probeResView = toResponseView(probeResInput)
  if (probeReq.transport === 'graphql') {
    if (anonReq.key.pathTemplate !== probeReq.key.pathTemplate) return false
    const aSlots = inspectGraphqlRequestView(anonView), pSlots = inspectGraphqlRequestView(probeView)
    if (!aSlots || !pSlots) return anonReq.operationKey === probeReq.operationKey
    const a = graphqlOverlapSets(aSlots, anonResView.json, 'anon'), p = graphqlOverlapSets(pSlots, probeResView.json, 'probe')
    const anonHasSubstantiveField = a.typed.size > 0 || a.anyField.size > 0 || a.persisted.size > 0
    // Fail-closed on parser/fragment-depth truncation: an unparsed/padded or >MAX_FRAG_DEPTH query cannot evade the anon public-route veto.
    if (anonHasSubstantiveField && (pSlots.some(s => s.truncated) || aSlots.some(s => s.truncated))) return true
    for (const tok of p.typed) if (a.typed.has(tok)) return true
    for (const h of p.persisted) if (a.persisted.has(h)) return true
    if (a.persisted.size > 0 || p.persisted.size > 0) for (const f of p.anyField) if (a.anyField.has(f)) return true
    return false
  }
  if (probeReq.transport === 'trpc') {
    if (trpcPrefix(anonReq.key.pathTemplate) !== trpcPrefix(probeReq.key.pathTemplate)) return false
  } else if (anonReq.key.pathTemplate !== probeReq.key.pathTemplate) {
    return false
  }
  const aOps = batchSubOpsWithData(anonReq, anonResView.json, true, true)
  const pDataOps = batchSubOpsWithData(probeReq, probeResView.json, true, false)
  const pOps = pDataOps.size > 0 ? pDataOps : new Set(probeReq.subOperations ?? [probeReq.opId])
  for (const op of pOps) if (aOps.has(op)) return true
  return false
}

/**
 * Socket.IO public-veto overlap: same mount path and at least one shared `ns:<namespace>#<kind>[:<event>]` sub-operation.
 * Distinct namespaces / events never alias; an undecodable (malformed / oversized) anon payload overlaps fail-closed.
 */
function socketIoOperationsOverlap(anonReq: DecodedRequest, probeReq: DecodedRequest): boolean {
  if (anonReq.key.pathTemplate !== probeReq.key.pathTemplate) return false
  if (isSocketIoDecodeFailure(anonReq.opId)) return true
  const anonOps = new Set(anonReq.subOperations ?? [anonReq.opId])
  return (probeReq.subOperations ?? [probeReq.opId]).some(op => anonOps.has(op))
}

/**
 * Structured denial-reason tokens that mean "the caller is not authenticated" (vs. authenticated-but-forbidden).
 * Reasons are codec-produced codes (`UNAUTHENTICATED`, `http_401`, `status_401`, `auth_redirect`, ...); matching is
 * exact over `[A-Z0-9]` tokens — a unigram, an adjacent bigram, or a trailing `401` status token — never prose.
 */
const UNAUTH_TOKENS: ReadonlySet<string> = new Set(['UNAUTHENTICATED', 'UNAUTHORIZED', 'UNAUTHORISED', 'LOGIN'])
const UNAUTH_BIGRAMS: ReadonlySet<string> = new Set(['AUTH REQUIRED', 'AUTH REDIRECT', 'NOT AUTHENTICATED', 'AUTHENTICATION REQUIRED', 'SESSION EXPIRED'])
const UNAUTH_STATUS_TOKEN = '401'
const REASON_TOKEN_SPLIT_RE = /[^A-Z0-9]+/
const MAX_REASON_CHARS = 256
/** True when a codec denial reason names an unauthenticated (rather than forbidden) denial. */
export function isUnauthenticatedDenialReason(reason: string | null | undefined): boolean {
  if (typeof reason !== 'string' || reason.length === 0) return false
  const tokens = reason.slice(0, MAX_REASON_CHARS).toUpperCase().split(REASON_TOKEN_SPLIT_RE).filter(t => t.length > 0)
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i]!
    if (UNAUTH_TOKENS.has(t)) return true
    if (i > 0 && (t === UNAUTH_STATUS_TOKEN || UNAUTH_BIGRAMS.has(`${tokens[i - 1]} ${t}`))) return true
  }
  return false
}

/**
 * NON-KERNEL investigator status view (engine hints / negative cache only): a `2xx` that decoded as `denied` reads as
 * `403` (`401` when {@link isUnauthenticatedDenialReason}), `not_found` as `404`, `invalid` as `400`, `error` as
 * `500`; every other combination returns the wire status unchanged. Confirmation-kernel code MUST NOT call this
 * (it trusts a caller-supplied decode): kernel predicates re-fold raw exchanges through `kernel/support/typed-outcome.ts`
 * (`foldOutcome` / `outcomeHttpStatus`); `tests/typed-outcome.test.ts` guards that no kernel file imports it.
 */
export function semanticHttpStatus(status: number, decoded: Pick<DecodedResponse, 'outcome' | 'denialReason'>): number {
  if (status < 200 || status >= 300) return status
  switch (decoded.outcome) {
    case 'denied': return isUnauthenticatedDenialReason(decoded.denialReason) ? 401 : 403
    case 'not_found': return 404
    case 'invalid': return 400
    case 'error': return 500
    default: return status
  }
}

/**
 * Investigator-facing summary fields for a tool outcome: the logical `operation` for multiplexed transports, and the
 * decoded `semanticOutcome` + a pivot `semanticHint` whenever the envelope contradicts a `2xx` wire status (so a
 * `200 + errors[]` denial is never mistaken for a succeeding read or mutation). `{}` for plain successful REST.
 */
export function describeSemanticOutcome(
  req: Pick<DecodedRequest, 'transport' | 'operationKey'>, res: Pick<DecodedResponse, 'outcome' | 'denialReason'>, status: number,
): { operation?: string; semanticOutcome?: SemanticOutcome; semanticHint?: string } {
  const multiplexed = req.transport !== 'rest'
  const contradicts2xx = status >= 200 && status < 300 && res.outcome !== 'ok'
  if (!multiplexed && !contradicts2xx) return {}
  const reason = res.denialReason ? ` (${res.denialReason})` : ''
  return {
    ...(multiplexed ? { operation: req.operationKey } : {}), semanticOutcome: res.outcome,
    ...(contradicts2xx ? { semanticHint: `HTTP ${status} but the ${req.transport} envelope decoded as '${res.outcome}'${reason}: NOT a succeeding operation — do not cite it in verify_chain; pivot persona/capability or fix the request.` } : {}),
  }
}

const hasOwn = Object.prototype.hasOwnProperty
const GQL_ENV_ALLOWED: ReadonlySet<string> = new Set(['query', 'operationName', 'variables', 'extensions'])
const TRPC_QUERY_ALLOWED: ReadonlySet<string> = new Set(['input', 'batch'])
const GQL_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const BAD_PERCENT_RE = /%(?![0-9a-fA-F]{2})/
const MAX_IR_ARG_DEPTH = 6
const isActionKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')

export function graphqlCollectionSelectionMatches(vReq: ProtocolRequestInput, aReq: ProtocolRequestInput): boolean {
  const vv = toRequestView(vReq), av = toRequestView(aReq)
  const vs = inspectGraphqlRequestView(vv), as = inspectGraphqlRequestView(av), ve = rawGqlEnvs(vv), ae = rawGqlEnvs(av)
  if (!vs?.length || !as || !ve || !ae || vs.length !== as.length || ve.length !== vs.length || ae.length !== as.length) return false
  if (vs.some(s => s.truncated) || as.some(s => s.truncated)) return false
  const strOf = (x: unknown, k: string): string | undefined => isRecord(x) && typeof x[k] === 'string' ? x[k] as string : undefined
  for (let i = 0; i < vs.length; i += 1) {
    const v = vs[i]!, a = as[i]!, vq = strOf(ve[i], 'query'), aq = strOf(ae[i], 'query')
    if (vq === undefined || aq === undefined) {
      if (vq !== aq || !v.persistedHash || v.persistedHash !== a.persistedHash) return false
      continue
    }
    const vp = parseGraphqlOperationSelection(vq, strOf(ve[i], 'operationName'))
    const ap = parseGraphqlOperationSelection(aq, strOf(ae[i], 'operationName'))
    if (!vp?.hasDirectId || !ap?.hasDirectId || vp.sig !== ap.sig) return false
  }
  return true
}
function rawGqlEnvs(v: ProtocolRequestView): unknown[] | null {
  if (v.hasDuplicateQueryKey) return null
  const qk = Object.keys(v.query); if (qk.some(k => !GQL_ENV_ALLOWED.has(k))) return null
  const hasB = v.bodyJson !== undefined || Boolean(typeof v.bodyText === 'string' && v.bodyText.trim())
  const qEnv = () => typeof v.query.query === 'string' || typeof v.query.extensions === 'string' ? [v.query] : []
  if (v.method === 'GET') return hasB ? null : qEnv()
  if (hasMediaType(v.headers, 'application/graphql') && typeof v.bodyText === 'string' && v.bodyText.trim()) {
    return hasOwn.call(v.query, 'query') ? null : [{ ...v.query, query: v.bodyText }]
  }
  if (!hasB) return qEnv()
  return qk.length ? null : Array.isArray(v.bodyJson) ? v.bodyJson.slice(0, 32) : isRecord(v.bodyJson) ? [v.bodyJson] : null
}
export function decodeRequestArgsMeta(
  req: ProtocolRequestInput, decoded: DecodedRequest,
): { readonly args: Readonly<Record<string, unknown>>; readonly decodeSucceeded: boolean } {
  const v = toRequestView(req), raw = typeof req.body === 'string' ? req.body.trim() : ''
  const hasB = req.body != null && (typeof req.body !== 'string' || raw.length > 0), out: Record<string, unknown> = { ...decoded.args }
  const ret = (ok: boolean) => ({ args: Object.freeze(out), decodeSucceeded: ok })
  if (v.hasDuplicateQueryKey || BAD_PERCENT_RE.test(typeof req.path === 'string' ? req.path : '')
    || (hasB && headerCI(v.headers, 'content-encoding').length > 0)) return ret(false)
  if (decoded.transport === 'rest') {
    if (!hasB || isRecord(v.bodyJson)) return ret(true)
    if (typeof req.body === 'string' && hasMediaType(v.headers, 'application/x-www-form-urlencoded')) {
      // A form key repeated in the body (or shadowing a query arg) is ambiguous: flag it instead of picking one value.
      if (decodeFormFields(raw, v.query).dup) return ret(false)
      const s = raw.split('&').filter(Boolean); return ret(s.length > 0 && s.every(x => x.includes('=') && !BAD_PERCENT_RE.test(x)))
    }
    return ret(false)
  }
  if (decoded.transport === 'graphql') {
    const slots = inspectGraphqlRequestView(v), envs = rawGqlEnvs(v)
    if (!slots?.length || !envs || slots.some(s => s.truncated) || envs.length !== slots.length) return ret(false)
    for (let i = 0; i < envs.length; i += 1) {
      const env = envs[i]; if (!isRecord(env) || Object.keys(env).some(k => !GQL_ENV_ALLOWED.has(k))) return ret(false)
      let pv: Record<string, unknown> = {}
      if (env.variables != null && env.variables !== '') {
        const p = isRecord(env.variables) ? env.variables : (typeof env.variables === 'string' ? parseJsonLoose(env.variables) : undefined)
        if (!isRecord(p) || Object.keys(p).some(k => !GQL_VAR_NAME_RE.test(k))) return ret(false)
        pv = p
      }
      if (typeof env.query === 'string') {
        const sel = parseGraphqlOperationSelection(env.query, typeof env.operationName === 'string' ? env.operationName : undefined, pv)
        if (!sel) return ret(false)
        const pfx = decoded.isBatch ? `${i}.` : ''
        for (const [k, val] of Object.entries(sel.inlineArgs)) out[`${pfx}${k}`] = val
      }
    }
    return ret(true)
  }
  if (decoded.transport === 'trpc') {
    if (Object.keys(v.query).some(k => !TRPC_QUERY_ALLOWED.has(k))) return ret(false)
    const rawN = (v.pathTemplate.split('/').filter(Boolean).pop() ?? '').split(',').map(s => s.trim()).filter(Boolean).length
    if (rawN === 0 || rawN > 32) return ret(false)
    const okBatch = (x: unknown): boolean => isRecord(x) && Object.keys(x).every(k => /^(?:0|[1-9]\d*)$/.test(k) && Number(k) < rawN)
    if (v.method === 'GET') {
      if (hasB) return ret(false)
      if (typeof v.query.input === 'string' && v.query.input.trim()) {
        const p = parseJsonLoose(v.query.input)
        if (p === undefined || (decoded.isBatch && !okBatch(p))) return ret(false)
      }
      return ret(true)
    }
    if (hasOwn.call(v.query, 'input')) return ret(false)
    return ret(!hasB || (v.bodyJson !== undefined && (!decoded.isBatch || okBatch(v.bodyJson))))
  }
  if (decoded.transport === 'next-action') return ret(!hasB || v.bodyJson !== undefined || parseMultipartFields(v) !== null)
  if (decoded.transport === 'socketio') return ret(!isSocketIoDecodeFailure(decoded.opId))
  if (decoded.transport === 'jsonrpc') {
    if (Object.keys(v.query).length || (hasB && v.bodyJson === undefined)) return ret(false)
    const calls = Array.isArray(v.bodyJson) ? v.bodyJson : [v.bodyJson]
    return ret(calls.every(c => isRecord(c) && (c.params == null || Array.isArray(c.params) || isRecord(c.params))))
  }
  return ret(decoded.opId !== 'msg:unknown' && (!hasB || isRecord(v.bodyJson)))
}
export function extractSelectorValues(args: Readonly<Record<string, unknown>>, okIn: boolean): readonly string[] | null {
  if (!okIn) return null
  const out: string[] = []; let ok = true
  const walk = (n: unknown, d: number): void => {
    if (!ok || n == null) return
    if (d > MAX_IR_ARG_DEPTH || out.length >= 256 || typeof n === 'function' || typeof n === 'symbol') { ok = false; return }
    if (typeof n === 'string' || typeof n === 'number' || typeof n === 'boolean') { const s = String(n).trim(); if (s) out.push(s); return }
    if (Array.isArray(n)) { if (n.length > 64) { ok = false; return }; for (const it of n) walk(it, d + 1); return }
    if (typeof n === 'object') for (const [k, val] of Object.entries(n as Record<string, unknown>)) if (!isActionKey(k)) walk(val, d + 1)
  }
  walk(args, 0); return ok ? Object.freeze(out) : null
}
export function canonicalArgShape(args: Readonly<Record<string, unknown>>): string | null {
  let c = 0
  const walk = (v: unknown, d: number): string | null => {
    if (d > MAX_IR_ARG_DEPTH || (c += 1) > 256) return null
    if (v == null) return String(v)
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return typeof v
    if (Array.isArray(v)) {
      const sh = new Set<string>()
      for (const it of v.slice(0, 64)) { const s = walk(it, d + 1); if (s === null) return null; sh.add(s) }
      return `[${[...sh].sort().join(',')}]`
    }
    if (typeof v === 'object') {
      const p: string[] = []
      for (const k of Object.keys(v as Record<string, unknown>).sort()) {
        if (isActionKey(k)) continue
        const x = (v as Record<string, unknown>)[k]; if (x === undefined) continue
        const s = walk(x, d + 1); if (s === null) return null; p.push(`${JSON.stringify(k)}:${s}`)
      }
      return `{${p.join(',')}}`
    }
    return null
  }
  return walk(args, 0)
}

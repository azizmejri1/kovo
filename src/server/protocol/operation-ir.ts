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
 *
 * Multiplexed endpoints (`/graphql`, `/api/trpc/*`, a page receiving several Server Actions, a JSON-RPC
 * dispatcher) therefore never share negative-cache / dedup / route state across distinct operations, and
 * `200 + errors[]` authorization denials decode as `denied`, never as a succeeding read or mutation.
 *
 * Defensive QA framing: outcomes are triage labels for control vs. variant differentials, never verdicts.
 * Pure, synchronous, zero I/O, zero external dependencies — importable by the confirmation kernel.
 */
import { normalizePathTemplate } from '../core/url/path-shape.ts'
import { decodeGraphqlRequest, decodeGraphqlResponse, graphqlOverlapSets, graphqlResponseHasTypedTargetDenial, inspectGraphqlRequestView, type GraphqlSlotInfo, type GraphqlSlotSelection } from './codecs/graphql.ts'
import { decodeJsonRpcRequest, decodeJsonRpcResponse, decodeWsRequest, decodeWsResponse, isWebSocketRequest } from './codecs/jsonrpc-ws.ts'
import { decodeNextActionRequest, decodeNextActionResponse } from './codecs/next-action.ts'
import { decodeRestRequest, decodeRestResponse, isRecord, isSubstantive, parseJsonLoose } from './codecs/rest.ts'
import { decodeTrpcRequest, decodeTrpcResponse } from './codecs/trpc.ts'
export type { GraphqlSlotInfo, GraphqlSlotSelection }

export type ProtocolTransport = 'rest' | 'graphql' | 'trpc' | 'next-action' | 'jsonrpc' | 'ws'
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
  readonly args: Record<string, unknown>
  readonly argSlots: ArgSlot[]
  readonly method?: string
  readonly pathTemplate?: string
}

export type CodecResponseDecode = Omit<DecodedResponse, 'transport'>

const ABSOLUTE_URL_PREFIX_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i

function normalizeOrigin(origin: string | undefined): string {
  let o = (origin ?? '').trim().toLowerCase()
  while (o.length > 1 && o.endsWith('/')) o = o.slice(0, -1)
  return o
}

function lowerHeaders(headers: Readonly<Record<string, string>> | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) if (typeof v === 'string') out[k.trim().toLowerCase()] = v
  return out
}

function toRequestView(req: ProtocolRequestInput): ProtocolRequestView {
  const rawPath = (typeof req.path === 'string' ? req.path : '/').replace(ABSOLUTE_URL_PREFIX_RE, '') || '/'
  const qIdx = rawPath.indexOf('?')
  const query: Record<string, string> = {}
  if (qIdx >= 0) for (const [k, v] of new URLSearchParams(rawPath.slice(qIdx + 1).split('#')[0])) query[k] = v
  for (const [k, v] of Object.entries(req.query ?? {})) if (typeof v === 'string') query[k] = v
  const bodyText = typeof req.body === 'string' ? req.body : undefined
  const bodyJson = req.body !== undefined && req.body !== null && typeof req.body !== 'string' ? req.body : parseJsonLoose(bodyText)
  return {
    origin: normalizeOrigin(req.origin), method: (req.method ?? 'GET').trim().toUpperCase() || 'GET', pathTemplate: normalizePathTemplate(rawPath),
    query, headers: lowerHeaders(req.headers), ...(bodyText !== undefined ? { bodyText } : {}), ...(bodyJson !== undefined ? { bodyJson } : {}),
  }
}

function toResponseView(res: ProtocolResponseInput): ProtocolResponseView {
  const json = res.json !== undefined ? res.json : parseJsonLoose(res.body)
  return { status: res.status, headers: lowerHeaders(res.headers), ...(typeof res.body === 'string' ? { bodyText: res.body } : {}), ...(json !== undefined ? { json } : {}) }
}

/** Canonical string form (origin excluded): REST/tRPC `METHOD /path`, every multiplexed transport `METHOD /path#<opId>`. */
export function formatOperationKey(key: OperationKey): string {
  return key.transport === 'rest' || key.transport === 'trpc' ? `${key.method} ${key.pathTemplate}` : `${key.method} ${key.pathTemplate}#${key.opId}`
}

function matchTransport(view: ProtocolRequestView): { transport: ProtocolTransport; match: CodecRequestMatch } {
  const nextAction = decodeNextActionRequest(view)
  if (nextAction) return { transport: 'next-action', match: nextAction }
  if (isWebSocketRequest(view)) return { transport: 'ws', match: decodeWsRequest(view) }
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
    args: match.args, argSlots: match.argSlots,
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
    case 'jsonrpc': body = decodeJsonRpcResponse(view); break
    case 'ws': body = decodeWsResponse(view); break
    case 'next-action': {
      const headers = isDecodedRequest(req) ? { 'next-action': decoded.opId.slice('next-action:'.length) } : lowerHeaders(req.headers)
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

function batchSubOpsWithData(dReq: DecodedRequest, resJson: unknown, requireSubstantive: boolean): Set<string> {
  const ops = dReq.subOperations ?? [dReq.opId]
  const items = Array.isArray(resJson) ? resJson : [resJson]
  const out = new Set<string>()
  for (let i = 0; i < ops.length; i += 1) {
    const it = i < items.length && isRecord(items[i]) ? items[i] as Record<string, unknown> : undefined
    const hasErr = it !== undefined && it.error !== undefined && it.error !== null
    const dataVal = dReq.transport === 'trpc'
      ? (it && isRecord(it.result) ? (isRecord(it.result.data) && 'json' in it.result.data ? it.result.data.json : it.result.data) : undefined)
      : (it ? it.result : undefined)
    if (!hasErr && (!requireSubstantive || isSubstantive(dataVal))) out.add(ops[i]!)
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
  const aOps = batchSubOpsWithData(anonReq, anonResView.json, true)
  const pDataOps = batchSubOpsWithData(probeReq, probeResView.json, true)
  const pOps = pDataOps.size > 0 ? pDataOps : new Set(probeReq.subOperations ?? [probeReq.opId])
  for (const op of pOps) if (aOps.has(op)) return true
  return false
}

/**
 * HTTP-status equivalent of a semantic outcome for status-keyed consumers (hints, verify gates): a `2xx` that
 * decoded as `denied` reads as `403` (`401` for unauthenticated reasons), `not_found` as `404`, `invalid` as `400`,
 * `error` as `500`; every other combination returns the wire status unchanged.
 */
export function semanticHttpStatus(status: number, decoded: Pick<DecodedResponse, 'outcome' | 'denialReason'>): number {
  if (status < 200 || status >= 300) return status
  switch (decoded.outcome) {
    case 'denied': return /UNAUTHENTICATED|UNAUTHORI[SZ]ED|LOGIN|AUTH_REQUIRED|_401|auth_redirect/i.test(decoded.denialReason ?? '') ? 401 : 403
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

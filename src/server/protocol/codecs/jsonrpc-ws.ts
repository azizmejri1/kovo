/**
 * V10-P1 JSON-RPC 2.0 + WebSocket JSON-frame codec — gives Python / Go / Rust / Ruby JSON-RPC and WS
 * backends first-class operation keys: `POST /rpc#jsonrpc:<method>` (batches as
 * `jsonrpc:batch:<ordered methods>`) and `WS /ws#msg:<type|event|action|op>`.
 *
 * Response classification: JSON-RPC `error` objects map by structured code / message (`-32600`,
 * `-32602`, `-32700`, `-32601` -> `invalid`, server-defined auth codes -> `denied`); WS error frames
 * map by code / type / message. Fail-closed: a 2xx body without a `result` or a recognizable frame is
 * `error`, never `ok`. Defensive QA framing only; pure, synchronous, zero I/O, static regexes only.
 */
import type { ArgSlot, CodecRequestMatch, CodecResponseDecode, ProtocolRequestView, ProtocolResponseView, SemanticOutcome } from '../operation-ir.ts'
import { classifyErrorObject, classifyErrorText, headerCI, isRecord, isSubstantive, outcomeFromHttpStatus, slotsFromRecord, valueTypeOf, worstOutcome } from './rest.ts'

const MAX_BATCH = 32
const METHOD_RE = /^[A-Za-z_][\w.:/-]{0,127}$/
const READ_VERB_RE = /^(?:get|list|read|fetch|find|search|query|describe|count|lookup|show|view)(?:[A-Z_.]|$)/
const COMPOUND_MUTATING_RE = /(?:(?:And|Or)[A-Z]|(?:_and_|_or_)|(?:Create|Update|Delete|Remove|Modify|Lock|Purge|Set|Write|Grant|Revoke|Transfer|Approve|Execute|Upsert|Insert|Drop|Clear|Reset|Mutate|Patch|Put|Post|Save|Publish|Share|Cancel|Close|Disable|Enable|Ban|Mint|Sign|Pay|Charge|Refund|Withdraw|Deposit)(?:[A-Z_]|$)|_(?:create|update|delete|remove|modify|lock|purge|set|write|grant|revoke|transfer|approve|execute|upsert|insert|drop|clear|reset|mutate|patch|put|post|save|publish|share|cancel|close|disable|enable|ban|mint|sign|pay|charge|refund|withdraw|deposit)(?:_|$))/
const INVALID_RPC_CODES: ReadonlySet<number> = new Set([-32600, -32601, -32602, -32700])
const WS_TYPE_KEYS = ['type', 'event', 'action', 'op'] as const
const WS_ERROR_TYPE_RE = /(?:^|[._:-])(?:error|err|fail(?:ed|ure)?|denied|unauthori[sz]ed|forbidden|reject(?:ed)?)$/i

interface RpcCall { readonly method: string; readonly params: unknown }

function asRpcCall(v: unknown): RpcCall | null {
  if (!isRecord(v) || typeof v.method !== 'string' || !METHOD_RE.test(v.method)) return null
  if (v.jsonrpc !== '2.0' && !('id' in v && 'params' in v)) return null
  return { method: v.method, params: v.params }
}

/** True when a JSON-RPC method name reads like a side-effect-free accessor (`getUser`, `users.list`, `eth_getBalance`), excluding compound/mutating verbs (`getOrCreate*`, `findAndModify`, `fetchAndLock`, `list_and_purge`). */
function isReadMethod(method: string): boolean {
  const last = method.split(/[./:]/).pop() ?? method
  if (COMPOUND_MUTATING_RE.test(last)) return false
  const tail = last.includes('_') ? last.slice(last.indexOf('_') + 1) : last
  return READ_VERB_RE.test(last) || READ_VERB_RE.test(tail)
}

function paramSlots(params: unknown, prefix: string, args: Record<string, unknown>): ArgSlot[] {
  if (isRecord(params)) {
    for (const [k, v] of Object.entries(params)) args[`${prefix}${k}`] = v
    return slotsFromRecord(params, 'body', prefix)
  }
  if (!Array.isArray(params)) return []
  return params.slice(0, 32).map((v, i) => { args[`${prefix}${i}`] = v; return { name: `${prefix}${i}`, location: 'body' as const, valueType: valueTypeOf(v) } })
}

/** Decode a JSON-RPC 2.0 request (single or batch); `null` when the body is not JSON-RPC-shaped. */
export function decodeJsonRpcRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  const isBatch = Array.isArray(req.bodyJson)
  const raw = isBatch ? (req.bodyJson as unknown[]).slice(0, MAX_BATCH) : [req.bodyJson]
  const calls = raw.map(asRpcCall)
  if (calls.length === 0 || calls.some(c => c === null)) return null
  const args: Record<string, unknown> = {}
  const argSlots = (calls as RpcCall[]).flatMap((c, i) => paramSlots(c.params, isBatch ? `${i}.` : '', args))
  const methods = (calls as RpcCall[]).map(c => c.method)
  const subOperations = methods.map(m => `jsonrpc:${m}`)
  return {
    // Position-preserving batch opId so slot swaps never collide on operationKey.
    opId: isBatch ? `jsonrpc:batch:${methods.join(',')}` : subOperations[0]!, isReadOperation: methods.every(isReadMethod),
    ...(isBatch ? { isBatch: true, subOperations } : {}), args, argSlots,
  }
}

function decodeRpcOne(item: unknown): { outcome: SemanticOutcome; reason?: string; substantive: boolean } {
  if (!isRecord(item)) return { outcome: 'error', reason: 'unrecognized_envelope', substantive: false }
  if (item.error !== undefined && item.error !== null) {
    const err = item.error
    const code = isRecord(err) ? err.code : undefined
    if (typeof code === 'number' && INVALID_RPC_CODES.has(code)) return { outcome: 'invalid', reason: `rpc_${code}`, substantive: false }
    const hit = classifyErrorObject(err)
    return hit ? { outcome: hit.outcome, reason: hit.reason, substantive: false } : { outcome: 'error', reason: 'rpc_error', substantive: false }
  }
  if ('result' in item) return { outcome: 'ok', substantive: isSubstantive(item.result) }
  return { outcome: 'error', reason: 'unrecognized_envelope', substantive: false }
}

/** Classify a JSON-RPC response (single or batch), fail-closed on bodies without `result`. */
export function decodeJsonRpcResponse(res: ProtocolResponseView): CodecResponseDecode {
  const base = outcomeFromHttpStatus(res.status)
  if (base === 'denied' || res.json === undefined) {
    return { outcome: base === 'ok' ? 'error' : base, ...(base === 'denied' ? { denialReason: `http_${res.status}` } : {}), hasSubstantiveData: false }
  }
  const items = Array.isArray(res.json) ? res.json.slice(0, MAX_BATCH) : [res.json]
  const decoded = items.map(decodeRpcOne)
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  const reason = decoded.find(d => d.outcome === outcome)?.reason
  return { outcome, ...(outcome === 'denied' ? { denialReason: reason ?? 'rpc_error' } : {}), hasSubstantiveData: decoded.some(d => d.substantive), dataPayload: res.json }
}

function frameType(frame: unknown): string | null {
  if (!isRecord(frame)) return null
  for (const k of WS_TYPE_KEYS) {
    const v = frame[k]
    if (typeof v === 'string' && METHOD_RE.test(v.trim())) return v.trim()
  }
  return null
}

/** True for a WebSocket exchange: pseudo-method `WS`, or an `Upgrade: websocket` handshake. */
export function isWebSocketRequest(req: ProtocolRequestView): boolean {
  return req.method === 'WS' || headerCI(req.headers, 'upgrade').toLowerCase() === 'websocket'
}

/** Decode a WebSocket JSON frame into `msg:<type>` (`msg:handshake` without a frame, `msg:unknown` for opaque frames). */
export function decodeWsRequest(req: ProtocolRequestView): CodecRequestMatch {
  const frame = req.bodyJson
  const type = frameType(frame)
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  if (isRecord(frame)) {
    const payload = isRecord(frame.payload) ? frame.payload : isRecord(frame.data) ? frame.data : undefined
    const src = payload ?? Object.fromEntries(Object.entries(frame).filter(([k]) => !(WS_TYPE_KEYS as readonly string[]).includes(k)))
    Object.assign(args, src)
    argSlots.push(...slotsFromRecord(src, 'body'))
  }
  const opId = type !== null ? `msg:${type}` : (req.bodyText === undefined && frame === undefined ? 'msg:handshake' : 'msg:unknown')
  return { opId, isReadOperation: false, args, argSlots, method: 'WS' }
}

/** Classify a WebSocket reply frame (or a rejected handshake), fail-closed on unrecognized frames. */
export function decodeWsResponse(res: ProtocolResponseView): CodecResponseDecode {
  if (res.status !== 101 && (res.status < 200 || res.status >= 300)) {
    const base = outcomeFromHttpStatus(res.status)
    return { outcome: base === 'ok' ? 'error' : base, ...(base === 'denied' ? { denialReason: `http_${res.status}` } : {}), hasSubstantiveData: false }
  }
  const frame = res.json
  if (!isRecord(frame)) return res.status === 101 && frame === undefined && !res.bodyText ? { outcome: 'ok', hasSubstantiveData: false } : { outcome: 'error', hasSubstantiveData: false }
  const type = frameType(frame) ?? ''
  const errLike = WS_ERROR_TYPE_RE.test(type) || (frame.error !== undefined && frame.error !== null && frame.error !== false)
  if (errLike) {
    const typeOutcome = classifyErrorText(type.replace(/[._:-]+/g, ' '))
    const hit = classifyErrorObject(frame.error ?? frame.payload ?? frame) ?? (typeOutcome ? { outcome: typeOutcome, reason: type } : null)
    const outcome = hit?.outcome ?? 'error'
    return { outcome, ...(outcome === 'denied' ? { denialReason: hit?.reason ?? 'ws_error' } : {}), hasSubstantiveData: false }
  }
  return { outcome: 'ok', hasSubstantiveData: isSubstantive(frame.payload ?? frame.data ?? frame), dataPayload: frame }
}

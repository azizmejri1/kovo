/**
 * Micro-Kernel v2 Cut C3a — Pure Deterministic `EvidenceFactGraph` Builder.
 *
 * Normalizes raw host-verified exchanges into a single immutable `EvidenceFactGraph`, computing
 * canonical `operationKey`s via `protocol/operation-ir.ts`, extracting innermost object IDs,
 * indexing sequence order, controls, readbacks, public vetoes, intervening mutations, and canary
 * reflections, and verifying transcript integrity fail-closed.
 *
 * Strictly pure: zero I/O, zero Date.now(), zero Math.random(), zero module-level mutable state,
 * static regex literals only (WS-20), lines <= 160 chars.
 */
import { decodeProtocolRequest, decodeProtocolResponse, decodeRequestArgsMeta, extractSelectorValues } from '../../protocol/operation-ir.ts'
import {
  detectShareOrGrantSignals, hasReflectionInRequest, hasSubstantiveJson, isAuthDenied,
  isHttp2xx, isNotFoundOutcome, isObjectIdKey, isSubstantiveMetaKey, isSubstantiveSuccess,
} from './predicates.ts'
import {
  isFactExchangeArm,
  type BuildEvidenceFactGraphInput, type ControlFact, type EvidenceFactGraph, type FactExchange, type FactGraphIntegrity,
  type FrozenReadonlyMap, type InterveningMutationFact, type MintedCanaryFact, type PublicVetoFact, type RawFactExchangeInput, type ReadbackFact,
} from './types.ts'

const HTTP_ACCEPTED = 202
const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
export const AUTH_HDR_KEYS: ReadonlySet<string> = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'api-key',
  'x-auth-token', 'x-access-token', 'x-session-token', 'private-token', 'x-token',
])
const UUID_SEG_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const PREFIXED_ID_SEG_RE = /^(?:[0-9]+|[0-9a-f]{16,}|[a-z][a-z0-9]{1,12}[-_][a-z0-9_-]*[0-9][a-z0-9_-]*)$/i
const JOB_STUB_KEYS: ReadonlySet<string> = new Set([
  'jobid', 'taskid', 'queueid', 'requestid', 'operationid', 'status', 'state',
  'ok', 'accepted', 'queued', 'message', 'pollurl', 'statusurl',
])
const JOB_STUB_STATUSES: ReadonlySet<string> = new Set([
  'queued', 'pending', 'accepted', 'scheduled', 'processing', 'enqueued', 'submitted', 'running',
])
const MASKED_VAL_RE = /^(?:[*•xX#]{3,}|\[?(?:redacted|masked|hidden|censored)\]?|<redacted>|\*{2,}[^*]{0,4}|[^*]{0,4}\*{3,})$/i
const LOGIN_HTML_RE = /<input\b[^>]*type\s*=\s*["']?password["']?|<form\b[^>]*action\s*=\s*["'][^"']*(?:login|signin|sign-in|auth)/i
const PLAIN_DENIAL_RE = /^\s*(?:unauthorized|unauthenticated|forbidden|access\s+denied|permission\s+denied|not\s+found|login\s+required)\b/i
const TYPED_DENIAL_CODES: ReadonlySet<string> = new Set((
  'UNAUTHENTICATED UNAUTHORIZED UNAUTHORISED FORBIDDEN ACCESS_DENIED PERMISSION_DENIED NOT_AUTHORIZED NOT_AUTHENTICATED '
  + 'AUTH_REQUIRED AUTHENTICATION_REQUIRED LOGIN_REQUIRED INSUFFICIENT_PERMISSIONS SESSION_EXPIRED').split(' '))
const TYPED_NOT_FOUND_CODES: ReadonlySet<string> = new Set(['NOT_FOUND', 'RESOURCE_NOT_FOUND', 'NOTFOUND'])
const TYPED_DENIAL_NUMS: ReadonlySet<number> = new Set([401, 403, -32001, -32003])
const TYPED_NOT_FOUND_NUMS: ReadonlySet<number> = new Set([404, 410, -32004])

const normKey = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')
const normLower = (v: string | null | undefined): string | null => (typeof v === 'string' && v.trim() ? v.trim().toLowerCase() : null)
const normalizeOrigin = (raw: string | null | undefined): string => (raw ?? '').trim().toLowerCase().replace(/\/+$/, '')

function lowerHeaders(headers: Readonly<Record<string, string>> | null | undefined): Readonly<Record<string, string>> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) if (typeof v === 'string') out[k.trim().toLowerCase()] = v
  return Object.freeze(out)
}
function parseJsonSafe(raw: string | null | undefined): unknown {
  if (typeof raw !== 'string') return undefined
  const t = raw.trim()
  if (t.length === 0 || t.length > 262_144 || (t[0] !== '{' && t[0] !== '[')) return undefined
  try { return JSON.parse(t) as unknown } catch { return undefined }
}
/** Pure typed structured-error classifier (GraphQL / tRPC / JSON-RPC auth-denial and not-found codes). */
export function errorObjMatchesTypedCode(err: unknown, want: 'denied' | 'not_found' | 'any' = 'any'): boolean {
  if (!err || typeof err !== 'object' || Array.isArray(err)) return false
  const rec = err as Record<string, unknown>
  if (rec.json && typeof rec.json === 'object' && !Array.isArray(rec.json)) return errorObjMatchesTypedCode(rec.json, want)
  const ext = rec.extensions && typeof rec.extensions === 'object' && !Array.isArray(rec.extensions) ? rec.extensions as Record<string, unknown> : undefined
  const data = rec.data && typeof rec.data === 'object' && !Array.isArray(rec.data) ? rec.data as Record<string, unknown> : undefined
  const extHttp = ext?.http && typeof ext.http === 'object' && !Array.isArray(ext.http) ? ext.http as Record<string, unknown> : undefined
  const matchNum = (n: number): boolean => (want !== 'not_found' && TYPED_DENIAL_NUMS.has(n)) || (want !== 'denied' && TYPED_NOT_FOUND_NUMS.has(n))
  const matchStr = (s: string): boolean => (want !== 'not_found' && TYPED_DENIAL_CODES.has(s)) || (want !== 'denied' && TYPED_NOT_FOUND_CODES.has(s))
  const vals = [ext?.code, data?.code, rec.code, rec.type, data?.httpStatus, ext?.status, extHttp?.status, rec.status, rec.statusCode]
  return vals.some(raw => {
    if (typeof raw === 'number' && Number.isFinite(raw)) return matchNum(raw)
    if (typeof raw !== 'string') return false
    const t = raw.trim()
    return /^\d{3}$/.test(t) ? matchNum(Number(t)) : matchStr(t.toUpperCase().replace(/[\s-]+/g, '_'))
  })
}
/** Return non-errored substantive root fields from a GraphQL partial-error body, or `null` if none survive safely. */
export function gqlPartialSurvivingData(responseJson: unknown): Record<string, unknown> | null {
  const pick = (item: unknown): Record<string, unknown> | null => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return null
    const rec = item as Record<string, unknown>, data = rec.data, errs = Array.isArray(rec.errors) ? rec.errors : []
    if (errs.length === 0 || !data || typeof data !== 'object' || Array.isArray(data)) return null
    const errored = new Set<string>()
    for (const e of errs) {
      const p = e && typeof e === 'object' && !Array.isArray(e) && Array.isArray((e as Record<string, unknown>).path)
        ? (e as Record<string, unknown>).path as unknown[] : []
      if (p.length === 0) return null; if (p.length === 1 && typeof p[0] === 'string') errored.add(p[0])
    }
    const surviving: Record<string, unknown> = {}; let hasSub = false
    for (const [k, v] of Object.entries(data as Record<string, unknown>)) {
      if (k === '__typename' || errored.has(k) || v == null) continue
      surviving[k] = v; if (hasSubstantiveJson(v)) hasSub = true
    }
    return hasSub ? surviving : null
  }
  return Array.isArray(responseJson) ? responseJson.map(pick).find(Boolean) ?? null : pick(responseJson)
}
function detectTypedStructuredDenial(transport: string, denialReason: string | undefined, responseJson: unknown): boolean {
  if (transport === 'next-action') return denialReason === 'auth_redirect' || denialReason === 'rsc_auth_denial'
  if (transport !== 'graphql' && transport !== 'trpc' && transport !== 'jsonrpc') return false
  if (!responseJson || typeof responseJson !== 'object') return false
  const items = Array.isArray(responseJson) ? responseJson : [responseJson]
  if (transport === 'graphql') {
    const hasTyped = (it: unknown): boolean => Boolean(it && typeof it === 'object' && !Array.isArray(it)
      && Array.isArray((it as Record<string, unknown>).errors)
      && ((it as Record<string, unknown>).errors as unknown[]).some(e => errorObjMatchesTypedCode(e, 'any')))
    return items.length > 0 && items.some(hasTyped)
  }
  return items.length > 0 && items.every(it => Boolean(it && typeof it === 'object' && errorObjMatchesTypedCode((it as Record<string, unknown>).error, 'any')))
}
/** Pure decoded request selector leaf values minus codec envelope fields; `null` fails closed on undecodable/overflow args. */
export const selectorValues = (fact: Pick<FactExchange, 'args' | 'decodeSucceeded'>): readonly string[] | null =>
  extractSelectorValues(fact.args, fact.decodeSucceeded)
function detectJobStub(status: number | null, json: unknown, explicit: boolean | undefined): boolean {
  if (explicit === true || (status === HTTP_ACCEPTED && (json === undefined || json === null))) return true
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const rec = json as Record<string, unknown>, keys = Object.keys(rec)
  if (keys.length === 0 || !keys.every(k => JOB_STUB_KEYS.has(normKey(k)))) return false
  const st = typeof rec.status === 'string' ? rec.status.trim().toLowerCase() : typeof rec.state === 'string' ? rec.state.trim().toLowerCase() : ''
  return JOB_STUB_STATUSES.has(st) || rec.queued === true || rec.accepted === true || status === HTTP_ACCEPTED
}
function detectMaskedPayload(json: unknown, body: string | null, explicit: boolean | undefined): boolean {
  if (explicit === true) return true
  if (json !== undefined && json !== null) {
    let total = 0, masked = 0
    const walk = (node: unknown, key: string, depth: number): void => {
      if (depth > 5 || node === null || node === undefined) return
      if (typeof node === 'string') {
        if (key && isSubstantiveMetaKey(key)) return
        const t = node.trim(); if (!t) return
        total += 1; if (MASKED_VAL_RE.test(t)) masked += 1; return
      }
      if (typeof node === 'number' || typeof node === 'boolean') { if (!key || !isSubstantiveMetaKey(key)) total += 1; return }
      if (Array.isArray(node)) { for (const x of node.slice(0, 32)) walk(x, key, depth + 1); return }
      if (typeof node === 'object') for (const [k, v] of Object.entries(node as Record<string, unknown>)) walk(v, k, depth + 1)
    }
    walk(json, '', 0); return total > 0 && masked === total
  }
  const text = (body ?? '').trim(); return text.length > 0 && MASKED_VAL_RE.test(text)
}
function freezeReadonlyMap<K, V>(source: Map<K, V>): FrozenReadonlyMap<K, V> {
  const view: ReadonlyMap<K, V> = {
    get size() { return source.size }, has: k => source.has(k), get: k => source.get(k),
    entries: () => source.entries(), keys: () => source.keys(), values: () => source.values(),
    forEach: (cb, thisArg) => { for (const [k, v] of source) cb.call(thisArg, v, k, view) },
    [Symbol.iterator]: () => source[Symbol.iterator](),
  }
  return Object.freeze(view)
}
function extractObjectIds(raw: RawFactExchangeInput, pathAndQuery: string, reqJson: unknown, resJson: unknown): readonly string[] {
  const ids = new Set<string>()
  const add = (val: string | null | undefined): void => { const n = normLower(val); if (n && n.length <= 128) ids.add(n) }
  add(raw.entityId)
  const [pathPart = '', queryPart = ''] = pathAndQuery.split('?', 2)
  for (const seg of pathPart.split('/').filter(Boolean)) if (UUID_SEG_RE.test(seg) || PREFIXED_ID_SEG_RE.test(seg)) add(seg)
  if (queryPart) for (const [k, v] of new URLSearchParams(queryPart.split('#', 1)[0] ?? '').entries()) if (isObjectIdKey(k)) add(v)
  const walkJson = (node: unknown, depth: number): void => {
    if (depth > 6 || ids.size >= 64 || node === null || node === undefined) return
    if (Array.isArray(node)) { for (const x of node.slice(0, 32)) walkJson(x, depth + 1); return }
    if (typeof node !== 'object') return
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if ((typeof v === 'string' || typeof v === 'number') && isObjectIdKey(k)) add(String(v))
      else if (v && typeof v === 'object') walkJson(v, depth + 1)
    }
  }
  walkJson(reqJson, 0); walkJson(resJson, 0); return Object.freeze([...ids])
}

function normalizeExchange(raw: RawFactExchangeInput): FactExchange {
  const origin = normalizeOrigin(raw.origin), method = (raw.method || 'GET').trim().toUpperCase() || 'GET'
  const pathAndQuery = (raw.pathAndQuery ?? raw.route ?? '/').trim() || '/'
  const requestHeaders = lowerHeaders(raw.requestHeaders), responseHeaders = lowerHeaders(raw.responseHeaders)
  const requestBody = typeof raw.requestBody === 'string' ? raw.requestBody : null
  const responseBody = typeof raw.responseBody === 'string' ? raw.responseBody : null
  const requestJson = raw.requestJson !== undefined ? raw.requestJson : parseJsonSafe(requestBody)
  const responseJson = raw.responseJson !== undefined ? raw.responseJson : parseJsonSafe(responseBody)
  const status = typeof raw.status === 'number' && Number.isFinite(raw.status) ? raw.status : null
  const reqIn = { origin, method, path: pathAndQuery, headers: requestHeaders, body: requestJson ?? requestBody }
  const dReq = decodeProtocolRequest(reqIn)
  const { args, decodeSucceeded } = decodeRequestArgsMeta(reqIn, dReq)
  const argSlots = Object.freeze(dReq.argSlots.map(s => Object.freeze({ ...s })))
  const dRes = decodeProtocolResponse(dReq, { status: status ?? 0, headers: responseHeaders, body: responseBody ?? undefined, json: responseJson })
  const hasTypedDenialError = detectTypedStructuredDenial(dReq.transport, dRes.denialReason, responseJson)
  const semanticOutcome = dRes.outcome
  const isJobStub = detectJobStub(status, responseJson, raw.isJobStub)
  const isMasked = detectMaskedPayload(responseJson, responseBody, raw.isMasked)
  const textSub = Boolean(responseBody && responseBody.trim().length > 0 && !LOGIN_HTML_RE.test(responseBody) && !PLAIN_DENIAL_RE.test(responseBody))
  const rawSub = responseJson !== undefined ? hasSubstantiveJson(responseJson) : (dRes.hasSubstantiveData && textSub)
  const isSubstantive = !isJobStub && !isMasked && semanticOutcome === 'ok' && rawSub
  const actorPersona = typeof raw.actorPersona === 'string' && raw.actorPersona.trim().length > 0 ? raw.actorPersona.trim() : null
  const canonicalActor = actorPersona && !ANON_ACTOR_RE.test(actorPersona) ? actorPersona.toLowerCase() : null
  const hasAuthHeaders = Object.keys(requestHeaders).some(h => AUTH_HDR_KEYS.has(h))
  return Object.freeze({
    exchangeId: raw.exchangeId, seq: raw.seq,
    timestampMs: typeof raw.timestampMs === 'number' && Number.isFinite(raw.timestampMs) ? raw.timestampMs : null,
    origin, method, pathAndQuery, pathTemplate: dReq.key.pathTemplate, transport: dReq.transport, opId: dReq.opId,
    operationKey: dReq.operationKey, isReadOperation: dReq.isReadOperation, arm: isFactExchangeArm(raw.arm) ? raw.arm : 'other',
    actorPersona, canonicalActor, tenant: normLower(raw.tenant), role: normLower(raw.role),
    isAnonymous: canonicalActor === null && !hasAuthHeaders, cleanSession: raw.cleanSession !== false,
    semanticOutcome, status, hasTypedDenialError, isSubstantive, isJobStub, isMasked,
    entityId: normLower(raw.entityId), objectIds: extractObjectIds(raw, pathAndQuery, requestJson, responseJson),
    requestHeaders, requestBody, requestJson, args, argSlots, decodeSucceeded, responseHeaders, responseBody, responseJson,
    emittedCapabilities: Object.freeze([...(raw.emittedCapabilities ?? [])]),
    consumedCapabilities: Object.freeze([...(raw.consumedCapabilities ?? [])]), hasAuthHeaders,
  })
}

/** Build an immutable, indexed `EvidenceFactGraph` from raw host-verified exchanges and minted canaries. */
export function buildEvidenceFactGraph(input: BuildEvidenceFactGraphInput): EvidenceFactGraph {
  const dupIds: string[] = [], nonMonoIds: string[] = [], missingSeqIds: string[] = []
  const seenIds = new Set<string>(), exchangesById = new Map<string, FactExchange>(), normalized: FactExchange[] = []
  let prevSeq = -1
  for (const raw of input.exchanges) {
    const validSeq = typeof raw.seq === 'number' && Number.isInteger(raw.seq) && raw.seq >= 0
    if (!validSeq) missingSeqIds.push(raw.exchangeId)
    else { if (raw.seq <= prevSeq) nonMonoIds.push(raw.exchangeId); prevSeq = raw.seq }
    const ex = normalizeExchange(raw)
    if (seenIds.has(ex.exchangeId)) dupIds.push(ex.exchangeId)
    else { seenIds.add(ex.exchangeId); exchangesById.set(ex.exchangeId, ex) }
    normalized.push(ex)
  }
  const exchanges = Object.freeze([...normalized].sort((a, b) => a.seq - b.seq))
  const mintedCanaries: readonly MintedCanaryFact[] = Object.freeze((input.mintedCanaries ?? []).map(c => Object.freeze({
    value: c.value.trim(), tenant: normLower(c.tenant), persona: normLower(c.persona),
    mintExchangeId: c.mintExchangeId?.trim() || null,
    mintSeq: typeof c.mintSeq === 'number' && Number.isFinite(c.mintSeq) ? c.mintSeq : null,
    objectId: normLower(c.objectId),
  })))
  const objIndex = new Map<string, string[]>(), controls: ControlFact[] = [], readbacks: ReadbackFact[] = []
  const publicVetoes: PublicVetoFact[] = [], interveningMutations: InterveningMutationFact[] = []
  const reflectedCanaries = new Map<string, readonly string[]>()
  for (const ex of exchanges) {
    for (const oid of ex.objectIds) { const list = objIndex.get(oid) ?? []; list.push(ex.exchangeId); objIndex.set(oid, list) }
    if (ex.arm === 'control' || isAuthDenied(ex) || isNotFoundOutcome(ex)) controls.push(Object.freeze({
      exchangeId: ex.exchangeId, seq: ex.seq, origin: ex.origin, operationKey: ex.operationKey, actorPersona: ex.actorPersona,
      canonicalActor: ex.canonicalActor, tenant: ex.tenant, isAnonymous: ex.isAnonymous, cleanSession: ex.cleanSession,
      status: ex.status, semanticOutcome: ex.semanticOutcome, objectIds: ex.objectIds,
    }))
    if (ex.arm === 'readback' || ex.isReadOperation) readbacks.push(Object.freeze({
      exchangeId: ex.exchangeId, seq: ex.seq, origin: ex.origin, operationKey: ex.operationKey, actorPersona: ex.actorPersona,
      canonicalActor: ex.canonicalActor, tenant: ex.tenant, objectIds: ex.objectIds, isSubstantive: ex.isSubstantive, isNotFound: isNotFoundOutcome(ex),
    }))
    const ok2xx = isHttp2xx(ex.status), gqlAnonData = ex.transport === 'graphql' && gqlPartialSurvivingData(ex.responseJson) !== null
    if (ex.isAnonymous && ok2xx && (isSubstantiveSuccess(ex) || (ex.semanticOutcome === 'ok' && ex.isSubstantive) || gqlAnonData)) {
      publicVetoes.push(Object.freeze({
        exchangeId: ex.exchangeId, seq: ex.seq, origin: ex.origin, transport: ex.transport,
        operationKey: ex.operationKey, objectIds: ex.objectIds, isSubstantive: ex.isSubstantive || gqlAnonData,
      }))
    }
    const cleanRefusal = (ex.semanticOutcome === 'denied' || ex.semanticOutcome === 'not_found' || ex.semanticOutcome === 'invalid') && !ex.isSubstantive
    if (!ex.isReadOperation && (ok2xx || (ex.semanticOutcome === 'ok' && !ex.hasTypedDenialError)) && !cleanRefusal) {
      const grantSignals = Object.freeze(detectShareOrGrantSignals(ex, false))
      interveningMutations.push(Object.freeze({
        exchangeId: ex.exchangeId, seq: ex.seq, origin: ex.origin, operationKey: ex.operationKey, actorPersona: ex.actorPersona,
        canonicalActor: ex.canonicalActor, tenant: ex.tenant, isShareOrGrant: grantSignals.length > 0, grantSignals, targetObjectIds: ex.objectIds,
      }))
    }
    if (mintedCanaries.length > 0) {
      const hits = mintedCanaries.filter(c => c.mintExchangeId !== ex.exchangeId && c.value.length >= 4 && hasReflectionInRequest(ex, c.value))
      if (hits.length > 0) reflectedCanaries.set(ex.exchangeId, Object.freeze(hits.map(c => c.value)))
    }
  }
  const objectIds = new Map<string, readonly string[]>()
  for (const [k, v] of objIndex.entries()) objectIds.set(k, Object.freeze(v))
  const integrity: FactGraphIntegrity = Object.freeze({
    ok: dupIds.length === 0 && nonMonoIds.length === 0 && missingSeqIds.length === 0,
    duplicateExchangeIds: Object.freeze(dupIds), nonMonotonicSeqIds: Object.freeze(nonMonoIds), missingSeqIds: Object.freeze(missingSeqIds),
  })
  return Object.freeze({
    exchanges, exchangesById: freezeReadonlyMap(exchangesById), mintedCanaries, objectIds: freezeReadonlyMap(objectIds),
    controls: Object.freeze(controls), readbacks: Object.freeze(readbacks), publicVetoes: Object.freeze(publicVetoes),
    interveningMutations: Object.freeze(interveningMutations), reflectedCanaries: freezeReadonlyMap(reflectedCanaries), integrity,
  })
}

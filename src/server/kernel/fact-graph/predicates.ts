/**
 * Micro-Kernel v2 Cut C3a — Pure Authoritative `EvidenceFactGraph` Predicates.
 *
 * Strictly pure: zero I/O, zero Date.now(), zero Math.random(), zero module-level mutable state,
 * static regex literals only (WS-20), lines <= 160 chars.
 */
import { protocolOperationsOverlapForPublicVeto } from '../../protocol/operation-ir.ts'
import { canonicalizeReflectionText, decodeBase64Ascii, threeAlignmentBase64Cores } from './text-codecs.ts'
import type {
  ControlBeforeProbeQuery, EvidenceFactGraph, FactExchange, FactGraphPredicateQuery,
  FactPredicateOutcome, InterveningStateGrantQuery, PublicAccessVetoQuery, TargetBoundReadbackQuery,
} from './types.ts'

const HTTP_SUCCESS_MIN = 200, HTTP_SUCCESS_MAX = 299
const HTTP_UNAUTHORIZED = 401, HTTP_FORBIDDEN = 403, HTTP_NOT_FOUND = 404, HTTP_GONE = 410
const MIN_SLIDING_WINDOW = 12, MAX_WINDOWS = 512
const B64_CHUNK_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g
const SHARE_OP_RE = /(?:share|grant|invite|collaborator|member|role|permission|acl|visibility|privacy|publish|audience|exposure|listed|discover)/i
const STRUCTURED_TRANSPORTS: ReadonlySet<string> = new Set(['graphql', 'trpc', 'jsonrpc', 'next-action'])
const OVERLAP_TRANSPORTS: ReadonlySet<string> = new Set(['graphql', 'trpc', 'jsonrpc'])
const TRANSPORT_HDR_KEYS: ReadonlySet<string> = new Set(
  'host content-length content-type accept accept-encoding accept-language connection user-agent date cache-control pragma'.split(' '))
const SHARE_PATH_SEGS: ReadonlySet<string> = new Set((
  'share shares grant grants invite invites invitation invitations collaborator collaborators '
  + 'member members membership memberships role roles permission permissions acl access visibility privacy publish').split(' '))
const VISIBILITY_KEYS: ReadonlySet<string> = new Set(
  'visibility visibilitylevel privacy sharing sharemode audience accesslevel accessmode exposure listed discoverable scope'.split(' '))
const PUBLIC_VIS_VALS: ReadonlySet<string> = new Set((
  'public publicread publicwrite publiclink shared sharedlink anyone anyonewithlink authenticated loggedin '
  + 'everyone world open external all team org organization workspace internal unlisted link linkonly read write').split(' '))
const PUBLIC_BOOL_KEYS: ReadonlySet<string> = new Set(
  'public ispublic shared isshared listed islisted discoverable published ispublished visible isvisible anyonecanview worldreadable'.split(' '))
const PRIVATE_BOOL_KEYS: ReadonlySet<string> = new Set(
  'private isprivate restricted isrestricted hidden ishidden invisible isinvisible unpublished isunpublished'.split(' '))
const SHARE_LIST_KEYS: ReadonlySet<string> = new Set((
  'sharedwith share shares collaborator collaborators member members grantee grantees viewer viewers editor editors permission permissions acl role roles'
).split(' '))
const EXCLUDED_ID_KEYS: ReadonlySet<string> = new Set(
  'userid ownerid tenantid orgid organizationid actorid accountid createdby updatedby'.split(' '))
const OBJECT_ID_KEYS: ReadonlySet<string> = new Set((
  'id uuid uid slug key objectid recordid docid documentid itemid resourceid entityid projectid ticketid fileid noteid invoiceid orderid postid messageid'
).split(' '))
const META_KEYS: ReadonlySet<string> = new Set(
  'id ok success status statuscode code state error errors message detail reason type kind version ts timestamp createdat updatedat'.split(' '))
const DENIAL_STRS: ReadonlySet<string> = new Set(
  'denied forbidden unauthorized unauthorised unauthenticated rejected refused failed error notfound accessdenied loginrequired'.split(' '))

const pass = (reasonCode?: string): FactPredicateOutcome => (reasonCode ? { ok: true, reasonCode } : { ok: true })
const fail = (rejectedBy: string, failedStage: string): FactPredicateOutcome => ({ ok: false, rejectedBy, failedStage })
const normToken = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const normKey = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')

/** True iff `key` is a non-substantive metadata/envelope key (e.g. `ok`, `status`, `message`, `id`). */
export const isSubstantiveMetaKey = (key: string): boolean => META_KEYS.has(normKey(key))

/** Pure recursive check that a JSON payload carries substantive non-denial, non-metadata content. */
export function hasSubstantiveJson(node: unknown, depth = 0): boolean {
  if (depth > 5 || node === null || node === undefined) return false
  if (typeof node === 'string') { const t = node.trim(); return t.length > 0 && !DENIAL_STRS.has(normKey(t)) }
  if (typeof node === 'number' || typeof node === 'boolean') return true
  if (Array.isArray(node)) return node.slice(0, 32).some(x => hasSubstantiveJson(x, depth + 1))
  if (typeof node === 'object') {
    const rec = node as Record<string, unknown>
    if (rec.ok === false || rec.success === false || rec.denied === true || rec.error || (Array.isArray(rec.errors) && rec.errors.length > 0)) return false
    return Object.entries(rec).some(([k, v]) => !META_KEYS.has(normKey(k)) && hasSubstantiveJson(v, depth + 1))
  }
  return false
}

/** True iff `key` names a valid resource/object ID field (excluding user/owner/tenant/org keys). */
export function isObjectIdKey(key: string): boolean {
  const nk = normKey(key)
  return nk.length > 0 && !EXCLUDED_ID_KEYS.has(nk) && OBJECT_ID_KEYS.has(nk)
}

/** Pure HTTP 2xx status predicate (200..299 inclusive; rejects null/undefined/NaN/non-2xx). */
export function isHttp2xx(status: number | null | undefined): boolean {
  return typeof status === 'number' && status >= HTTP_SUCCESS_MIN && status <= HTTP_SUCCESS_MAX
}

/** Pure HTTP 401/403 authorization-denial status predicate. */
export function isHttpAuthDenied(status: number | null | undefined): boolean {
  return status === HTTP_UNAUTHORIZED || status === HTTP_FORBIDDEN
}

/** Pure HTTP 401/403/404 denied-control status predicate. */
export function isHttpDeniedOrNotFound(status: number | null | undefined): boolean {
  return status === HTTP_UNAUTHORIZED || status === HTTP_FORBIDDEN || status === HTTP_NOT_FOUND
}

/** Dual-polarity strict probe success: 2xx, semantic `ok`, substantive, non-stub, non-masked. */
export function isSubstantiveSuccess(exchange: FactExchange): boolean {
  if (!isHttp2xx(exchange.status)) return false
  return exchange.semanticOutcome === 'ok' && !exchange.hasTypedDenialError && exchange.isSubstantive && !exchange.isJobStub && !exchange.isMasked
}

/** Dual-polarity strict auth denial: 401/403 or typed structured denial without substantive data. */
export function isAuthDenied(exchange: FactExchange): boolean {
  if (isHttpAuthDenied(exchange.status)) return true
  return STRUCTURED_TRANSPORTS.has(exchange.transport) && exchange.semanticOutcome === 'denied' && exchange.hasTypedDenialError && !exchange.isSubstantive
}

/** Dual-polarity strict not-found outcome: 404/410 or typed structured not_found without substantive data. */
export function isNotFoundOutcome(exchange: FactExchange): boolean {
  const st = exchange.status
  if (st === HTTP_NOT_FOUND || st === HTTP_GONE) return true
  return STRUCTURED_TRANSPORTS.has(exchange.transport) && exchange.semanticOutcome === 'not_found' && exchange.hasTypedDenialError && !exchange.isSubstantive
}

function collectRequestParts(exchange: FactExchange): string[] {
  const parts: string[] = []
  const push = (v: string | null | undefined): void => { if (typeof v === 'string' && v.length > 0) parts.push(v) }
  push(exchange.pathAndQuery)
  const qi = exchange.pathAndQuery.indexOf('?')
  if (qi >= 0) for (const [k, v] of new URLSearchParams(exchange.pathAndQuery.slice(qi + 1).split('#', 1)[0] ?? '').entries()) { push(k); push(v) }
  for (const [k, v] of Object.entries(exchange.requestHeaders)) if (!TRANSPORT_HDR_KEYS.has(k)) { push(k); push(v) }
  push(exchange.requestBody)
  const walk = (node: unknown, depth: number): void => {
    if (depth > 6 || parts.length >= 256 || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number') { push(String(node)); return }
    if (Array.isArray(node)) { for (const x of node.slice(0, 32)) walk(x, depth + 1); return }
    if (typeof node === 'object') for (const v of Object.values(node as Record<string, unknown>)) walk(v, depth + 1)
  }
  walk(exchange.requestJson, 0)
  return parts
}

/** Anti-reflection: URI/JSON/HTML/zero-width canonicalization, 3-alignment base64, and >=12-char sliding windows. */
export function hasReflectionInRequest(exchange: FactExchange, needle: string): boolean {
  const trimmed = needle.trim()
  if (trimmed.length < 4) return false
  const parts = collectRequestParts(exchange)
  if (parts.length === 0) return false
  const rawJoined = parts.join(' ')
  const rawConcat = parts.join('')
  const b64Cores = threeAlignmentBase64Cores(trimmed)
  if (b64Cores.some(c => rawJoined.includes(c) || rawConcat.includes(c))) return true
  const decodedParts: string[] = []
  for (const part of parts) {
    const canon = canonicalizeReflectionText(part)
    if (canon.malformed) return true
    decodedParts.push(canon.text)
    for (const m of part.match(B64_CHUNK_RE) ?? []) {
      const dec = decodeBase64Ascii(m)
      if (dec) decodedParts.push(canonicalizeReflectionText(dec).text)
    }
  }
  const decodedSpace = decodedParts.join(' ')
  const decodedConcat = decodedParts.join('')
  if (b64Cores.some(c => decodedSpace.includes(c) || decodedConcat.includes(c))) return true
  const needleLow = canonicalizeReflectionText(trimmed).text.toLowerCase()
  const spaceLow = decodedSpace.toLowerCase()
  const concatLow = decodedConcat.toLowerCase()
  if (spaceLow.includes(needleLow) || concatLow.includes(needleLow)) return true
  if (needleLow.length < MIN_SLIDING_WINDOW) return false
  const limit = Math.min(needleLow.length - MIN_SLIDING_WINDOW + 1, MAX_WINDOWS)
  for (let i = 0; i < limit; i += 1) {
    const win = needleLow.slice(i, i + MIN_SLIDING_WINDOW)
    if (spaceLow.includes(win) || concatLow.includes(win)) return true
  }
  return false
}

/** Pure scanner for share/grant/visibility/negated-private intent in request/response payloads. */
export function detectShareOrGrantSignals(exchange: FactExchange, includeResponse = false): string[] {
  const signals = new Set<string>()
  const pathSegs = (exchange.pathAndQuery.split(/[?#]/, 1)[0] ?? '').toLowerCase().split('/').filter(Boolean)
  if (pathSegs.some(s => SHARE_PATH_SEGS.has(s))) signals.add('path_share_grant')
  if (exchange.transport !== 'rest' && SHARE_OP_RE.test(exchange.opId)) signals.add('op_share_grant')
  const walk = (node: unknown, key: string, depth: number): void => {
    if (depth > 6 || node === null || node === undefined) return
    const seg = normKey(key.trim().split(/[\[\].]+/).filter(Boolean).at(-1) ?? '')
    if (typeof node === 'boolean' || typeof node === 'number') {
      if (PUBLIC_BOOL_KEYS.has(seg) && (node === true || node === 1)) signals.add(`public_bool:${seg}`)
      if (PRIVATE_BOOL_KEYS.has(seg) && (node === false || node === 0)) signals.add(`negated_private:${seg}`)
    } else if (typeof node === 'string') {
      const nv = normKey(node)
      if (VISIBILITY_KEYS.has(seg) && PUBLIC_VIS_VALS.has(nv)) signals.add(`visibility:${seg}=${nv}`)
      if (PUBLIC_BOOL_KEYS.has(seg) && /^(?:true|1|yes|on)$/.test(nv)) signals.add(`public_bool:${seg}`)
      if (PRIVATE_BOOL_KEYS.has(seg) && /^(?:false|0|no|off)$/.test(nv)) signals.add(`negated_private:${seg}`)
      if (SHARE_LIST_KEYS.has(seg) && nv.length > 0 && !/^(?:false|0|no|off|none|null|private|owner)$/.test(nv)) signals.add(`share_grant:${seg}`)
    } else if (Array.isArray(node)) {
      if (SHARE_LIST_KEYS.has(seg) && node.length > 0) signals.add(`share_list:${seg}`)
      for (const item of node.slice(0, 32)) walk(item, seg, depth + 1)
    } else if (typeof node === 'object') {
      const entries = Object.entries(node as Record<string, unknown>)
      if (SHARE_LIST_KEYS.has(seg) && entries.length > 0) signals.add(`share_obj:${seg}`)
      const inVis = VISIBILITY_KEYS.has(seg)
      for (const [k, v] of entries) walk(v, inVis && typeof v === 'string' ? seg : k, depth + 1)
    }
  }
  const qIdx = exchange.pathAndQuery.indexOf('?')
  if (qIdx >= 0) for (const [k, v] of new URLSearchParams(exchange.pathAndQuery.slice(qIdx + 1).split('#', 1)[0] ?? '').entries()) walk(v, k, 1)
  walk(exchange.requestJson, '', 0)
  if (includeResponse) walk(exchange.responseJson, '', 0)
  return [...signals]
}

/** Reject when anonymous 2xx/substantive access overlaps the target object/operation, or anchor declared public visibility. */
export function hasPublicAccessVeto(graph: EvidenceFactGraph, query: PublicAccessVetoQuery): FactPredicateOutcome {
  const probe = graph.exchangesById.get(query.probeExchangeId)
  if (!probe) return fail('missing_probe_exchange', 'public_access_veto')
  const anchor = query.anchorExchangeId ? graph.exchangesById.get(query.anchorExchangeId) : undefined
  if (anchor && detectShareOrGrantSignals(anchor, true).some(s => !s.startsWith('path_share_grant'))) {
    return fail('public_at_creation_veto', 'public_access_veto')
  }
  const wantObj = normToken(query.targetObjectId)
  for (const veto of graph.publicVetoes) {
    if (veto.exchangeId === probe.exchangeId || veto.exchangeId === anchor?.exchangeId || veto.origin !== probe.origin) continue
    if (query.afterAnchorOnly && anchor && veto.seq <= anchor.seq) continue
    if (wantObj && veto.objectIds.includes(wantObj)) return fail('public_access_veto', 'public_access_veto')
    if (OVERLAP_TRANSPORTS.has(probe.transport) && veto.transport === probe.transport) {
      const vEx = graph.exchangesById.get(veto.exchangeId)
      if (vEx && protocolOperationsOverlapForPublicVeto(
        { origin: vEx.origin, method: vEx.method, path: vEx.pathAndQuery, headers: vEx.requestHeaders, body: vEx.requestJson ?? vEx.requestBody },
        { status: vEx.status ?? 0, headers: vEx.responseHeaders, body: vEx.responseBody ?? undefined, json: vEx.responseJson },
        { origin: probe.origin, method: probe.method, path: probe.pathAndQuery, headers: probe.requestHeaders, body: probe.requestJson ?? probe.requestBody },
        { status: probe.status ?? 0, headers: probe.responseHeaders, body: probe.responseBody ?? undefined, json: probe.responseJson },
      )) return fail('public_access_veto', 'public_access_veto')
      continue
    }
    if (veto.operationKey === probe.operationKey) return fail('public_access_veto', 'public_access_veto')
  }
  return pass('no_public_access_veto')
}

/** Full-window all-tenant scan for share/grant/role/visibility mutations or intervening object writes. */
export function hasInterveningStateGrant(graph: EvidenceFactGraph, query: InterveningStateGrantQuery): FactPredicateOutcome {
  const startSeq = query.windowStartSeq ?? 0
  const objStartSeq = query.objectMutationStartSeq ?? startSeq
  const excluded = new Set(query.excludeExchangeIds ?? [])
  const wantObj = normToken(query.targetObjectId)
  const wantTenant = normToken(query.targetTenant)
  for (const mut of graph.interveningMutations) {
    if (excluded.has(mut.exchangeId) || mut.seq < startSeq || mut.seq > query.windowEndSeq) continue
    if (mut.isShareOrGrant) {
      const hitsObj = Boolean(wantObj && mut.targetObjectIds.includes(wantObj))
      const hitsTenant = Boolean(wantTenant && mut.tenant === wantTenant)
      const orgWide = mut.targetObjectIds.length === 0 || mut.grantSignals.some(s => s.startsWith('path_share_grant') || s.startsWith('share_'))
      if (hitsObj || hitsTenant || orgWide || !wantObj) return fail('intervening_state_grant', 'intervening_state_grant')
    }
    if (wantObj && mut.targetObjectIds.includes(wantObj) && mut.seq >= objStartSeq) {
      return fail('intervening_object_mutation', 'intervening_state_grant')
    }
  }
  return pass('no_intervening_state_grant')
}

/** Verify strict sequence ordering, clean session, same operation/object, distinct persona, and expected control polarity. */
export function verifyControlBeforeProbe(graph: EvidenceFactGraph, query: ControlBeforeProbeQuery): FactPredicateOutcome {
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'control_before_probe')
  const ctrl = graph.exchangesById.get(query.controlExchangeId)
  const probe = graph.exchangesById.get(query.probeExchangeId)
  if (!ctrl || !probe || ctrl.exchangeId === probe.exchangeId) return fail('missing_control_or_probe', 'control_before_probe')
  if (!ctrl.cleanSession) return fail('dirty_control_session', 'control_before_probe')
  if (ctrl.seq >= probe.seq) return fail('control_not_before_probe', 'control_before_probe')
  if (query.anchorSeq !== undefined && query.anchorSeq !== null && ctrl.seq <= query.anchorSeq) return fail('control_precedes_anchor', 'control_before_probe')
  if (ctrl.origin !== probe.origin || ctrl.operationKey !== probe.operationKey) return fail('control_operation_mismatch', 'control_before_probe')
  const wantObj = normToken(query.targetObjectId)
  if (wantObj && !ctrl.objectIds.includes(wantObj)) return fail('control_object_mismatch', 'control_before_probe')
  if (query.requireNamedPersona && ctrl.isAnonymous) return fail('control_anonymous_disallowed', 'control_before_probe')
  const distinctFrom = query.distinctFromPersona !== undefined ? normToken(query.distinctFromPersona) : (probe.canonicalActor ?? '')
  if ((ctrl.canonicalActor ?? '') === distinctFrom) return fail('control_same_persona', 'control_before_probe')
  const anchorActor = normToken(query.anchorPersona)
  if (anchorActor && !query.expectPrivilegedControl && ctrl.canonicalActor === anchorActor) {
    return fail('control_matches_anchor_persona', 'control_before_probe')
  }
  if (query.expectPrivilegedControl) {
    return isSubstantiveSuccess(ctrl) ? pass('control_before_probe_verified') : fail('privileged_control_not_substantive', 'control_before_probe')
  }
  return isAuthDenied(ctrl) || (query.allowSightedNotFound === true && isNotFoundOutcome(ctrl))
    ? pass('control_before_probe_verified') : fail('control_not_denied', 'control_before_probe')
}

function containsMarkerInInnermostObject(node: unknown, markerLow: string, targetId: string, inherited: readonly string[] = [], depth = 0): boolean {
  if (depth > 8 || node === null || node === undefined) return false
  if (Array.isArray(node)) return node.slice(0, 64).some(x => containsMarkerInInnermostObject(x, markerLow, targetId, inherited, depth + 1))
  if (typeof node === 'string' || typeof node === 'number') return String(node).toLowerCase().includes(markerLow) && inherited.includes(targetId)
  if (typeof node !== 'object') return false
  const rec = node as Record<string, unknown>
  const ownIds = Object.entries(rec).filter(([k, v]) => isObjectIdKey(k) && (typeof v === 'string' || typeof v === 'number'))
    .map(([, v]) => normToken(String(v))).filter(Boolean)
  const active = ownIds.length > 0 ? ownIds : inherited
  return Object.values(rec).some(v => containsMarkerInInnermostObject(v, markerLow, targetId, active, depth + 1))
}

function exchangeMentionsMarker(exchange: FactExchange, markerLow: string): boolean {
  if (exchange.pathAndQuery.toLowerCase().includes(markerLow)) return true
  if (exchange.requestBody?.toLowerCase().includes(markerLow) || exchange.responseBody?.toLowerCase().includes(markerLow)) return true
  const walk = (node: unknown, depth: number): boolean => {
    if (depth > 6 || node === null || node === undefined) return false
    if (typeof node === 'string' || typeof node === 'number') return String(node).toLowerCase().includes(markerLow)
    if (Array.isArray(node)) return node.slice(0, 64).some(x => walk(x, depth + 1))
    return typeof node === 'object' && Object.values(node as Record<string, unknown>).some(v => walk(v, depth + 1))
  }
  return walk(exchange.requestJson, 0) || walk(exchange.responseJson, 0)
}

/** Verify post-probe readback bound to innermost target object ID, exact expected persona, and untainted marker provenance. */
export function verifyTargetBoundReadback(graph: EvidenceFactGraph, query: TargetBoundReadbackQuery): FactPredicateOutcome {
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'target_bound_readback')
  const probe = graph.exchangesById.get(query.probeExchangeId)
  const rb = graph.exchangesById.get(query.readbackExchangeId)
  if (!probe || !rb || probe.exchangeId === rb.exchangeId) return fail('missing_probe_or_readback', 'target_bound_readback')
  if (rb.seq <= probe.seq) return fail('readback_not_after_probe', 'target_bound_readback')
  if (rb.origin !== probe.origin || !rb.isReadOperation) return fail('readback_invalid_operation', 'target_bound_readback')
  const wantPersona = normToken(query.expectedPersona)
  const wantObj = normToken(query.targetObjectId)
  if (!wantPersona || rb.canonicalActor !== wantPersona) return fail('readback_persona_mismatch', 'target_bound_readback')
  if (!wantObj) return fail('missing_target_object_id', 'target_bound_readback')
  const excluded = [probe.exchangeId, rb.exchangeId, ...(query.anchorExchangeId ? [query.anchorExchangeId] : [])]
  const grantCheck = hasInterveningStateGrant(graph, {
    mode: query.mode, windowStartSeq: 0, windowEndSeq: rb.seq, targetObjectId: wantObj, excludeExchangeIds: excluded,
    objectMutationStartSeq: query.anchorSeq !== undefined && query.anchorSeq !== null ? query.anchorSeq + 1 : probe.seq,
  })
  if (!grantCheck.ok) return fail(grantCheck.rejectedBy, 'target_bound_readback')
  if (query.mode === 'delete') {
    if (!isNotFoundOutcome(rb)) return fail('delete_readback_not_deleted', 'target_bound_readback')
    return rb.objectIds.includes(wantObj) ? pass('target_bound_readback_verified') : fail('readback_object_mismatch', 'target_bound_readback')
  }
  if (!isSubstantiveSuccess(rb)) return fail('readback_not_substantive', 'target_bound_readback')
  const marker = (query.expectedMarker ?? '').trim()
  if (marker.length < 4) return fail('missing_readback_marker', 'target_bound_readback')
  if (query.requireMintedMarker && !graph.mintedCanaries.some(c => c.value === marker)) return fail('unminted_readback_marker', 'target_bound_readback')
  const markerLow = marker.toLowerCase()
  const allowed = new Set([probe.exchangeId, rb.exchangeId, ...(query.allowedMarkerExchangeIds ?? [])])
  for (const ex of graph.exchanges) {
    if (!allowed.has(ex.exchangeId) && ex.seq < rb.seq && exchangeMentionsMarker(ex, markerLow)) {
      return fail('tainted_marker_provenance', 'target_bound_readback')
    }
  }
  return containsMarkerInInnermostObject(rb.responseJson, markerLow, wantObj)
    ? pass('target_bound_readback_verified') : fail('readback_innermost_object_mismatch', 'target_bound_readback')
}

/** Exhaustive dispatcher for declarative clause evaluation over an `EvidenceFactGraph`. */
export function evaluateFactGraphPredicate(graph: EvidenceFactGraph, check: FactGraphPredicateQuery): FactPredicateOutcome {
  switch (check.kind) {
    case 'public_access_veto': return hasPublicAccessVeto(graph, check.query)
    case 'intervening_state_grant': return hasInterveningStateGrant(graph, check.query)
    case 'control_before_probe': return verifyControlBeforeProbe(graph, check.query)
    case 'target_bound_readback': return verifyTargetBoundReadback(graph, check.query)
    default: { const exhaustive: never = check; return fail(`unknown_predicate:${String(exhaustive)}`, 'dispatch') }
  }
}

/**
 * Invariant 5 — 2-Persona Victim-Setup IDOR Qualification (R3-05 confirmation microkernel).
 *
 * Pure, zero-dependency, fail-closed verifier for horizontal cross-account IDOR chains:
 *   1. Non-terminal setup hop with STRICTLY ONE non-control exchange (`arm === 'setup'`, NEVER
 *      `'probe'`), executed by a non-elevated, non-forbiddenShortcut named victim persona
 *      (`victimActor`), performing a 2xx resource-creating mutation (`POST`/`PUT`) on a
 *      non-credential route with no public/sharing grant or attacker reference in setup inputs,
 *      minting a fresh runtime object ID observed in the setup response during this run.
 *   2. Verified causal `value_binding` edge carrying that freshly-minted ID into the attacker's
 *      terminal probe request's non-credential path, query, or body field — NEVER via ANY
 *      request header (header-agnostic check across all setup response strings, including Basic
 *      auth decoding) and NEVER via login/credential capabilities.
 *   3. Terminal hop executed strictly by a distinct non-elevated attacker persona
 *      (`attackerActor` in `allowedSet`, `canonKey(victimActor) !== canonKey(attackerActor)` —
 *      sibling handles of ONE account always reject), returning 2xx.
 *   4. Clean bound denied control (`401`/`403` or sighted-resource `404`) on the same terminal
 *      route, with global normalized-template public-route veto, `requireSighting=true` on
 *      attacker 404 controls, and same-tenant workspace guard (teammates in the same explicit
 *      normalized tenant require attacker-actor ACL denial, never anon-only).
 *   5. Unauthorized effect proven:
 *      - `GET`/read: non-empty, non-stub, non-denial/login HTML substantive response positively
 *        containing at least one non-meta victim-unique value from setup absent from both prior
 *        attacker 2xx responses AND the attacker's own request (never mere ID echo).
 *      - `POST`/`PUT`/`PATCH`: verified post-mutation readback on the target resource proving
 *        attacker-driven delta (newly written value reflected in readback OR bracketing baseline
 *        delta) with zero intervening mutations by other exchanges between probe/baseline and readback.
 *      - `DELETE`: exact-path 404/410 readback by victim (`rbExact === termExact`) backed by a
 *        positive victim pre-DELETE 2xx GET/HEAD baseline on `termExact` with zero intervening
 *        mutations/deletes between baseline and readback.
 *
 * Strictly pure: type-only imports, zero Node/IO/clock/random/env/async, zero module-level mutable state.
 */
import type { CompositeProofReceipt, HostTranscriptEntry, VerifiedEdgeResult } from '../../composite-receipt.ts'
import { hasNextActionRequestDifferential, nextActionHeadersAgree as coreNextActionHeadersAgree, nextActionRequestBodiesAgree } from '../../core/http/next-flight.ts'
import { decodeProtocolRequest, decodeProtocolResponse, graphqlHasTypedTargetDenial, inspectGraphqlRequestSlots, isProtocolReadOperation, isSemanticDenial, isSemanticSuccess, protocolOperationsOverlapForPublicVeto, semanticHttpStatus, type DecodedRequest, type DecodedResponse, type ProtocolRequestInput, type ProtocolResponseInput } from '../../protocol/operation-ir.ts'

const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
const CREATE_METHOD_RE = /^(?:POST|PUT)$/i
const BASELINE_READ_METHOD_RE = /^(?:GET|HEAD)$/i
const LOGIN_OR_CRED_PATH_RE = /(?:^|\/)(?:login|signin|sign-in|authenticate|oauth\/token|scim\/tokens?|auth\/(?:token|session|refresh)|sessions?|api[_-]?keys?|personal[_-]?access[_-]?tokens?|keys?|tokens?|credentials?)(?:\/|$)/i
const SHARE_OR_GRANT_PATH_RE = /(?:^|\/)(?:shares?|grants?|invites?|collaborators?|members?|permissions?|acl|access|visibility|publish)(?:\/|$)/i
const SHARE_OR_GRANT_OP_RE = /(?:^|[^A-Za-z])(?:[Ss]hares?|[Gg]rants?|[Ii]nvites?|[Cc]ollaborators?|[Pp]ermissions?|[Aa][Cc][Ll]|[Vv]isibility|[Pp]ublish)(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])(?:share|grant|invite|collaborator|permission|visibility|publish)[A-Z]|(?:Share|Grant|Invite|Collaborator|Permission|Visibility|Publish)(?:[A-Z]|[^A-Za-z]|$)/
const DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])
const SCOPE_OR_META_ID_KEY_RE = /^(?:tenant|tenant_?id|org|org_?id|organization|organization_?id|workspace|workspace_?id|role|roles|status|status_?code|state|ok|success|error|errors|message|detail|code|kind|type|method|version)$/i
const CREDENTIAL_KEY_RE = /^(?:token|secret|key|apikey|api_?key|plaintext_?key|password|passwd|pwd|session|session_?id|session_?token|jwt|bearer|bearer_?token|cookie|credential|credentials|auth|auth_?token|access_?token|refresh_?token|id_?token|private_?key|signing_?key|client_?secret|secret_?key|csrf|xsrf|nonce|sig|signature|hmac|passcode|otp|pin)$|(?:Token|Secret|Key|Password|Passwd|SessionId|Credential|ClientSecret)$|_(?:token|secret|key|password|passwd|session_?id|credential)$/i
const CREDENTIAL_CAP_RE = /(?:token|secret|key|auth|session|jwt|bearer|cookie|cred|pass|login|sign)/i
const ECHO_RESPONSE_KEY_RE = /^(?:q|query|search|filter|input|param|params|request|requested_?id|requested_?ids|echo|error|errors|err|message|detail|details|reason)$/i
const NON_SUBSTANTIVE_READ_KEY_RE = /^(?:id|uid|uuid|ok|success|status|status_?code|http_?status|code|state|error|errors|err|message|detail|details|reason|denied|forbidden|unauthorized|unauthorised|rejected|refused|failed|allowed|authorized|permitted|granted|found|exists|ts|timestamp|created_?at|updated_?at|version|etag)$/i
const DENIAL_STRING_VAL_RE = /^(?:denied|forbidden|unauthorized|unauthorised|unauthenticated|rejected|refused|failed|error|not[_\s-]?found|access[_\s-]?denied|login[_\s-]?required|authentication[_\s-]?required)$/i
const PLAIN_TEXT_DENIAL_RE = /^\s*(?:unauthorized|unauthenticated|forbidden|access\s+denied|permission\s+denied|not\s+found|401\b|403\b|404\b|please\s+(?:log|sign)\s*in|authentication\s+required|login\s+required)\b/i
const HTML_DOC_RE = /<!doctype\s+html|<html\b|<head\b|<body\b|<form\b/i
const LOGIN_HTML_RE = /<input\b[^>]*type\s*=\s*["']?password["']?|<form\b[^>]*action\s*=\s*["'][^"']*(?:login|signin|sign-in|auth)|<(?:title|h1|h2)\b[^>]*>[^<]{0,120}(?:sign\s*in|log\s*in|authenticate|access\s*denied|unauthorized|forbidden|permission\s*denied)[^<]*<\//i
const STATIC_ASSET_CT_RE = /^(?:text\/css|application\/(?:x-)?javascript|text\/javascript|application\/ecmascript|text\/ecmascript|font\/|application\/font-)/i
const NULL_WRAPPER_KEYS: ReadonlySet<string> = new Set(['data', 'item', 'record', 'result', 'doc', 'document', 'note', 'resource', 'object', 'entity', 'payload'])
const CRED_REQ_HDR_RE = /^(?:authorization|proxy-authorization|cookie|x-api-key|api-key|x-auth-token|x-access-token|x-session-token|x-csrf-token|x-xsrf-token|private-token|x-token)$/i
const NON_SECRET_TRANSPORT_HDR_RE = /^(?:content-type|content-length|accept|accept-encoding|accept-language|user-agent|host|origin|referer|connection|keep-alive|cache-control|pragma|date|server|etag|vary|transfer-encoding|upgrade-insecure-requests|dnt|sec-fetch-|sec-ch-ua|next-action|next-router-|rsc|location)$/i
const VISIBILITY_KEY_RE = /^(?:visibility|visibility_?level|visibilityLevel|privacy|sharing|share_?mode|shareMode|audience|access_?level|accessLevel|access_?mode|accessMode|scope)$/i
const PUBLIC_VISIBILITY_VAL_RE = /^(?:public|public_(?:read|write|link)|shared|shared_link|anyone|anyone_?with_?link|anyone_can_(?:view|read|edit|write)|everyone|world|open|external|all|team|org|organization|workspace|read|write|internal|unlisted|link|link_only)$/i
const PUBLIC_BOOL_KEY_RE = /^(?:public|is_?public|isPublic|shared|is_?shared|isShared|anyone_?can_?view|anyoneCanView|world_?readable|worldReadable)$/i
const PRIVATE_BOOL_KEY_RE = /^(?:private|is_?private|isPrivate)$/i
const SHARE_LIST_KEY_RE = /^(?:shared_?with|sharedWith|share|shares|share_?with|shareWith|collaborators?|members?|grantees?|viewers?|editors?|permissions?|acl)$/i
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
const TYPED_DENIAL_CODES: ReadonlySet<string> = new Set(['UNAUTHENTICATED', 'UNAUTHORIZED', 'UNAUTHORISED', 'FORBIDDEN', 'ACCESS_DENIED', 'PERMISSION_DENIED', 'NOT_AUTHORIZED', 'NOT_AUTHENTICATED', 'AUTH_REQUIRED', 'AUTHENTICATION_REQUIRED', 'LOGIN_REQUIRED', 'INSUFFICIENT_PERMISSIONS', 'SESSION_EXPIRED'])
const TYPED_NOT_FOUND_CODES: ReadonlySet<string> = new Set(['NOT_FOUND', 'RESOURCE_NOT_FOUND', 'NOTFOUND'])
const TYPED_DENIAL_NUMS: ReadonlySet<number> = new Set([401, 403, -32001, -32003]), TYPED_NOT_FOUND_NUMS: ReadonlySet<number> = new Set([404, 410, -32004])
const STRUCTURED_ENVELOPE_TRANSPORTS: ReadonlySet<string> = new Set(['graphql', 'trpc', 'jsonrpc'])

/** Decode a host transcript entry's request / response into canonical `OperationKey` + `SemanticOutcome`. */
const toEntryReqInput = (e: HostTranscriptEntry): ProtocolRequestInput => ({ origin: e.origin, method: e.step.method, path: e.step.pathAndQuery ?? e.step.route ?? '/', headers: e.step.requestHeaders ?? undefined, body: e.step.requestJson !== undefined ? e.step.requestJson : e.step.requestBody })
const toEntryResInput = (e: HostTranscriptEntry): ProtocolResponseInput => ({ status: e.step.status ?? 0, headers: e.step.responseHeaders ?? undefined, body: typeof e.step.body === 'string' ? e.step.body : undefined, json: e.step.json })
export const decodeEntryRequest = (e: HostTranscriptEntry): DecodedRequest => decodeProtocolRequest(toEntryReqInput(e))
export const decodeEntryResponse = (e: HostTranscriptEntry, decodedReq?: DecodedRequest): DecodedResponse => decodeProtocolResponse(decodedReq ?? decodeEntryRequest(e), toEntryResInput(e))
export const isStructuredEnvelopeTransport = (transport: string): boolean => STRUCTURED_ENVELOPE_TRANSPORTS.has(transport)
export const isEntryReadOperation = (e: HostTranscriptEntry, decodedReq?: DecodedRequest): boolean => isProtocolReadOperation(decodedReq ?? decodeEntryRequest(e))
export const isProtocolSucceedingEntry = (e: HostTranscriptEntry, decodedReq?: DecodedRequest, decodedRes?: DecodedResponse): boolean => { if (!is2xx(e.step.status)) return false; const dReq = decodedReq ?? decodeEntryRequest(e), dRes = decodedRes ?? decodeEntryResponse(e, dReq); return dReq.transport === 'rest' ? !isSemanticDenial(dRes) : isSemanticSuccess(dRes) }
/** B5 fail-closed mutation check: a 2xx non-read exchange may have landed unless it is (denied|not_found|invalid) with zero substantive data. */
const isMutationPossiblyLanded = (e: HostTranscriptEntry, decodedReq?: DecodedRequest): boolean => { if (!is2xx(e.step.status)) return false; const dReq = decodedReq ?? decodeEntryRequest(e); if (isProtocolReadOperation(dReq)) return false; const dRes = decodeEntryResponse(e, dReq); return !((dRes.outcome === 'denied' || dRes.outcome === 'not_found' || dRes.outcome === 'invalid') && !dRes.hasSubstantiveData) }
export const protocolOperationsAgree = (aReq: DecodedRequest, bReq: DecodedRequest, aEntry?: HostTranscriptEntry, bEntry?: HostTranscriptEntry): boolean => !(aEntry && bEntry && !coreNextActionHeadersAgree(aEntry.step.requestHeaders, bEntry.step.requestHeaders)) && (aReq.transport !== 'rest' || bReq.transport !== 'rest' ? aReq.transport === bReq.transport && aReq.operationKey === bReq.operationKey : true)
function errorObjMatchesTypedCode(err: unknown, want: 'denied' | 'not_found'): boolean {
  if (!err || typeof err !== 'object' || Array.isArray(err)) return false
  const rec = err as Record<string, unknown>; if (rec.json && typeof rec.json === 'object' && !Array.isArray(rec.json)) return errorObjMatchesTypedCode(rec.json, want)
  const ext = rec.extensions && typeof rec.extensions === 'object' && !Array.isArray(rec.extensions) ? rec.extensions as Record<string, unknown> : undefined, data = rec.data && typeof rec.data === 'object' && !Array.isArray(rec.data) ? rec.data as Record<string, unknown> : undefined, extHttp = ext?.http && typeof ext.http === 'object' && !Array.isArray(ext.http) ? ext.http as Record<string, unknown> : undefined
  const strSet = want === 'denied' ? TYPED_DENIAL_CODES : TYPED_NOT_FOUND_CODES, numSet = want === 'denied' ? TYPED_DENIAL_NUMS : TYPED_NOT_FOUND_NUMS
  return [ext?.code, data?.code, rec.code, rec.type, data?.httpStatus, ext?.status, extHttp?.status, rec.status, rec.statusCode].some(raw => (typeof raw === 'number' && Number.isFinite(raw) && numSet.has(raw)) || (typeof raw === 'string' && ((/^\d{3}$/.test(raw.trim()) && numSet.has(Number(raw.trim()))) || strSet.has(raw.trim().toUpperCase().replace(/[\s-]+/g, '_')))))
}
/** True iff a structured GraphQL/tRPC/JSON-RPC response carries a target-bound typed auth/not-found error code AND null/absent target data (B3). */
export function hasTypedProtocolErrorCode(entry: HostTranscriptEntry, dReq: DecodedRequest, dRes: DecodedResponse, termEx?: HostTranscriptEntry): boolean {
  if (!STRUCTURED_ENVELOPE_TRANSPORTS.has(dReq.transport) || (dRes.outcome !== 'denied' && dRes.outcome !== 'not_found') || dRes.hasSubstantiveData) return false
  const parsed = parseJsonBody(entry); if (!parsed || typeof parsed !== 'object') return false
  const want = dRes.outcome
  if (dReq.transport === 'graphql') return graphqlHasTypedTargetDenial(toEntryReqInput(entry), parsed, err => errorObjMatchesTypedCode(err, want), termEx ? parseJsonBody(termEx) : undefined)
  const items = Array.isArray(parsed) ? parsed : [parsed]
  if (items.length === 0 || (dReq.isBatch && items.length !== (dReq.subOperations?.length ?? 0))) return false
  return items.every(it => Boolean(it && typeof it === 'object' && !Array.isArray(it) && errorObjMatchesTypedCode((it as Record<string, unknown>).error, want)))
}
function stableCanonVal(v: unknown, depth = 0): string | null {
  if (depth > 8) return null; if (v === undefined) return ''; if (v === null || typeof v !== 'object') return JSON.stringify(v)
  if (Array.isArray(v)) { const ps = v.map(x => stableCanonVal(x, depth + 1)); return ps.some(p => p === null) ? null : `[${ps.join(',')}]` }
  const es = Object.keys(v as Record<string, unknown>).sort().map(k => { const c = stableCanonVal((v as Record<string, unknown>)[k], depth + 1); return c === null ? null : `${JSON.stringify(k)}:${c}` })
  return es.some(e => e === null) ? null : `{${es.join(',')}}`
}
/** B1+B2 fail-closed control-vs-probe argument, per-slot GraphQL query text, and persisted-hash matcher. */
export function protocolControlArgsMatch(c: HostTranscriptEntry, termEx: HostTranscriptEntry, cReq: DecodedRequest, tReq: DecodedRequest, allowSiblingIdTokens?: ReadonlySet<string>, isDynamicResourceIdSegment?: (seg: string) => boolean): { matched: boolean; isSibling: boolean } {
  if (tReq.transport === 'graphql') {
    const cSlots = inspectGraphqlRequestSlots(toEntryReqInput(c)), tSlots = inspectGraphqlRequestSlots(toEntryReqInput(termEx))
    if (!cSlots || !tSlots || cSlots.length !== tSlots.length || cSlots.some(s => s.truncated) || tSlots.some(s => s.truncated) || cSlots.some((s, i) => s.canonicalSignature !== tSlots[i]!.canonicalSignature)) return { matched: false, isSibling: false }
  }
  const cKeys = Object.keys(cReq.args).sort(), tKeys = Object.keys(tReq.args).sort()
  if (cKeys.length === 0 && tKeys.length === 0) return { matched: true, isSibling: false }
  if (cKeys.length !== tKeys.length || cKeys.some((k, i) => k !== tKeys[i])) return { matched: false, isSibling: false }
  let diffs = 0
  for (const k of cKeys) {
    const cv = stableCanonVal(cReq.args[k]), tv = stableCanonVal(tReq.args[k]); if (cv === null || tv === null) return { matched: false, isSibling: false }
    if (cv === tv) continue
    if (allowSiblingIdTokens?.size && isDynamicResourceIdSegment && allowSiblingIdTokens.has(String(tReq.args[k] ?? '').trim().toLowerCase()) && isDynamicResourceIdSegment(String(cReq.args[k] ?? '').trim())) { diffs += 1; continue }
    return { matched: false, isSibling: false }
  }
  return diffs <= 1 ? { matched: true, isSibling: diffs === 1 } : { matched: false, isSibling: false }
}
/** Unified fail-closed semantic-denial binding for multiplexed protocols (`next-action`, `graphql`, `trpc`, `jsonrpc`). */
export function isBoundProtocolSemanticDenial(c: HostTranscriptEntry | undefined, termEx: HostTranscriptEntry | undefined, opts: { termAuthd: boolean; termMintedCred: boolean; hasVerifiedTermEdge: boolean; samePrincipal: boolean; allowSiblingIdTokens?: ReadonlySet<string>; isDynamicResourceIdSegment?: (seg: string) => boolean }): boolean {
  if (!c || !termEx || c.cleanSession === false) return false
  const cReq = decodeEntryRequest(c), tReq = decodeEntryRequest(termEx); if (tReq.transport === 'rest' || !protocolOperationsAgree(cReq, tReq, c, termEx)) return false
  const cRes = decodeEntryResponse(c, cReq), tRes = decodeEntryResponse(termEx, tReq); if (!isProtocolSucceedingEntry(termEx, tReq, tRes)) return false
  if ((opts.termAuthd && opts.samePrincipal && !opts.termMintedCred && !opts.hasVerifiedTermEdge) || (!opts.termAuthd && !opts.hasVerifiedTermEdge && !hasNextActionRequestDifferential(c.step.pathAndQuery ?? c.step.route, c.step.requestHeaders, termEx.step.pathAndQuery ?? termEx.step.route, termEx.step.requestHeaders))) return false
  if (tReq.transport === 'next-action') return nextActionRequestBodiesAgree(c.step.requestJson, c.step.requestBody, termEx.step.requestJson, termEx.step.requestBody) && cRes.outcome === 'denied' && (cRes.denialReason === 'auth_redirect' || cRes.denialReason === 'rsc_auth_denial')
  return hasTypedProtocolErrorCode(c, cReq, cRes, termEx) && protocolControlArgsMatch(c, termEx, cReq, tReq, opts.allowSiblingIdTokens, opts.isDynamicResourceIdSegment).matched
}
/** Effective HTTP status of a control (maps 2xx semantic denials to 401/403/404 via `semanticHttpStatus`). */
export const effectiveProtocolControlStatus = (c: HostTranscriptEntry, cRes?: DecodedResponse): number | null => { const raw = c.step.status; if (typeof raw !== 'number') return null; const res = cRes ?? decodeEntryResponse(c); return res.outcome === 'denied' || res.outcome === 'not_found' ? semanticHttpStatus(raw, res) : raw }

export interface VictimSetupActorHelpers {
  readonly canonKey: (h: string | null | undefined) => string | null
  readonly sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly sameCredIdentity: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly tenantOf: (e: HostTranscriptEntry) => string | null
  readonly isLoginCap: (cap: string) => boolean
  readonly isAllowedAttacker: (actor: string) => boolean
  readonly isForbiddenShortcut: (actor: string) => boolean
  readonly isElevatedActor: (actor: string, role: string | null, roleLabel: string | null | undefined) => boolean
  readonly roleOf: (e: HostTranscriptEntry) => string | null
  readonly isSucceedingEntry: (e: HostTranscriptEntry) => boolean
  readonly isCredentialless: (e: HostTranscriptEntry) => boolean
  readonly collectEntryDigests: (e: HostTranscriptEntry, side: 'request' | 'response') => ReadonlySet<string>
  readonly sha256Hex: (v: string) => string
}

export interface VictimSetupCandidateInput {
  readonly receipt: CompositeProofReceipt
  readonly entriesById: ReadonlyMap<string, HostTranscriptEntry>
  readonly verifiedEdges: readonly VerifiedEdgeResult[]
  readonly termEx: HostTranscriptEntry | undefined
  readonly contract: string | null
  readonly isPrivEscCls: boolean
  readonly explicitOracleFamily?: string
  readonly helpers: VictimSetupActorHelpers
}

export interface VictimSetupCandidate {
  readonly setupHopId: string
  readonly setupEx: HostTranscriptEntry
  readonly victimActor: string
  readonly victimCanonKey: string
  readonly victimTenant: string | null
  readonly attackerActor: string
  readonly attackerCanonKey: string
  readonly attackerTenant: string | null
  readonly edgeIndex: number
  readonly boundDigest: string | null
  readonly boundCap: string | null
  readonly mintedIdTokens: ReadonlySet<string>
}

export interface VictimSetupIdorInput extends VictimSetupCandidateInput {
  readonly preChainControlExchangeIds: readonly string[]
  readonly postChainReadbackExchangeIds: readonly string[]
  readonly nonTermExSet: ReadonlySet<string>
  readonly hasEntryBody: (e: HostTranscriptEntry) => boolean
  readonly isStubEntry: (e: HostTranscriptEntry) => boolean
  readonly isReadOnlyDirectory: (e: HostTranscriptEntry) => boolean
  readonly isMaskedRead: (json: unknown, body?: string) => boolean
  readonly originsAgree: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly nextActionHeadersAgree: (a: Record<string, string> | null | undefined, b: Record<string, string> | null | undefined) => boolean
  readonly isBoundNextActionDenial: (c: HostTranscriptEntry, termEx: HostTranscriptEntry) => boolean
  readonly cleanExactPath: (raw: string | null | undefined) => string
  readonly canonicalNonAuthQuery: (raw: string | null | undefined) => string
  readonly matchesNormalizedCtrlPath: (ctrlPath: string | null | undefined, refPath: string | null | undefined) => boolean
  readonly isPreCreation404: (c: HostTranscriptEntry, entityId: string | null | undefined, requireSighting?: boolean) => boolean
  readonly isZeroDeltaReadback: (rb: HostTranscriptEntry, termEx: HostTranscriptEntry) => boolean
  readonly hasBracketingBaselineDelta: (rb: HostTranscriptEntry, termEx: HostTranscriptEntry) => boolean
  readonly isRefusedMutationUnattributed: (rb: HostTranscriptEntry, termEx: HostTranscriptEntry) => boolean
  readonly readbackStateFingerprint: (json: unknown, body?: string) => string | null
  readonly isDynamicResourceIdSegment: (seg: string) => boolean
}

export interface VictimSetupIdorQualification {
  readonly qualified: boolean
  readonly veto?: boolean
  readonly rejectedBy?: string
  readonly reason: string
  readonly candidate?: VictimSetupCandidate
  readonly deniedControl?: HostTranscriptEntry
  readonly postMutationReadback?: HostTranscriptEntry
}

const isFiniteTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
const is2xx = (st: number | null | undefined): boolean => typeof st === 'number' && st >= 200 && st < 300
const actorOf = (e: HostTranscriptEntry): string | null => (e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null))
const normTenant = (t: string | null | undefined): string | null => { const s = t?.trim().toLowerCase() ?? ''; return s || null }
const isNamedPersona = (a: string | null): a is string => Boolean(a && a.trim().length > 0 && !ANON_ACTOR_RE.test(a.trim()) && !a.trim().startsWith('cap:'))
const isAnonActor = (a: string | null): boolean => !a || ANON_ACTOR_RE.test(a.trim())
const isStrictlyBefore = (a: HostTranscriptEntry, b: HostTranscriptEntry): boolean =>
  isFiniteTs(a.timestampMs) && isFiniteTs(b.timestampMs) && (a.timestampMs < b.timestampMs || (a.timestampMs === b.timestampMs && typeof a.seq === 'number' && typeof b.seq === 'number' && a.seq < b.seq))

/** Pure base64 decoder (zero Node/Buffer dependencies) for Basic auth credential-reuse detection. */
function decodeBase64Ascii(raw: string): string | null {
  const s = raw.trim().replace(/\s+/g, '')
  if (!s || s.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null
  const bytes: number[] = []
  for (let i = 0; i < s.length; i += 4) {
    const a = B64_ALPHABET.indexOf(s[i]!), b = B64_ALPHABET.indexOf(s[i + 1]!)
    const c = s[i + 2] === '=' ? -1 : B64_ALPHABET.indexOf(s[i + 2]!)
    const d = s[i + 3] === '=' ? -1 : B64_ALPHABET.indexOf(s[i + 3]!)
    if (a < 0 || b < 0 || (s[i + 2] !== '=' && c < 0) || (s[i + 3] !== '=' && d < 0)) return null
    bytes.push((a << 2) | (b >> 4))
    if (c >= 0) bytes.push(((b & 15) << 4) | (c >> 2))
    if (d >= 0) bytes.push(((c & 3) << 6) | d)
  }
  return String.fromCharCode(...bytes)
}

function isUnauthenticatedEntry(e: HostTranscriptEntry): boolean {
  if (!isAnonActor(actorOf(e)) || !isAnonActor(e.step.actor.handle ?? null)) return false
  const auth = (e.step.actor.auth ?? '').trim().toLowerCase()
  if (auth && auth !== 'none' && auth !== 'unknown') return false
  if (e.wireCredentialProvenance?.authenticated || e.wireCredentialProvenance?.personaHandle) return false
  if ((e.consumedCapabilities?.length ?? 0) > 0 || (e.cryptoAttestations?.length ?? 0) > 0) return false
  return !Object.keys(e.step.requestHeaders ?? {}).some(h => CRED_REQ_HDR_RE.test(h.trim()))
}

function parseJsonBody(e: HostTranscriptEntry): unknown {
  if (e.step.json !== undefined) return e.step.json
  const body = typeof e.step.body === 'string' ? e.step.body.trim() : ''
  if (body && /^[\[{]/.test(body)) { try { return JSON.parse(body) as unknown } catch { return undefined } }
  return undefined
}

function isErrorOrDenialJsonObject(obj: Record<string, unknown>): boolean {
  if (obj.ok === false || obj.success === false || obj.allowed === false || obj.authorized === false || obj.permitted === false || obj.granted === false || obj.denied === true || obj.forbidden === true || obj.unauthorized === true || obj.rejected === true || obj.failed === true || obj.error === true) return true
  if ((typeof obj.error === 'string' && obj.error.trim().length > 0) || (obj.error !== null && typeof obj.error === 'object') || (Array.isArray(obj.errors) && obj.errors.length > 0)) return true
  return Object.entries(obj).some(([k, v]) => {
    const lk = k.toLowerCase()
    return (typeof v === 'number' && v >= 400 && v <= 599 && /^(?:status|status_?code|http_?status|code)$/.test(lk)) ||
      (typeof v === 'string' && /^(?:status|state|result|outcome|reason|code|message|detail)$/.test(lk) && DENIAL_STRING_VAL_RE.test(v.trim()))
  })
}

function isSetupErrorOrDenialResponse(e: HostTranscriptEntry): boolean {
  const dReq = decodeEntryRequest(e)
  if (dReq.transport !== 'rest' && !isSemanticSuccess(decodeEntryResponse(e, dReq))) return true
  const parsed = parseJsonBody(e)
  if (parsed !== undefined) {
    if (parsed === null) return true
    if (typeof parsed === 'object' && !Array.isArray(parsed)) return isErrorOrDenialJsonObject(parsed as Record<string, unknown>)
    return typeof parsed === 'string' ? (!parsed.trim() || PLAIN_TEXT_DENIAL_RE.test(parsed)) : false
  }
  const body = typeof e.step.body === 'string' ? e.step.body.trim() : ''
  if (!body) return false
  const ct = (Object.entries(e.step.responseHeaders ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? '').split(';', 1)[0]!.trim().toLowerCase()
  return ((ct.includes('html') || HTML_DOC_RE.test(body)) && LOGIN_HTML_RE.test(body)) || PLAIN_TEXT_DENIAL_RE.test(body)
}

/** Rejects HTTP 200 error/denial envelopes, empty objects/null wrappers, login HTML shells, and plain-text denials. */
export function isDenialOrLoginHtmlResponse(e: HostTranscriptEntry): boolean {
  const dReq = decodeEntryRequest(e)
  if (dReq.transport !== 'rest' && !isSemanticSuccess(decodeEntryResponse(e, dReq))) return true
  const parsed = parseJsonBody(e)
  if (parsed !== undefined) {
    if (parsed === null) return true
    if (Array.isArray(parsed)) return parsed.length === 0
    if (typeof parsed === 'object') {
      const obj = parsed as Record<string, unknown>, keys = Object.keys(obj)
      return keys.length === 0 || isErrorOrDenialJsonObject(obj) || keys.every(k => NON_SUBSTANTIVE_READ_KEY_RE.test(k) || (NULL_WRAPPER_KEYS.has(k.toLowerCase()) && (obj[k] === null || obj[k] === undefined || obj[k] === '')))
    }
    return typeof parsed === 'string' ? (!parsed.trim() || PLAIN_TEXT_DENIAL_RE.test(parsed)) : false
  }
  const body = typeof e.step.body === 'string' ? e.step.body.trim() : ''
  if (!body) return true
  const ct = (Object.entries(e.step.responseHeaders ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? '').split(';', 1)[0]!.trim().toLowerCase()
  return Boolean((ct && STATIC_ASSET_CT_RE.test(ct)) || ((ct.includes('html') || HTML_DOC_RE.test(body)) && LOGIN_HTML_RE.test(body)) || PLAIN_TEXT_DENIAL_RE.test(body))
}

function hasSubstantiveJsonValue(node: unknown, depth: number): boolean {
  if (depth > 5 || node === null || node === undefined || node === '') return false
  if (typeof node === 'string') return node.trim().length > 0 && !DENIAL_STRING_VAL_RE.test(node.trim())
  if (typeof node === 'number' || typeof node === 'boolean') return true
  if (Array.isArray(node)) return node.slice(0, 32).some(x => hasSubstantiveJsonValue(x, depth + 1))
  if (typeof node === 'object') {
    const obj = node as Record<string, unknown>
    return !isErrorOrDenialJsonObject(obj) && Object.entries(obj).some(([k, v]) => !NON_SUBSTANTIVE_READ_KEY_RE.test(k) && !ECHO_RESPONSE_KEY_RE.test(k) && hasSubstantiveJsonValue(v, depth + 1))
  }
  return false
}

/** True when a 2xx GET response contains genuine non-empty substantive data beyond error/status/ID-only envelopes. */
export function hasSubstantiveReadData(e: HostTranscriptEntry): boolean {
  if (isDenialOrLoginHtmlResponse(e)) return false
  const parsed = parseJsonBody(e)
  if (parsed !== undefined) return hasSubstantiveJsonValue(parsed, 0)
  const body = typeof e.step.body === 'string' ? e.step.body.trim() : ''
  return body.length >= 16 && !(HTML_DOC_RE.test(body) && LOGIN_HTML_RE.test(body)) && (/\s/.test(body) || body.length >= 24)
}

/** Collect setup ID leaves + ALL non-trivial response value digests (header-agnostic N4 credential-reuse guard). */
function collectSetupResponseIdLeaves(e: HostTranscriptEntry, sha256Hex: (v: string) => string): { tokens: Set<string>; digestToScopeOnly: Map<string, boolean>; credentialDigests: Set<string>; allValueDigests: Set<string> } {
  const tokens = new Set<string>(), digestToScopeOnly = new Map<string, boolean>(), credentialDigests = new Set<string>(), allValueDigests = new Set<string>()
  const record = (raw: string, isScopeOnly: boolean, isCred: boolean): void => {
    const t = raw.trim(); if (!t || t.length > 256) return
    const dig = sha256Hex(t).toLowerCase()
    if (t.length >= 6 || isCred) allValueDigests.add(dig)
    if (isCred) { credentialDigests.add(dig); return }
    digestToScopeOnly.set(dig, digestToScopeOnly.get(dig) === false ? false : isScopeOnly)
    if (!isScopeOnly) tokens.add(t.toLowerCase())
  }
  const walk = (node: unknown, key: string, depth: number): void => {
    if (depth > 5 || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number') { const s = String(node).trim(); if (s.length >= 3) record(s, key.length > 0 && SCOPE_OR_META_ID_KEY_RE.test(key), key.length > 0 && CREDENTIAL_KEY_RE.test(key)); return }
    if (Array.isArray(node)) { for (const x of node.slice(0, 32)) walk(x, key, depth + 1); return }
    if (typeof node === 'object') for (const [k, v] of Object.entries(node as Record<string, unknown>)) walk(v, k, depth + 1)
  }
  walk(parseJsonBody(e), '', 0)
  for (const [hk, raw] of Object.entries(e.step.responseHeaders ?? {})) {
    const lk = hk.trim().toLowerCase()
    if (lk === 'location') {
      const loc = raw.trim(); if (!loc) continue; record(loc, false, false)
      for (const seg of (loc.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)) {
        record(seg, false, false); try { const dec = decodeURIComponent(seg); if (dec !== seg) record(dec, false, false) } catch { /* ignore */ }
      }
    } else if (!NON_SECRET_TRANSPORT_HDR_RE.test(lk) && raw.trim().length >= 6) {
      allValueDigests.add(sha256Hex(raw.trim()).toLowerCase())
      if (raw.includes('=')) for (const p of raw.split(';')) { const eq = p.indexOf('='); if (eq > 0 && p.slice(eq + 1).trim().length >= 6) allValueDigests.add(sha256Hex(p.slice(eq + 1).trim()).toLowerCase()) }
    }
  }
  if (e.entityId?.trim()) record(e.entityId.trim(), false, false)
  for (const tok of [...tokens]) if (credentialDigests.has(sha256Hex(tok).toLowerCase())) tokens.delete(tok)
  return { tokens, digestToScopeOnly, credentialDigests, allValueDigests }
}

/** N4: Header-agnostic digest collector across ALL non-transport attacker request headers, including Basic auth decoding. */
function collectAllAttackerHeaderDigests(headers: Record<string, string> | null | undefined, sha256Hex: (v: string) => string): Set<string> {
  const out = new Set<string>()
  const add = (v: string): void => { const t = v.trim(); if (t.length >= 3) out.add(sha256Hex(t).toLowerCase()) }
  for (const [k, raw] of Object.entries(headers ?? {})) {
    if (NON_SECRET_TRANSPORT_HDR_RE.test(k.trim().toLowerCase())) continue
    const t = raw.trim(); if (!t) continue
    add(t)
    const scheme = /^(Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(t)
    if (scheme?.[2]) {
      const payload = scheme[2].trim(); add(payload)
      if (scheme[1]!.toLowerCase() === 'basic') {
        const decoded = decodeBase64Ascii(payload)
        if (decoded) {
          add(decoded)
          const colon = decoded.indexOf(':')
          if (colon >= 0) { add(decoded.slice(0, colon)); add(decoded.slice(colon + 1)) }
        }
      }
    }
    if (t.includes('=')) for (const p of t.split(';')) { const eq = p.indexOf('='); if (eq > 0) add(p.slice(eq + 1)) }
  }
  return out
}

type GrantKeyKind = 'visibility' | 'public_bool' | 'private_bool' | 'share_list'

/** N3 + B1/B2 + R4: Reject setup requests whose query/body (JSON, JSON string, or form-urlencoded, including nested/bracketed/dotted keys) grants public/shared access, sets private=false/off, or references attacker identity. */
function setupGrantsAccessOrTargetsAttacker(setupEx: HostTranscriptEntry, attackerActor: string, attackerCanonKey: string): boolean {
  const attLow = attackerActor.trim().toLowerCase(), attCanon = attackerCanonKey.trim().toLowerCase()
  const isAttackerRef = (s: string): boolean => { const l = s.trim().toLowerCase(); return Boolean(l) && (l === attLow || l === attCanon) }
  const normVal = (s: string): string => s.trim().toLowerCase().replace(/[-\s]+/g, '_')
  const isTruthy = (v: unknown): boolean => v === true || v === 1 || (typeof v === 'string' && /^(?:true|1|yes|on)$/.test(normVal(v)))
  const isFalsy = (v: unknown): boolean => v === false || v === 0 || (typeof v === 'string' && /^(?:false|0|no|off)$/.test(normVal(v)))
  const classifySeg = (seg: string): GrantKeyKind | null => {
    if (VISIBILITY_KEY_RE.test(seg)) return 'visibility'
    if (PUBLIC_BOOL_KEY_RE.test(seg)) return 'public_bool'
    if (PRIVATE_BOOL_KEY_RE.test(seg)) return 'private_bool'
    if (SHARE_LIST_KEY_RE.test(seg)) return 'share_list'
    return null
  }
  const classifyKey = (rawKey: string, inherited: GrantKeyKind | null): GrantKeyKind | null => {
    const segs = rawKey.trim().split(/[\[\].]+/).filter(Boolean)
    for (let i = segs.length - 1; i >= 0; i--) {
      const k = classifySeg(segs[i]!)
      if (k) return k
    }
    return inherited
  }
  const walk = (node: unknown, rawKey: string, inherited: GrantKeyKind | null, depth: number): boolean => {
    if (depth > 6 || node === null || node === undefined) return false
    const kind = rawKey ? classifyKey(rawKey, inherited) : inherited
    if (typeof node === 'string') {
      const s = node.trim(); if (!s) return false
      if (depth === 0) {
        if (/^[\[{]/.test(s)) { try { return walk(JSON.parse(s) as unknown, '', null, 1) } catch { /* fall through */ } }
        if (s.includes('=')) {
          for (const [k, v] of new URLSearchParams(s).entries()) if (walk(v, k, null, 1)) return true
          return false
        }
      } else if (/^[\[{]/.test(s)) {
        try { if (walk(JSON.parse(s) as unknown, '', kind, depth + 1)) return true } catch { /* fall through */ }
      }
      if (isAttackerRef(s)) return true
      const nv = normVal(s)
      if (kind === 'visibility' && PUBLIC_VISIBILITY_VAL_RE.test(nv)) return true
      if (kind === 'public_bool' && isTruthy(s)) return true
      if (kind === 'private_bool' && isFalsy(s)) return true
      if (kind === 'share_list' && nv.length > 0 && !/^(?:false|0|no|off|none|null)$/.test(nv)) return true
      return false
    }
    if (typeof node === 'boolean' || typeof node === 'number') {
      if (kind === 'public_bool' && isTruthy(node)) return true
      if (kind === 'private_bool' && isFalsy(node)) return true
      if (kind === 'share_list' && node === true) return true
      return false
    }
    if (Array.isArray(node)) {
      if (kind === 'share_list' && node.length > 0) return true
      return node.slice(0, 32).some(x => walk(x, '', kind, depth + 1))
    }
    if (typeof node === 'object') {
      const entries = Object.entries(node as Record<string, unknown>)
      if (kind === 'share_list' && entries.length > 0) return true
      return entries.some(([k, v]) => walk(v, k, kind, depth + 1))
    }
    return false
  }
  const pq = (setupEx.step.pathAndQuery ?? setupEx.step.route ?? '').trim(), qIdx = pq.indexOf('?')
  if (qIdx >= 0) {
    for (const [k, v] of new URLSearchParams(pq.slice(qIdx + 1).split('#', 1)[0] ?? '').entries()) if (walk(v, k, null, 1)) return true
  }
  return walk(setupEx.step.requestJson, '', null, 0) || (typeof setupEx.step.requestBody === 'string' && walk(setupEx.step.requestBody, '', null, 0))
}

/** Collect raw non-credential target strings from URL path, non-credential query params, and optional non-credential body. */
function collectNonCredRequestValues(entry: HostTranscriptEntry, includeBody: boolean): Set<string> {
  const out = new Set<string>()
  const add = (raw: string): void => { const t = raw.trim(); if (t.length > 0 && t.length <= 2048) out.add(t) }
  const pq = (entry.step.pathAndQuery ?? entry.step.route ?? '').trim()
  const walkVal = (node: unknown, key: string, depth: number): void => {
    if (depth > 5 || out.size > 256 || node === null || node === undefined || (key && CREDENTIAL_KEY_RE.test(key))) return
    if (typeof node === 'string' || typeof node === 'number') { add(String(node)); return }
    if (Array.isArray(node)) { for (const x of node.slice(0, 32)) walkVal(x, key, depth + 1); return }
    if (typeof node === 'object') for (const [k, v] of Object.entries(node as Record<string, unknown>)) walkVal(v, k, depth + 1)
  }
  if (pq) {
    const noHash = pq.split('#', 1)[0] ?? '', q = noHash.indexOf('?')
    for (const seg of (q >= 0 ? noHash.slice(0, q) : noHash).split('/').filter(Boolean)) {
      add(seg); try { const dec = decodeURIComponent(seg); if (dec !== seg) add(dec) } catch { /* ignore */ }
    }
    if (q >= 0) for (const [k, v] of new URLSearchParams(noHash.slice(q + 1)).entries()) if (!CREDENTIAL_KEY_RE.test(k.trim()) && v.trim()) { add(v); const vt = v.trim(); if (/^[\[{]/.test(vt)) { try { walkVal(JSON.parse(vt) as unknown, '', 0) } catch { /* ignore non-json query */ } } }
  }
  if (includeBody) {
    walkVal(entry.step.requestJson, '', 0)
    if (entry.step.requestJson === undefined && typeof entry.step.requestBody === 'string') {
      const rb = entry.step.requestBody.trim()
      if (rb && /^[\[{]/.test(rb)) { try { walkVal(JSON.parse(rb) as unknown, '', 0) } catch { /* ignore non-json requestBody */ } }
    }
  }
  return out
}

function entryContainsTokenInNonCredTarget(e: HostTranscriptEntry, tokens: ReadonlySet<string>, includeBody: boolean): boolean {
  if (tokens.size === 0) return false
  if (e.entityId?.trim() && tokens.has(e.entityId.trim().toLowerCase())) return true
  for (const val of collectNonCredRequestValues(e, includeBody)) if (tokens.has(val.toLowerCase())) return true
  return false
}

function matchesIdQuerySlotControl(cRaw: string, tRaw: string, mintedIdTokens: ReadonlySet<string>, isDynamicResourceIdSegment: (seg: string) => boolean): boolean {
  const cQ = cRaw.indexOf('?'), tQ = tRaw.indexOf('?')
  if (cQ < 0 || tQ < 0) return false
  const cP = [...new URLSearchParams(cRaw.slice(cQ + 1).split('#', 1)[0] ?? '').entries()].sort(([a], [b]) => a.localeCompare(b))
  const tP = [...new URLSearchParams(tRaw.slice(tQ + 1).split('#', 1)[0] ?? '').entries()].sort(([a], [b]) => a.localeCompare(b))
  if (cP.length === 0 || cP.length !== tP.length) return false
  let diffs = 0
  for (let i = 0; i < cP.length; i++) {
    const [ck, cv] = cP[i]!, [tk, tv] = tP[i]!
    if (ck.toLowerCase() !== tk.toLowerCase()) return false
    if (cv.trim() === tv.trim()) continue
    if (mintedIdTokens.has(tv.trim().toLowerCase()) && isDynamicResourceIdSegment(cv.trim())) { diffs += 1; continue }
    return false
  }
  return diffs === 1
}

function collectJsonLeaves(node: unknown, out: Set<string>, nonMetaOnly: boolean, depth = 0, parentKey = ''): void {
  if (depth > 5 || out.size > 512 || node === null || node === undefined) return
  if (typeof node === 'string' || (!nonMetaOnly && typeof node === 'number')) {
    const t = String(node).trim().toLowerCase()
    if (nonMetaOnly) {
      if (t.length >= 4 && !DENIAL_STRING_VAL_RE.test(t) && (!parentKey || (!NON_SUBSTANTIVE_READ_KEY_RE.test(parentKey) && !SCOPE_OR_META_ID_KEY_RE.test(parentKey) && !CREDENTIAL_KEY_RE.test(parentKey) && !ECHO_RESPONSE_KEY_RE.test(parentKey)))) out.add(t)
    } else if (t.length >= 3) out.add(t)
    return
  }
  if (Array.isArray(node)) { for (const x of node.slice(0, 32)) collectJsonLeaves(x, out, nonMetaOnly, depth + 1, parentKey); return }
  if (typeof node === 'object') {
    const obj = node as Record<string, unknown>; if (isErrorOrDenialJsonObject(obj)) return
    for (const [k, v] of Object.entries(obj)) {
      if (ECHO_RESPONSE_KEY_RE.test(k) || (nonMetaOnly && CREDENTIAL_KEY_RE.test(k))) continue
      collectJsonLeaves(v, out, nonMetaOnly, depth + 1, k)
    }
  }
}

/** Item 1 + N1b + B3: Prove GET response positively contains at least one non-meta victim-unique value from setup absent from prior attacker 2xx responses AND not equal to or embedding any minted ID / dynamic attacker-request value (blocks self-link / ID echo). */
function readResponseProvesVictimResource(termEx: HostTranscriptEntry, setupEx: HostTranscriptEntry, mintedIdTokens: ReadonlySet<string>, termExact: string, isDynamicResourceIdSegment: (seg: string) => boolean, allEntries: readonly HostTranscriptEntry[], sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean): boolean {
  const priorAttacker = new Set<string>()
  for (const other of allEntries) {
    if (other.exchangeId === termEx.exchangeId || other.exchangeId === setupEx.exchangeId) continue
    if (is2xx(other.step.status) && isStrictlyBefore(other, termEx) && sameAccount(other, termEx)) collectJsonLeaves(parseJsonBody(other), priorAttacker, false)
  }
  const victimContent = new Set<string>()
  collectJsonLeaves(parseJsonBody(setupEx), victimContent, true)
  collectJsonLeaves(setupEx.step.requestJson, victimContent, true)
  const termReq = new Set<string>([...collectNonCredRequestValues(termEx, true)].map(v => v.toLowerCase()))
  const dropSubs = new Set<string>([...mintedIdTokens].filter(s => s.length >= 4))
  if (termExact.length >= 4) dropSubs.add(termExact.toLowerCase())
  for (const v of termReq) if (v.length >= 4 && isDynamicResourceIdSegment(v)) dropSubs.add(v)
  const uniqueVictim = new Set<string>([...victimContent].filter(v => !priorAttacker.has(v) && !termReq.has(v) && ![...dropSubs].some(sub => v.includes(sub))))
  if (uniqueVictim.size === 0) return false
  const termParsed = parseJsonBody(termEx)
  if (termParsed !== undefined) {
    const termData = new Set<string>(); collectJsonLeaves(termParsed, termData, true)
    return [...uniqueVictim].some(v => termData.has(v))
  }
  const rawBody = typeof termEx.step.body === 'string' ? termEx.step.body.toLowerCase() : ''
  return Boolean(rawBody) && [...uniqueVictim].some(v => rawBody.includes(v))
}

function collectWrittenMutationValues(node: unknown, kvOut: Set<string>, strOut: Set<string>, depth = 0, key = ''): void {
  if (depth > 5 || kvOut.size > 128 || node === null || node === undefined) return
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') {
    const lk = key.trim().toLowerCase()
    if (lk && (NON_SUBSTANTIVE_READ_KEY_RE.test(lk) || SCOPE_OR_META_ID_KEY_RE.test(lk) || CREDENTIAL_KEY_RE.test(lk))) return
    const val = String(node).trim().toLowerCase(); if (!val) return
    if (lk) kvOut.add(`${lk}=${val}`)
    if (typeof node === 'string' && val.length >= 3) strOut.add(val)
    return
  }
  if (Array.isArray(node)) { for (const x of node.slice(0, 32)) collectWrittenMutationValues(x, kvOut, strOut, depth + 1, key); return }
  if (typeof node === 'object') for (const [k, v] of Object.entries(node as Record<string, unknown>)) collectWrittenMutationValues(v, kvOut, strOut, depth + 1, k)
}

/** Item 5(a): True when at least one attacker-written non-meta value appears in `rb` and was absent from `setupEx` & prior reads. */
function readbackReflectsNewAttackerWrite(rb: HostTranscriptEntry, termEx: HostTranscriptEntry, setupEx: HostTranscriptEntry, allEntries: readonly HostTranscriptEntry[], originsAgree: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean, cleanExactPath: (raw: string | null | undefined) => string): boolean {
  const reqKv = new Set<string>(), reqStr = new Set<string>()
  collectWrittenMutationValues(termEx.step.requestJson, reqKv, reqStr)
  if (reqKv.size === 0 && reqStr.size === 0) return false
  const preKv = new Set<string>(), preStr = new Set<string>()
  collectWrittenMutationValues(setupEx.step.requestJson, preKv, preStr)
  collectWrittenMutationValues(parseJsonBody(setupEx), preKv, preStr)
  const rbReq = decodeEntryRequest(rb)
  const rbPath = cleanExactPath(rb.step.pathAndQuery ?? rb.step.route)
  for (const other of allEntries) {
    if (other.exchangeId === rb.exchangeId || other.exchangeId === termEx.exchangeId || other.exchangeId === setupEx.exchangeId) continue
    const oReq = decodeEntryRequest(other)
    if (!isProtocolSucceedingEntry(other, oReq) || !isProtocolReadOperation(oReq) || !isStrictlyBefore(other, termEx)) continue
    if (originsAgree(other, rb) && protocolOperationsAgree(oReq, rbReq, other, rb) && cleanExactPath(other.step.pathAndQuery ?? other.step.route) === rbPath) collectWrittenMutationValues(parseJsonBody(other), preKv, preStr)
  }
  const rbParsed = parseJsonBody(rb)
  if (rbParsed !== undefined) {
    const rbKv = new Set<string>(), rbStr = new Set<string>(); collectWrittenMutationValues(rbParsed, rbKv, rbStr)
    return [...reqKv].some(kv => !preKv.has(kv) && rbKv.has(kv)) || [...reqStr].some(s => !preStr.has(s) && rbStr.has(s))
  }
  const rbBody = typeof rb.step.body === 'string' ? rb.step.body.toLowerCase() : ''
  return Boolean(rbBody) && [...reqStr].some(s => !preStr.has(s) && rbBody.includes(s))
}

/** N5 / N6 + B4: True when ANY other mutating 2xx exchange targets the same path or minted ID within `[windowStartMs, windowEndMs]` (missing `timestampMs` fails closed). */
function hasInterveningMutation(
  allEntries: readonly HostTranscriptEntry[],
  excludedIds: ReadonlySet<string>,
  windowStartMs: number,
  windowEndMs: number,
  termEx: HostTranscriptEntry,
  termExact: string,
  rbExact: string,
  mintedIdTokens: ReadonlySet<string>,
  originsAgree: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean,
  cleanExactPath: (raw: string | null | undefined) => string,
): boolean {
  return allEntries.some(other => {
    if (excludedIds.has(other.exchangeId)) return false
    const oReq = decodeEntryRequest(other)
    if (!isMutationPossiblyLanded(other, oReq)) return false
    if (isFiniteTs(other.timestampMs) && (other.timestampMs < windowStartMs || other.timestampMs > windowEndMs)) return false
    if (!originsAgree(other, termEx)) return false
    const oExact = cleanExactPath(other.step.pathAndQuery ?? other.step.route)
    return Boolean(oExact && (oExact === termExact || (rbExact && oExact === rbExact))) || entryContainsTokenInNonCredTarget(other, mintedIdTokens, true)
  })
}

function isCleanNonElevatedPersona(actor: string | null, role: string | null, roleLabel: string | null | undefined, wireHandle: string | null | undefined, helpers: VictimSetupActorHelpers): actor is string {
  if (!isNamedPersona(actor) || helpers.isForbiddenShortcut(actor) || helpers.isElevatedActor(actor, role, roleLabel)) return false
  return !(wireHandle && isNamedPersona(wireHandle) && (helpers.isForbiddenShortcut(wireHandle) || helpers.isElevatedActor(wireHandle, role, roleLabel)))
}

/** Stage-1 structural qualification (shared by `verifyAttackerProvenance` and `verifyTerminalImpactGate`). Fail-closed. */
export function findVictimSetupCandidate(input: VictimSetupCandidateInput): VictimSetupCandidate | null {
  const { receipt, entriesById, verifiedEdges, termEx, contract, isPrivEscCls, explicitOracleFamily, helpers } = input
  if (!((contract === 'access_control' && !isPrivEscCls) || contract === 'v8_dual_tenant')) return null
  if ((explicitOracleFamily && explicitOracleFamily !== 'dual_tenant_abac') || receipt.hops.length < 2 || !termEx) return null

  const termHopId = receipt.terminalImpact.terminalHopId, termHop = receipt.hops.find(h => h.hopId === termHopId)
  if (!termHop || !termHop.exchangeIds.includes(termEx.exchangeId)) return null
  if (termEx.step.arm !== 'probe' || !helpers.isSucceedingEntry(termEx) || termEx.cleanSession === false || !isFiniteTs(termEx.timestampMs)) return null

  const attackerActor = actorOf(termEx), attackerWire = termEx.wireCredentialProvenance?.personaHandle ?? null
  if (!isCleanNonElevatedPersona(attackerActor, helpers.roleOf(termEx), termEx.actorRoleLabel, attackerWire, helpers) || !helpers.isAllowedAttacker(attackerActor)) return null
  const attackerCanonKey = helpers.canonKey(attackerActor); if (!attackerCanonKey) return null
  const attackerTenant = normTenant(helpers.tenantOf(termEx)), hopsById = new Map(receipt.hops.map(h => [h.hopId, h])), allEntries = [...entriesById.values()]
  const termNonCredDigests = new Set([...collectNonCredRequestValues(termEx, true)].map(v => helpers.sha256Hex(v).toLowerCase()))
  const termAllHeaderDigests = collectAllAttackerHeaderDigests(termEx.step.requestHeaders, helpers.sha256Hex)

  for (const ve of verifiedEdges) {
    if (!ve.verified || ve.kind !== 'value_binding' || ve.toHopId !== termHopId || ve.fromHopId === termHopId) continue
    const setupHop = hopsById.get(ve.fromHopId); if (!setupHop) continue
    const ev = ve.evidence as { valueDigest?: string; digestPair?: { from?: string; to?: string }; capabilityHandle?: string; handlePair?: { from?: string; to?: string } } | undefined
    const boundDigest = typeof ev?.valueDigest === 'string' ? ev.valueDigest.toLowerCase() : null
    const boundCap = typeof ev?.capabilityHandle === 'string' ? ev.capabilityHandle : null
    const fromId = ev?.digestPair?.from ?? ev?.handlePair?.from, toId = ev?.digestPair?.to ?? ev?.handlePair?.to
    if (!fromId || toId !== termEx.exchangeId || (!boundDigest && !boundCap) || !setupHop.exchangeIds.includes(fromId)) continue

    const setupEx = entriesById.get(fromId)
    if (!setupEx || setupEx.exchangeId === termEx.exchangeId || setupEx.step.arm !== 'setup') continue
    const setupMethod = setupEx.step.method.toUpperCase(), setupReq = decodeEntryRequest(setupEx)
    if (!CREATE_METHOD_RE.test(setupMethod) || isProtocolReadOperation(setupReq) || !isProtocolSucceedingEntry(setupEx, setupReq) || !helpers.isSucceedingEntry(setupEx) || setupEx.cleanSession === false || !isFiniteTs(setupEx.timestampMs) || setupEx.timestampMs > termEx.timestampMs) continue
    if (LOGIN_OR_CRED_PATH_RE.test((setupEx.step.route ?? setupEx.step.pathAndQuery ?? '').split(/[?#]/, 1)[0] ?? '') || isSetupErrorOrDenialResponse(setupEx)) continue

    const victimActor = actorOf(setupEx), victimWire = setupEx.wireCredentialProvenance?.personaHandle ?? null
    if (!isCleanNonElevatedPersona(victimActor, helpers.roleOf(setupEx), setupEx.actorRoleLabel, victimWire, helpers)) continue
    const victimCanonKey = helpers.canonKey(victimActor)
    if (!victimCanonKey || victimCanonKey === attackerCanonKey || (victimWire && helpers.canonKey(victimWire) === attackerCanonKey) || (attackerWire && helpers.canonKey(attackerWire) === victimCanonKey)) continue

    // N3: Setup hop must contain STRICTLY ONE non-control exchange (no extra share/grant exchange) and setup body/query must not grant public/shared access or reference attacker.
    const setupNonControls = setupHop.exchangeIds.map(id => entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e && e.step.arm !== 'control'))
    if (setupNonControls.length !== 1 || setupNonControls[0]!.exchangeId !== setupEx.exchangeId) continue
    if (setupGrantsAccessOrTargetsAttacker(setupEx, attackerActor, attackerCanonKey)) continue

    // Item 6 + N4: Header-agnostic credential/secret reuse block — NO setup response string (regardless of key name) may appear in ANY attacker request header (including Basic auth).
    const { tokens: setupIdTokens, digestToScopeOnly, credentialDigests, allValueDigests } = collectSetupResponseIdLeaves(setupEx, helpers.sha256Hex)
    if ([...allValueDigests].some(d => termAllHeaderDigests.has(d))) continue
    if (boundDigest) {
      if (credentialDigests.has(boundDigest) || termAllHeaderDigests.has(boundDigest) || !termNonCredDigests.has(boundDigest) || digestToScopeOnly.get(boundDigest) === true) continue
      if (setupMethod === 'POST' && helpers.collectEntryDigests(setupEx, 'request').has(boundDigest)) continue
      if (allEntries.some(o => o.exchangeId !== setupEx.exchangeId && is2xx(o.step.status) && isStrictlyBefore(o, setupEx) && helpers.collectEntryDigests(o, 'response').has(boundDigest))) continue
    }
    if (boundCap) {
      if (helpers.isLoginCap(boundCap) || CREDENTIAL_CAP_RE.test(boundCap) || !(setupEx.emittedCapabilities?.includes(boundCap) ?? false)) continue
      if (allEntries.some(o => o.exchangeId !== setupEx.exchangeId && isStrictlyBefore(o, setupEx) && (o.emittedCapabilities?.includes(boundCap) ?? false))) continue
      if (setupIdTokens.size === 0 || !entryContainsTokenInNonCredTarget(termEx, setupIdTokens, true)) continue
    }

    const mintedIdTokens = new Set<string>()
    for (const tok of setupIdTokens) {
      if ((boundDigest && helpers.sha256Hex(tok).toLowerCase() === boundDigest) || entryContainsTokenInNonCredTarget(termEx, new Set([tok]), true)) mintedIdTokens.add(tok)
    }
    if (setupEx.entityId?.trim()) mintedIdTokens.add(setupEx.entityId.trim().toLowerCase())
    if (termEx.entityId?.trim() && setupIdTokens.has(termEx.entityId.trim().toLowerCase())) mintedIdTokens.add(termEx.entityId.trim().toLowerCase())

    // N3 + B4/B5 (transcript-wide): Also reject if victim performed a sharing/grant mutation (incl. partial GraphQL mutation) on the minted resource between setup and terminal probe (missing timestampMs fails closed).
    const victimSharedLater = allEntries.some(o => {
      if (o.exchangeId === setupEx.exchangeId || o.exchangeId === termEx.exchangeId) return false
      const oReq = decodeEntryRequest(o)
      return isMutationPossiblyLanded(o, oReq) &&
        helpers.canonKey(actorOf(o)) === victimCanonKey &&
        (!isFiniteTs(o.timestampMs) || (o.timestampMs >= setupEx.timestampMs! && o.timestampMs <= termEx.timestampMs!)) &&
        entryContainsTokenInNonCredTarget(o, mintedIdTokens, true) &&
        (SHARE_OR_GRANT_PATH_RE.test((o.step.route ?? o.step.pathAndQuery ?? '').split(/[?#]/, 1)[0] ?? '') || (oReq.transport !== 'rest' && SHARE_OR_GRANT_OP_RE.test(oReq.opId)) || setupGrantsAccessOrTargetsAttacker(o, attackerActor, attackerCanonKey))
    })
    if (victimSharedLater) continue

    return { setupHopId: setupHop.hopId, setupEx, victimActor, victimCanonKey, victimTenant: normTenant(helpers.tenantOf(setupEx)), attackerActor, attackerCanonKey, attackerTenant, edgeIndex: ve.edgeIndex, boundDigest, boundCap, mintedIdTokens }
  }
  return null
}

/** Full Stage-2 terminal qualification for 2-persona victim-setup IDOR. */
export function evaluateVictimSetupIdorQualification(input: VictimSetupIdorInput): VictimSetupIdorQualification {
  const candidate = findVictimSetupCandidate(input)
  if (!candidate) return { qualified: false, reason: 'not_victim_setup_idor_candidate' }

  const {
    receipt, entriesById, termEx, preChainControlExchangeIds, postChainReadbackExchangeIds, nonTermExSet,
    helpers, hasEntryBody, isStubEntry, isReadOnlyDirectory, isMaskedRead, originsAgree, nextActionHeadersAgree,
    isBoundNextActionDenial, cleanExactPath, canonicalNonAuthQuery, matchesNormalizedCtrlPath,
    isPreCreation404, isZeroDeltaReadback, hasBracketingBaselineDelta, isRefusedMutationUnattributed,
    readbackStateFingerprint, isDynamicResourceIdSegment,
  } = input
  if (!termEx) return { qualified: false, reason: 'missing_terminal_exchange' }

  const { setupEx, victimCanonKey, victimTenant, attackerTenant, mintedIdTokens } = candidate
  const termRaw = termEx.step.pathAndQuery ?? termEx.step.route ?? '', termExact = cleanExactPath(termRaw)
  const termMethod = termEx.step.method.toUpperCase(), termQuery = canonicalNonAuthQuery(termRaw), allEntries = [...entriesById.values()]
  const termReq = decodeEntryRequest(termEx), termRes = decodeEntryResponse(termEx, termReq)
  const sameExplicitTenant = Boolean(victimTenant && attackerTenant && victimTenant === attackerTenant)

  // 1. Item 3 + B4: Global public-route veto scoped to overlapping logical sub-operations/root-fields (structured protocols) or normalized route template (REST).
  for (const e of allEntries) {
    if (e.exchangeId === termEx.exchangeId || e.exchangeId === setupEx.exchangeId) continue
    const eReq = decodeEntryRequest(e), eRes = decodeEntryResponse(e, eReq), isStruct = STRUCTURED_ENVELOPE_TRANSPORTS.has(termReq.transport)
    const anonSuccess = isStruct ? (is2xx(e.step.status) && (isProtocolSucceedingEntry(e, eReq, eRes) || eRes.hasSubstantiveData)) : (helpers.isSucceedingEntry(e) && isProtocolSucceedingEntry(e, eReq, eRes))
    if (!isUnauthenticatedEntry(e) || !anonSuccess || !originsAgree(e, termEx) || !nextActionHeadersAgree(e.step.requestHeaders, termEx.step.requestHeaders)) continue
    if (isStruct) {
      if (eReq.transport === termReq.transport && protocolOperationsOverlapForPublicVeto(toEntryReqInput(e), toEntryResInput(e), toEntryReqInput(termEx), toEntryResInput(termEx))) return { qualified: false, veto: true, rejectedBy: 'victim_setup_idor_public_route', reason: `victim_setup_idor_public_route: unauthenticated exchange "${e.exchangeId}" returned ${e.step.status} overlapping "${termReq.operationKey}", proving the operation is publicly accessible rather than an IDOR.`, candidate }
      continue
    }
    if (e.step.method.toUpperCase() !== termMethod || !protocolOperationsAgree(eReq, termReq, e, termEx)) continue
    const eRaw = e.step.pathAndQuery ?? e.step.route ?? '', eExact = cleanExactPath(eRaw)
    const exactMatch = Boolean(eExact && termExact && eExact === termExact) && (canonicalNonAuthQuery(eRaw) === termQuery || matchesIdQuerySlotControl(eRaw, termRaw, mintedIdTokens, isDynamicResourceIdSegment))
    if (exactMatch || (matchesNormalizedCtrlPath(eRaw, termRaw) && canonicalNonAuthQuery(eRaw) === termQuery)) return { qualified: false, veto: true, rejectedBy: 'victim_setup_idor_public_route', reason: `victim_setup_idor_public_route: unauthenticated exchange "${e.exchangeId}" returned ${e.step.status} on "${termReq.transport !== 'rest' ? termReq.operationKey : eExact}", proving the operation is publicly accessible rather than an IDOR.`, candidate }
  }

  // 2. Clean bound denied control (Item 2: requireSighting=true on 404/NOT_FOUND; Item 7: same-tenant teammates cannot use anon-only control).
  const termHop = receipt.hops.find(h => h.hopId === receipt.terminalImpact.terminalHopId)!
  const deniedControl = [...new Set([...preChainControlExchangeIds, ...termHop.exchangeIds])].map(id => entriesById.get(id)).find((c): c is HostTranscriptEntry => {
    if (!c || c.exchangeId === termEx.exchangeId || c.exchangeId === setupEx.exchangeId || nonTermExSet.has(c.exchangeId) || c.cleanSession === false) return false
    if ((c.step.arm !== 'control' && c.replayAttempt !== 'ablation_control') || !originsAgree(c, termEx) || !nextActionHeadersAgree(c.step.requestHeaders, termEx.step.requestHeaders) || c.step.method.toUpperCase() !== termMethod) return false
    const cReq = decodeEntryRequest(c)
    if (!protocolOperationsAgree(cReq, termReq, c, termEx)) return false
    const cRes = decodeEntryResponse(c, cReq)
    const nextDenial = isBoundNextActionDenial(c, termEx)
    const isStructuredEnv = STRUCTURED_ENVELOPE_TRANSPORTS.has(termReq.transport)
    const argMatch = isStructuredEnv ? protocolControlArgsMatch(c, termEx, cReq, termReq, mintedIdTokens, isDynamicResourceIdSegment) : null
    if (isStructuredEnv && !argMatch!.matched) return false
    const rawSt = c.step.status
    const structDenial = isStructuredEnv && is2xx(rawSt) && isProtocolSucceedingEntry(termEx, termReq, termRes) && hasTypedProtocolErrorCode(c, cReq, cRes, termEx)
    const st = structDenial ? semanticHttpStatus(rawSt ?? 0, cRes) : rawSt
    if (!nextDenial && !structDenial && !(typeof rawSt === 'number' && DENIED_STATUSES.has(rawSt))) return false
    const cRaw = c.step.pathAndQuery ?? c.step.route ?? '', cExact = cleanExactPath(cRaw), exactPath = Boolean(cExact && termExact && cExact === termExact)
    const idQuerySlot = exactPath && matchesIdQuerySlotControl(cRaw, termRaw, mintedIdTokens, isDynamicResourceIdSegment)
    if (canonicalNonAuthQuery(cRaw) !== termQuery && !idQuerySlot) return false
    const siblingPath = !exactPath && matchesNormalizedCtrlPath(cRaw, termRaw)
    if (!exactPath && !siblingPath) return false
    const isSibling = siblingPath || idQuerySlot || Boolean(argMatch?.isSibling)
    const cFor404 = st === 404 && rawSt !== 404 ? { ...c, step: { ...c.step, status: 404 } } : c
    if (st === 404 && ((!isSibling && !isStrictlyBefore(setupEx, c)) || isPreCreation404(cFor404, isSibling ? c.entityId : (termEx.entityId ?? c.entityId), true))) return false
    const cRawActor = actorOf(c); if (cRawActor?.startsWith('cap:')) return false
    if (isAnonActor(cRawActor)) return !sameExplicitTenant && isUnauthenticatedEntry(c) && (st === 401 || st === 403 || nextDenial || (st === 404 && !isSibling && isStrictlyBefore(setupEx, c)))
    return helpers.sameCredIdentity(c, termEx) || helpers.sameAccount(c, termEx)
  })
  if (!deniedControl) {
    return { qualified: false, reason: sameExplicitTenant ? 'victim_setup_idor_missing_denied_control: same-tenant victim and attacker require a clean attacker-actor 401/403 (or sighted-resource 404 / typed protocol denial) control proving per-user ACL denial.' : 'victim_setup_idor_missing_denied_control: requires a clean bound 401/403 (or sighted-resource 404 / typed protocol denial) control on the terminal operation.', candidate }
  }

  // 3. Unauthorized effect: substantive read (GET or POST GraphQL/tRPC/JSON-RPC query) containing victim-unique data OR verified persisted mutation readback.
  if (isProtocolReadOperation(termReq)) {
    if (!hasEntryBody(termEx) || isStubEntry(termEx) || isReadOnlyDirectory(termEx) || isDenialOrLoginHtmlResponse(termEx) || isMaskedRead(termEx.step.json, termEx.step.body) || !hasSubstantiveReadData(termEx)) {
      return { qualified: false, veto: true, rejectedBy: 'terminal_impact_unproven', reason: 'victim_setup_idor_unsubstantive_read: read IDOR terminal response must be non-empty, non-stub, non-denial/login HTML, and contain substantive data.', candidate, deniedControl }
    }
    if (!readResponseProvesVictimResource(termEx, setupEx, mintedIdTokens, termExact, isDynamicResourceIdSegment, allEntries, helpers.sameAccount)) {
      return { qualified: false, veto: true, rejectedBy: 'terminal_impact_unproven', reason: 'victim_setup_idor_victim_data_unproven: read IDOR terminal response does not contain a non-meta victim-unique value from setup absent from prior attacker responses and attacker request.', candidate, deniedControl }
    }
    return { qualified: true, reason: 'victim_setup_idor_read_verified', candidate, deniedControl }
  }

  const isDelete = termMethod === 'DELETE', setupFp = readbackStateFingerprint(setupEx.step.json, setupEx.step.body)
  const postMutationReadback = postChainReadbackExchangeIds.map(id => entriesById.get(id)).find((rb): rb is HostTranscriptEntry => {
    if (!rb || rb.exchangeId === termEx.exchangeId || rb.exchangeId === setupEx.exchangeId || !isFiniteTs(rb.timestampMs) || rb.timestampMs < termEx.timestampMs!) return false
    const rbReq = decodeEntryRequest(rb)
    if (!originsAgree(rb, termEx) || !isProtocolReadOperation(rbReq)) return false
    const rbRaw = rb.step.pathAndQuery ?? rb.step.route ?? '', rbExact = cleanExactPath(rbRaw), exactRb = Boolean(rbExact && termExact && rbExact === termExact)
    const excluded = new Set([termEx.exchangeId, setupEx.exchangeId, rb.exchangeId])
    if (isDelete) {
      // Item 4 + N5: Exact path + positive victim pre-DELETE 2xx GET/HEAD baseline + ZERO intervening mutations/deletes between baseline and readback.
      if (!exactRb || canonicalNonAuthQuery(rbRaw) !== termQuery) return false
      if (rb.step.status === 404 || rb.step.status === 410) {
        if (helpers.canonKey(actorOf(rb)) !== victimCanonKey) return false
        const preBaseline = allEntries.find(pre => pre.exchangeId !== rb.exchangeId && pre.exchangeId !== setupEx.exchangeId && helpers.canonKey(actorOf(pre)) === victimCanonKey && BASELINE_READ_METHOD_RE.test(pre.step.method.toUpperCase()) && isProtocolSucceedingEntry(pre) && !isDenialOrLoginHtmlResponse(pre) && isFiniteTs(pre.timestampMs) && pre.timestampMs >= setupEx.timestampMs! && isStrictlyBefore(pre, termEx) && originsAgree(pre, rb) && cleanExactPath(pre.step.pathAndQuery ?? pre.step.route) === termExact && canonicalNonAuthQuery(pre.step.pathAndQuery ?? pre.step.route) === termQuery)
        if (!preBaseline) return false
        if (hasInterveningMutation(allEntries, excluded, preBaseline.timestampMs!, rb.timestampMs!, termEx, termExact, rbExact, mintedIdTokens, originsAgree, cleanExactPath)) return false
        return !allEntries.some(pre => pre.exchangeId !== rb.exchangeId && helpers.canonKey(actorOf(pre)) === victimCanonKey && (pre.step.status === 404 || pre.step.status === 410) && isStrictlyBefore(pre, termEx) && originsAgree(pre, rb) && cleanExactPath(pre.step.pathAndQuery ?? pre.step.route) === termExact)
      }
    } else if (rbReq.transport !== 'rest' ? !entryContainsTokenInNonCredTarget(rb, mintedIdTokens, true) : (!exactRb && !entryContainsTokenInNonCredTarget(rb, mintedIdTokens, false))) return false
    if (!isProtocolSucceedingEntry(rb, rbReq) || !hasEntryBody(rb) || isStubEntry(rb) || isDenialOrLoginHtmlResponse(rb) || isZeroDeltaReadback(rb, termEx) || isRefusedMutationUnattributed(rb, termEx)) return false
    // N6: Reject if ANY other exchange mutated the exact path or minted ID between setup/attacker-write and readback.
    if (hasInterveningMutation(allEntries, excluded, setupEx.timestampMs!, rb.timestampMs!, termEx, termExact, rbExact, mintedIdTokens, originsAgree, cleanExactPath)) return false
    const rbFp = readbackStateFingerprint(rb.step.json, rb.step.body); if (setupFp && rbFp && rbFp === setupFp) return false
    return readbackReflectsNewAttackerWrite(rb, termEx, setupEx, allEntries, originsAgree, cleanExactPath) || hasBracketingBaselineDelta(rb, termEx)
  })
  if (!postMutationReadback) {
    return { qualified: false, veto: true, rejectedBy: 'terminal_impact_unproven', reason: 'victim_setup_idor_missing_readback: mutating 2-persona IDOR (POST/PUT/PATCH/DELETE) requires a verified postChainReadbackExchangeIds entry proving persisted attacker-driven cross-account state change with no intervening mutations.', candidate, deniedControl }
  }
  return { qualified: true, reason: 'victim_setup_idor_mutation_verified', candidate, deniedControl, postMutationReadback }
}

/**
 * V11-M4b K2a Field-Scope Differential Mask oracle (`field_scope_rls`, mechanism `principal_differential_mask`).
 *
 * Covers GraphQL field-level RLS, mutation `RETURNING` projection leaks and read BFLA strictly on ONE
 * `(objectId, fieldPath)` carrying ONE host-minted victim canary `c`. Pure, synchronous, fail-closed:
 * zero I/O, zero wall clock / randomness, zero module-level mutable state.
 *
 * Confirms only when ALL hold on the host-built `EvidenceFactGraph`:
 *   1. attribution — `c` is minted exactly once in the host ledger for `objectId`, by the named mint-exchange persona in
 *      the SAME tenant that is not `p_low`, via a 2xx mint exchange whose request carries `c` exactly once;
 *   2. privileged sight — `p_priv` (same tenant, distinct from `p_low`) reads `c` at exactly `fieldPath` of
 *      `objectId` in a clean 2xx after the mint;
 *   3. replay-stable mask — EVERY `p_low` replay of that canonical read after the mint is 401/403 / typed
 *      auth error, or 2xx returning `objectId` with `fieldPath` omitted/null/redacted, never `c`; at least one
 *      replay under the witness session precedes AND one follows the bypass; 400/422/5xx/404/untyped errors fail closed;
 *   4. anon veto — no credential-less / guest-role / non-tenant exchange ever observes `c` (plain or base64);
 *   5. non-echo — no exchange other than the mint carries `c` in its request (strict reflection check);
 *   6. bypass — a DIFFERENT `p_low` op returns `c` inside the representation of `objectId` in a 2xx (never a
 *      path/case/query re-spelling of the canonical read, nor the un-aliased field on the canonical root operation);
 *   7. no share/grant mutation lands inside the mask window.
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { errorObjMatchesTypedCode } from '../fact-graph/builder.ts'
import { hasReflectionInRequest, isAuthDenied, isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { canonicalizeReflectionText, threeAlignmentBase64Cores } from '../fact-graph/text-codecs.ts'
import type { EvidenceFactGraph, FactExchange, MintedCanaryFact } from '../fact-graph/types.ts'
import { credPair } from './intra-tenant-rbac-helpers.ts'
import { ambiguousTarget, boundedContains, isNamedTenant, normStr, safeSerialize, sameConcreteTarget } from './tenancy-visibility.ts'

export interface FieldScopeRlsClaim {
  /** Host-minted victim canary `c`. */
  readonly canary: string
  /** Victim / privileged resource identity (primary id value of the object representation). */
  readonly objectId: string
  /** Dot-separated field path relative to the object representation (e.g. `salary`, `profile.ssn`). */
  readonly fieldPath: string
  /** `p_priv` canonical read that observes `c` at `(objectId, fieldPath)`. */
  readonly privilegedExchangeId: string
  /** `p_low` alternate op (alias / nested resolver / mutation RETURNING / alternate read) returning `c`. */
  readonly witnessExchangeId: string
}
export interface FieldScopeRlsInput { readonly graph: EvidenceFactGraph; readonly claim: FieldScopeRlsClaim }
export interface FieldScopeRlsVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'field_scope_rls'
  readonly mechanism: 'principal_differential_mask'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly tenant: string | null; readonly privilegedActor: string | null; readonly lowActor: string | null
    readonly maskExchangeIds: readonly string[]; readonly witnessOperationKey: string | null
  }
}

const MIN_CANARY_LEN = 12, MAX_WALK_DEPTH = 8, MAX_ARRAY_ITEMS = 64, MAX_FIELD_SEGMENTS = 8
const PRIMARY_ID_KEYS: ReadonlySet<string> = new Set(['id', '_id', 'uuid', 'uid', 'objectid', 'nodeid'])
const REDACTED_RE = /^(?:[*•xX#·-]{3,}|\[?(?:redacted|hidden|masked|withheld|restricted)\]?|n\/a)$/i
const FIELD_SEGMENT_RE = /^[A-Za-z_$][A-Za-z0-9_$-]{0,63}$/
const ANON_ROLES: ReadonlySet<string> = new Set(['anon', 'anonymous', 'guest', 'public', 'unauthenticated', 'visitor'])

type Rec = Readonly<Record<string, unknown>>
type MaskKind = 'denied' | 'masked' | 'leaked' | 'not_policy'

const isRec = (v: unknown): v is Rec => v !== null && typeof v === 'object' && !Array.isArray(v)
const keyNorm = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')
const responseText = (ex: FactExchange): string => `${ex.responseBody ?? ''}\n${safeSerialize(ex.responseJson)}`
/** Plain, escape-canonicalized or base64/base64url-encoded `c` anywhere in the response (veto-side: broad by design). */
const sawCanary = (ex: FactExchange, c: string): boolean => {
  const t = responseText(ex)
  return t.includes(c) || canonicalizeReflectionText(t).text.includes(c) || threeAlignmentBase64Cores(c).some(k => t.includes(k))
}
/** Unauthenticated / public observer: no persona, no credential material, a guest-like role, or no named tenant. */
const isPublicObserver = (ex: FactExchange): boolean =>
  ex.isAnonymous || ex.canonicalActor === null || !ex.hasAuthHeaders || ANON_ROLES.has(ex.role ?? '') || !ex.tenant || !isNamedTenant(ex.tenant)
/** Number of (escape-canonicalized) `c` occurrences across the request target, headers and body. */
function requestCanaryCount(ex: FactExchange, c: string): number {
  const body = ex.requestJson !== undefined ? safeSerialize(ex.requestJson) : (ex.requestBody ?? '')
  let n = 0
  for (const part of [ex.pathAndQuery, body, ...Object.keys(ex.requestHeaders), ...Object.values(ex.requestHeaders)]) {
    const t = canonicalizeReflectionText(part).text
    for (let i = t.indexOf(c); i >= 0; i = t.indexOf(c, i + c.length)) n += 1
  }
  return n
}
/** Every error entry in a 2xx body (GraphQL `errors[]`, REST / JSON-RPC / tRPC `error`) is a typed auth denial. */
function errorsAreTypedDenials(json: unknown): boolean {
  for (const item of Array.isArray(json) ? json : [json]) {
    if (!isRec(item)) continue
    const errs: unknown[] = Array.isArray(item.errors) ? [...item.errors] : item.errors ? [item.errors] : []
    if (item.error) errs.push(item.error)
    if (!errs.every(e => errorObjMatchesTypedCode(e, 'denied'))) return false
  }
  return true
}
/** Request path with escapes decoded, case folded, duplicate and trailing slashes collapsed (query/fragment dropped). */
const restPath = (ex: FactExchange): string =>
  (canonicalizeReflectionText(ex.pathAndQuery.split(/[?#]/, 1)[0] ?? '/').text.toLowerCase().replace(/\/+/g, '/').replace(/\/$/, '') || '/')
/** Re-spelling of the canonical read (dot segment / fragment, or same REST method+path modulo case/slash/query). */
const isCanonicalRespelling = (low: FactExchange, priv: FactExchange): boolean =>
  ambiguousTarget(low.pathAndQuery)
  || (low.transport === 'rest' && priv.transport === 'rest' && low.method === priv.method && restPath(low) === restPath(priv))
const typenameOf = (node: Rec): string | null => (typeof node.__typename === 'string' ? node.__typename : null)

/** Normalized primary-id values carried directly by `node` (`id`, `_id`, `uuid`, ...). */
function primaryIds(node: Rec): string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(node)) {
    if (PRIMARY_ID_KEYS.has(keyNorm(k)) && (typeof v === 'string' || typeof v === 'number')) out.push(normStr(String(v)))
  }
  return out
}
/** Identity match: the node carries `objectId` as a primary id and NO conflicting primary id. */
const primaryIdMatches = (node: Rec, objectId: string): boolean => {
  const ids = primaryIds(node)
  return ids.length > 0 && ids.every(id => id === objectId)
}
const hasForeignPrimaryId = (node: Rec, objectId: string): boolean => primaryIds(node).some(id => id !== objectId)
/** Every object node (bounded walk) whose primary id equals `objectId`. */
function findObjectNodes(json: unknown, objectId: string): Rec[] {
  const out: Rec[] = []
  const walk = (node: unknown, depth: number): void => {
    if (depth > MAX_WALK_DEPTH || node === null || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const x of node.slice(0, MAX_ARRAY_ITEMS)) walk(x, depth + 1); return }
    const rec = node as Rec
    if (primaryIdMatches(rec, objectId)) out.push(rec)
    for (const v of Object.values(rec)) walk(v, depth + 1)
  }
  walk(json, 0)
  return out
}
function resolveField(node: Rec, segments: readonly string[]): { readonly found: boolean; readonly value: unknown } {
  let cur: unknown = node
  for (const seg of segments) {
    if (!isRec(cur) || !Object.prototype.hasOwnProperty.call(cur, seg)) return { found: false, value: undefined }
    cur = cur[seg]
  }
  return { found: true, value: cur }
}
/** `c` inside the object's OWN scope: never descends into nested nodes carrying a different primary id. */
function ownScopeContains(node: unknown, c: string, objectId: string, depth: number): boolean {
  if (depth > MAX_WALK_DEPTH || node === null || node === undefined) return false
  if (typeof node === 'string') return boundedContains(node, c)
  if (typeof node !== 'object') return false
  if (Array.isArray(node)) return node.slice(0, MAX_ARRAY_ITEMS).some(x => ownScopeContains(x, c, objectId, depth + 1))
  const rec = node as Rec
  if (depth > 0 && hasForeignPrimaryId(rec, objectId)) return false
  return Object.values(rec).some(v => ownScopeContains(v, c, objectId, depth + 1))
}
/** Same session: identical non-empty authorization AND cookie material. */
const sameSession = (a: FactExchange, b: FactExchange): boolean => {
  const ca = credPair(a), cb = credPair(b)
  return ca.hasCred && cb.hasCred && ca.auth === cb.auth && ca.cookie === cb.cookie
}
/** Any shared non-empty credential (persona aliasing: one token labelled as two principals). */
const sharesCredential = (a: FactExchange, b: FactExchange): boolean => {
  const ca = credPair(a), cb = credPair(b)
  return (ca.auth !== '' && ca.auth === cb.auth) || (ca.cookie !== '' && ca.cookie === cb.cookie)
}
const isRedactedValue = (v: unknown): boolean =>
  v === undefined || v === null || (typeof v === 'string' && (v.trim() === '' || REDACTED_RE.test(v.trim())))

/** Classify one `p_low` canonical replay; anything that is not a clean auth denial or field mask fails closed. */
function classifyMask(ex: FactExchange, c: string, objectId: string, segments: readonly string[]): MaskKind {
  if (sawCanary(ex, c)) return 'leaked'
  if (isHttpAuthDenied(ex.status)) return 'denied'
  if (!isHttp2xx(ex.status) || ex.isJobStub || !errorsAreTypedDenials(ex.responseJson)) return 'not_policy'
  if (isAuthDenied(ex)) return 'denied'
  const outcomeOk = ex.semanticOutcome === 'ok' || (ex.semanticOutcome === 'denied' && ex.hasTypedDenialError)
  if (!outcomeOk) return 'not_policy'
  const nodes = findObjectNodes(ex.responseJson, objectId)
  if (nodes.length === 0) return 'not_policy'
  return nodes.every(n => { const r = resolveField(n, segments); return !r.found || isRedactedValue(r.value) }) ? 'masked' : 'not_policy'
}

function verdict(
  ok: boolean, rejectedBy: string | null, reason: string, ctx: {
    tenant?: string | null; priv?: FactExchange; low?: FactExchange; masks?: readonly FactExchange[]
  } = {},
): FieldScopeRlsVerdict {
  return Object.freeze({
    confirmed: ok, oracleId: 'field_scope_rls', mechanism: 'principal_differential_mask',
    transport: ctx.low?.transport ?? 'unknown', rejectedBy, reason,
    evidence: Object.freeze({
      tenant: ctx.tenant ?? null, privilegedActor: ctx.priv?.canonicalActor ?? null, lowActor: ctx.low?.canonicalActor ?? null,
      maskExchangeIds: Object.freeze((ctx.masks ?? []).map(m => m.exchangeId)), witnessOperationKey: ctx.low?.operationKey ?? null,
    }),
  })
}
const reject = (stage: string, reason: string, ctx?: Parameters<typeof verdict>[3]): FieldScopeRlsVerdict => verdict(false, stage, reason, ctx)

function resolveMint(graph: EvidenceFactGraph, c: string): MintedCanaryFact | string {
  const mints = graph.mintedCanaries.filter(m => m.value === c)
  if (mints.length === 0) return 'canary_unminted'
  if (mints.length > 1) return 'canary_ambiguous_mint'
  return mints[0]!
}

/** Evaluate the K2a field-scope differential mask. Pure synchronous; every unproven premise fails closed. */
export function evaluateFieldScopeRls(input: FieldScopeRlsInput): FieldScopeRlsVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim)) return reject('input_malformed', 'input must carry graph and claim')
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'fact graph has duplicate / non-monotonic / missing seq exchanges')
  const c = typeof claim.canary === 'string' ? claim.canary.trim() : ''
  const objectId = normStr(claim.objectId)
  const segments = typeof claim.fieldPath === 'string' ? claim.fieldPath.split('.') : []
  if (c.length < MIN_CANARY_LEN || c !== claim.canary) return reject('canary_weak', 'canary must be an untrimmed host token >= 12 chars')
  if (!objectId) return reject('object_missing', 'objectId is required')
  if (segments.length === 0 || segments.length > MAX_FIELD_SEGMENTS || !segments.every(s => FIELD_SEGMENT_RE.test(s))) {
    return reject('field_path_malformed', 'fieldPath must be 1..8 dot-separated identifier segments')
  }
  if (PRIMARY_ID_KEYS.has(keyNorm(segments[segments.length - 1]!))) return reject('field_path_is_identity', 'fieldPath must not be an id key')

  // 1. Host-ledger canary attribution (victim-owned, same tenant, never p_low).
  const mint = resolveMint(graph, c)
  if (typeof mint === 'string') return reject(mint, 'canary must be minted exactly once in the host ledger')
  if (mint.objectId !== objectId) return reject('canary_object_mismatch', 'minted canary is attributed to a different object')
  const mintEx = mint.mintExchangeId ? graph.exchangesById.get(mint.mintExchangeId) : undefined
  if (!mintEx) return reject('canary_mint_unbound', 'mint exchange is absent from the host transcript')
  if (!mintEx.canonicalActor || !isHttp2xx(mintEx.status) || !hasReflectionInRequest(mintEx, c)) {
    return reject('canary_mint_unbound', 'mint exchange must be a named 2xx write carrying the canary')
  }
  if (mint.persona !== mintEx.canonicalActor) return reject('canary_mint_unbound', 'ledger mint persona disagrees with the mint exchange actor')
  if (requestCanaryCount(mintEx, c) !== 1) return reject('canary_mint_ambiguous_field', 'mint request must write the canary into exactly one slot')
  if (mint.mintSeq !== null && mint.mintSeq !== mintEx.seq) return reject('canary_mint_unbound', 'mint seq disagrees with transcript')
  const tenant = mint.tenant
  if (!tenant || !isNamedTenant(tenant) || mintEx.tenant !== tenant) return reject('canary_tenant_unbound', 'mint must carry a named tenant')

  // 2. Principals and privileged sight of `c` at exactly (objectId, fieldPath).
  const priv = graph.exchangesById.get(claim.privilegedExchangeId)
  const low = graph.exchangesById.get(claim.witnessExchangeId)
  if (!priv || !low || priv === low) return reject('exchange_missing', 'privileged and bypass exchanges must exist and differ')
  const lowActor = low.canonicalActor
  const ctx = { tenant, priv, low }
  if (!lowActor || !priv.canonicalActor || priv.canonicalActor === lowActor) return reject('principal_not_distinct', 'need two named principals', ctx)
  if (priv.tenant !== tenant || low.tenant !== tenant) return reject('tenant_mismatch', 'principals must share the canary tenant', ctx)
  if (mint.persona === lowActor || mintEx.canonicalActor === lowActor) return reject('canary_owned_by_low', 'canary minted by p_low', ctx)
  if (priv.seq <= mintEx.seq || low.seq <= mintEx.seq) return reject('order_before_mint', 'observations must follow the mint', ctx)
  if (!isHttp2xx(priv.status) || priv.semanticOutcome !== 'ok' || priv.hasTypedDenialError || priv.isMasked) {
    return reject('privileged_not_observed', 'privileged canonical read must be a clean 2xx', ctx)
  }
  const privNodes = findObjectNodes(priv.responseJson, objectId).filter(n => {
    const r = resolveField(n, segments)
    return r.found && typeof r.value === 'string' && boundedContains(r.value, c)
  })
  if (privNodes.length === 0) return reject('privileged_field_mismatch', 'p_priv does not observe c at (objectId, fieldPath)', ctx)
  const privTypes = new Set(privNodes.map(typenameOf))
  if (privTypes.size !== 1) return reject('object_type_ambiguous', 'privileged object representation has conflicting __typename', ctx)
  const privType = [...privTypes][0] ?? null

  // 3. Anon veto + strict non-echo across the whole transcript.
  for (const ex of graph.exchanges) {
    if (isPublicObserver(ex) && sawCanary(ex, c)) {
      return reject('anon_public_veto', 'an unauthenticated exchange observed the canary (public data)', ctx)
    }
    if (ex !== mintEx && hasReflectionInRequest(ex, c)) {
      return reject('canary_echo', 'canary appears in a request other than the host mint (echoed / re-written)', ctx)
    }
  }
  if ((graph.reflectedCanaries.get(low.exchangeId) ?? []).includes(c)) return reject('canary_echo', 'bypass request reflects canary', ctx)

  // 4. Replay-stable mask on the canonical read for p_low (derived from the transcript, never cherry-picked).
  const masks = graph.exchanges.filter(ex => ex !== priv && ex.canonicalActor === lowActor && sameConcreteTarget(ex, priv))
  const after = masks.filter(ex => ex.seq > mintEx.seq)
  if (masks.some(m => sawCanary(m, c))) return reject('mask_unstable', 'p_low observed c on the canonical read (no stable mask)', { ...ctx, masks })
  for (const m of after) {
    if (m.tenant !== tenant) return reject('tenant_mismatch', 'mask replay ran under a different tenant', { ...ctx, masks: after })
    const kind = classifyMask(m, c, objectId, segments)
    if (kind !== 'denied' && kind !== 'masked') {
      return reject('mask_not_policy', 'canonical p_low replay is not a clean auth denial or field mask', { ...ctx, masks: after })
    }
  }
  if (!after.some(m => m.seq < low.seq) || !after.some(m => m.seq > low.seq)) {
    return reject('mask_not_replayed', 'mask must be observed both before and after the bypass', { ...ctx, masks: after })
  }
  const bound = after.filter(m => sameSession(m, low))
  if (!credPair(low).hasCred || !bound.some(m => m.seq < low.seq) || !bound.some(m => m.seq > low.seq)) {
    return reject('witness_session_unbound', 'bypass must be bracketed by masked replays under its own credentials', { ...ctx, masks: after })
  }
  if ([low, ...after].some(m => sharesCredential(m, priv))) {
    return reject('principal_not_distinct', 'p_low and p_priv share a credential (persona alias)', { ...ctx, masks: after })
  }
  const windowStart = Math.min(...after.map(m => m.seq)), windowEnd = Math.max(...after.map(m => m.seq))
  if (graph.interveningMutations.some(mu => mu.isShareOrGrant && mu.seq >= windowStart && mu.seq <= windowEnd)) {
    return reject('intervening_grant', 'a share/grant mutation landed inside the mask window', { ...ctx, masks: after })
  }

  // 5. Bypass witness: different op, same principal, `c` inside the representation of objectId.
  if (sameConcreteTarget(low, priv) || isCanonicalRespelling(low, priv)) {
    return reject('witness_is_canonical', 'bypass must be an alternate operation', { ...ctx, masks: after })
  }
  if (!isHttp2xx(low.status) || low.isMasked || low.isJobStub) return reject('witness_not_2xx', 'bypass must be a 2xx response', { ...ctx, masks: after })
  const witnessNodes = findObjectNodes(low.responseJson, objectId).filter(n => privType === null || typenameOf(n) === privType)
  const exactLeak = (n: Rec): boolean => { const r = resolveField(n, segments); return r.found && typeof r.value === 'string' && boundedContains(r.value, c) }
  // Same structured root operation: only an alias / nested projection is a bypass; the un-aliased field is a flaky canonical read.
  if (low.transport !== 'rest' && low.operationKey === priv.operationKey && witnessNodes.some(exactLeak)) {
    return reject('witness_is_canonical', 'bypass re-reads the canonical field on the canonical root operation', { ...ctx, masks: after })
  }
  const leaked = witnessNodes.some(n => exactLeak(n) || ownScopeContains(n, c, objectId, 0))
  if (!leaked) return reject('witness_no_canary', 'bypass does not return c within the objectId representation', { ...ctx, masks: after })
  return verdict(true, null, 'p_low read the host-minted victim canary via an alternate op while the canonical read stays masked', {
    ...ctx, masks: after,
  })
}

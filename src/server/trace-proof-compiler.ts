/**
 * Stage 2a: Deterministic Trace Compiler (`src/server/trace-proof-compiler.ts`).
 * Compiles a recorded HTTP trace + `ExploitTraceSubmission` into a Mode-A-compatible
 * TypeScript `kovo_verify` script (`<= 64 KiB`) using `ctx.chain()`. Zero app/route hardcoding.
 */
import { matchesNormalizedCtrlPath } from './composite-autodag.ts'
import { isAnonReplayPersona, isAnonSentinelOnlyRequest, isAnonSyntheticSentinelHeader } from './core/auth/replay-sentinel-header.ts'
import { isStaticRouteLiteral } from './core/url/static-route-literal.ts'
import { buildTerminalClassContractMap } from './oracle-spec.ts'
import { classifyPersonaMetadata, type PersonaMetadataInput } from './persona-privilege.ts'
import { canonicalNonAuthQuery } from './v8-oracle-hydrate.ts'
import { TRACE_TERMINAL_CLASS_ALIASES } from '../vuln-taxonomy.ts'
import {
  extractTargetTenantFromExchange,
  isCrossTenantOwnerAuthzClass,
  isCrossTenantOwnerEligible,
  isCrossTenantOwnerPair,
  resolvePersonaCrossTenant,
  type CrossTenantOwnerCandidate,
} from './verify/script/agent-script-proof.ts'
import { isCreateShapedExchange, UniqueFreshRegistry } from './verify/script/trace-proof-unique-fresh.ts'
import { decodeProtocolRequest, type DecodedRequest } from './protocol/index.ts'
import { mintOperationKey, type CanonicalOperationKey } from './protocol/operation-key.ts'

export interface RecordedRequestExchange {
  exchangeId: string; origin: string; method: string; pathAndQuery: string; persona?: string
  requestHeaders?: Record<string, string>; requestBody?: string; requestJson?: unknown; followRedirects?: boolean
  status: number; mediaType?: string; responseHeaders?: Record<string, string>; setCookies?: string[]
  responseBody?: string; responseJson?: unknown; timestampMs: number
}
export interface ExploitTraceSubmission {
  title: string; vulnClass: string; oracleFamily?: string; exchangeIds: string[]
  terminalExchangeId?: string; controlExchangeId?: string; readbackExchangeId?: string
  reproNotes?: string; attackerPersona?: string
  /** Audit #8 D1: victim-provisioning hops (owner persona's 2xx create preceding a different attacker's terminal), replayed `role:'setup'` as the owner. */
  ownerSetupExchangeIds?: string[]
}
export interface CompiledTraceResult {
  ok: boolean; script?: string; chainId: string; terminalVulnClass: string
  inferredBindings: Array<{ fromStep: number; toStep: number; kind: 'seal' | 'var'; selector: string; target: string }>
  controlSynthesized: boolean; warnings: string[]; uncompilableReasons: string[]
}

type BindingRecord = CompiledTraceResult['inferredBindings'][number]
type SourceKind = 'jsonPath' | 'setCookie' | 'locationQuery' | 'header' | 'jsonUrlQuery'
type SealKind = 'bearer_token' | 'api_token' | 'cookie' | 'header_secret' | 'signed_url' | 'generic_secret'
interface ExtractedSource {
  stepIdx: number; kind: SourceKind; selector: string; value: string
  jsAccess?: string; cookieName?: string; headerName?: string; paramName?: string; fromHash?: boolean; isSecretKey?: boolean; isIdKey?: boolean; isUrlKey?: boolean
}
interface SealSpec { varName: string; slot: string; source: ExtractedSource; kind: SealKind; defaultHeaderName?: string; defaultCookieName?: string }
interface VarSpec { varName: string; source: ExtractedSource }
interface PrimaryCapSpec { capVar: string; target: 'bearer' | 'header' | 'cookie' | 'url'; headerName?: string; cookieName?: string; queryParam?: string }
type CompiledEdge =
  | { kind: 'value_binding'; fromStepIdx: number; toStepIdx: number; capVar?: string; digestVar?: string }
  | { kind: 'state_transition_binding'; fromStepIdx: number; toStepIdx: number; entityExpr: string }
interface StepPlan {
  exchange: RecordedRequestExchange; stepNumber: number; hopId: string
  seals: SealSpec[]; vars: VarSpec[]; freshIds: VarSpec[]; primaryCapability?: PrimaryCapSpec; signedUrlCapVar?: string; entityIdExpr?: string
  omitPersona: boolean; forceNoFollowRedirects: boolean; pathExpr: string; deltaPath: string; headersExpr?: string; bodyExpr?: string
  usesDynamicUrlOrBody: boolean; dynamicDepSteps: Set<number>; boundVars: Set<string>; collectionFreshVars: Set<string>; hasSealedUrlOrBodyDep: boolean
}
export interface CollectionArrayMatch {
  readonly arrayJsPath: string
  readonly idKey: string
  readonly statusKey?: string
  readonly itemCount?: number
}
interface CollectionFreshIdPlan {
  varName: string; candsVarName: string; origId: string; origin: string; collectionPath: string
  listEx?: RecordedRequestExchange; listStepIdx?: number; listMatch?: CollectionArrayMatch; listPlan?: StepPlan
  postCreatorEx?: RecordedRequestExchange; postCreatorPlan?: StepPlan
  afterStepIdx: number; firstConsumerStepIdx: number; used: boolean
}
interface BindingState {
  plans: StepPlan[]; allowedSet: ReadonlySet<string> | undefined; blocked: ReadonlySet<string>; warnings: string[]
  inferredBindings: BindingRecord[]; sealMap: Map<string, SealSpec>; varMap: Map<string, VarSpec>; freshIdMap: Map<string, VarSpec>
  valueIndex: Map<string, ExtractedSource>; shortValueIndex: Map<string, ExtractedSource>; freshIdIndex: Map<string, ExtractedSource>; sealedValues: Map<string, number>
  collectionFreshList: CollectionFreshIdPlan[]; collectionFreshByOrigId: Map<string, CollectionFreshIdPlan>
  edges: CompiledEdge[]; edgeKeys: Map<string, number>; needsSha256: boolean; sealN: number; varN: number; freshIdN: number
  uniqueFresh: UniqueFreshRegistry
}

const MAX_SCRIPT_BYTES = 64 * 1024
const TERMINAL_CONTRACTS = buildTerminalClassContractMap()
const VALID_ORACLE_FAMILIES = new Set('dual_tenant_abac temporal_revocation economic_conservation cryptographic_scope_replay parser_cache_differential cross_surface_pivot'.split(' '))
// Terminal-class routing aliases live in the canonical taxonomy so every spelling also attributes (no private drift).
const VULN_ALIASES: Readonly<Record<string, string>> = Object.fromEntries(Object.entries(TRACE_TERMINAL_CLASS_ALIASES).flatMap(([c, list]) => list.map(a => [a, c])))
const HOP_BY_HOP = new Set('host content-length connection keep-alive proxy-connection transfer-encoding te trailer upgrade accept-encoding dnt'.split(' '))
// Audit #6 D21: framework routing selectors (e.g. a Server Action id baked into a public page/chunk) are public build
// constants, never capabilities — always replayed literally so they can't fabricate a value_binding hop.
const FRAMEWORK_ROUTING_HDRS = 'next-action next-router-state-tree next-router-prefetch next-router-segment-prefetch next-url rsc'.split(' ')
const SKIP_TAINT_HDRS = new Set([...HOP_BY_HOP, ...FRAMEWORK_ROUTING_HDRS, ...'authorization cookie proxy-authorization content-type accept accept-language user-agent origin referer cache-control pragma'.split(' ')])
/** Audit #10 D2b: host redaction placeholder (mirrors `REDACTION_SENTINEL_RE` in boundary/custody/derived.ts) incl. its URL-encoded form. */
const UNIQUE_FRESH_IDENT_RE = /(?<![\w$])uniq_\d+(?![\w$])/g
const REDACTION_PLACEHOLDER_RE = /\[(?:pii:)?redacted(?::[^\]\r\n]{0,256})?\]|%5B(?:pii%3A)?redacted(?:%3A[^%\s]{0,256})?%5D/i
const GENERIC_VALUES = new Set('true false null undefined bearer application/json text/html text/plain utf-8 public private active inactive pending success failed status created updated deleted viewer member admin owner default localhost unknown anonymous system internal external enabled disabled approved rejected completed processing verified'.split(' '))
const SECRET_KEY_RE = /(?:token|secret|jwt|auth|session|cookie|api_?key|access_?key|code|sig|signature|hmac|nonce|ticket|assertion|credential|bearer)/i
const URL_KEY_RE = /(?:url|href|download|redirect|callback)/i
const ID_KEY_RE = /^(?:id|.*_id|.*Id|code|slug|ref|key|handle|job|order|export|invite|token)$/i
const SHORT_SKIP_RE = /^(?:v\d+|0+|1|2|3|ok|no|on|id|en)$/i
const ENTITY_SEG_RE = /^(?=.*\d)[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/
const UUID_VAL_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const AUTH_HDR_RE = /^(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-access-token|x-session-token|x-service-token|x-internal-token)$/i
const UNIQUE_KEY_RE = /^(?:email|e_?mail|username|user_?name|handle|slug|org_?slug|tenant_?slug|subdomain|account_?name)$/i
const EMAIL_VAL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/, SIMPLE_ENTITY_ID_RE = /^[a-zA-Z]{2,20}[_-]\d{2,16}$/
const REPEATED_CHAR_RE = /^(.)\1+$/, JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/
const SIGNATURE_QUERY_KEYS = new Set(['sig', 'signature', 'hmac', 'x-amz-signature'])
const INVALID_CONTROL_SIGNATURE = '0'.repeat(16)
const AUTH_QUERY_KEYS = new Set(['sig', 'signature', 'hmac', 'mac', 'x-amz-signature', 'token', 'jwt', 'access_token', 'code', 'state', 'nonce', 'ts', 'timestamp', 'expires', 'exp'])
const ECONOMIC_CONSERVATION_CLASSES = new Set(['economic_conservation', 'conserved_balance', 'over_refund', 'double_spend', 'race_condition', 'race', 'race_double_spend', 'race_burst'])
const RACE_MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH'])
export const NON_TERMINAL_ENTITY_STATUSES = ['draft', 'pending', 'open', 'created', 'new', 'queued', 'ready', 'unapproved', 'unpaid', 'waiting'] as const
export const TERMINAL_ENTITY_STATUSES = ['approved', 'completed', 'finalized', 'settled', 'closed', 'cancelled', 'canceled', 'paid', 'archived', 'revoked', 'consumed', 'used', 'redeemed', 'deleted', 'rejected', 'executed', 'confirmed', 'processed', 'done', 'expired'] as const
const COLLECTION_ID_KEY_RE = /^(?:id|.*_id|.*Id|uuid|slug|ref|handle|code)$/i
const TENANT_CONTAINER_SEGS = new Set(['orgs', 'organizations', 'tenants', 'workspaces'])
const LIFECYCLE_ACTION_SEGS = new Set('approve rebind cancel delete archive suspend activate disable enable close reset verify confirm finalize settle submit publish deploy release revoke rotate accept reject complete redeem claim capture refund void execute update patch transfer withdraw'.split(' '))
const REVOCATION_ACTION_SEG_RE = /^(?:revoke|revocation|revoked|logout|log_out|log-out|signout|sign_out|sign-out|logoff|invalidate|terminate|deactivate|disable|suspend|demote|downgrade|expire)$/i
const REVOCATION_CRED_SEG_RE = /^(?:sessions?|tokens?|api[_-]?keys?|keys|pats?|credentials?|grants?|memberships?|members|invites?|invitations?|refresh[_-]?tokens?|roles?)$/i

// C8-S4: read/write and control/race identity come from the decoded protocol operation (Operation IR), never the raw HTTP
// verb alone: a GraphQL query over POST is a read, and two GraphQL mutations / Server Actions on one route are distinct ops.
const decodedOpByExchange = new WeakMap<RecordedRequestExchange, DecodedRequest>()
function decodeExchangeOp(ex: RecordedRequestExchange): DecodedRequest {
  let decoded = decodedOpByExchange.get(ex)
  if (!decoded) {
    decoded = decodeProtocolRequest({ origin: ex.origin, method: ex.method || 'GET', path: ex.pathAndQuery || '/', headers: ex.requestHeaders, body: ex.requestJson ?? ex.requestBody })
    decodedOpByExchange.set(ex, decoded)
  }
  return decoded
}
const isReadExchange = (ex: RecordedRequestExchange): boolean => decodeExchangeOp(ex).isReadOperation
const isRaceMutationExchange = (ex: RecordedRequestExchange): boolean => RACE_MUTATING_METHODS.has((ex.method || '').toUpperCase()) && !isReadExchange(ex)
/** Control/race target identity: `METHOD /clean/path` (+ `#<opId>` for multiplexed protocols); `path` overrides for path-agnostic op identity. */
const exchangeOperationKey = (ex: RecordedRequestExchange, path = cleanControlPath(ex.pathAndQuery)): CanonicalOperationKey =>
  mintOperationKey({ method: ex.method || 'GET', endpoint: path, opId: decodeExchangeOp(ex).opId })
const stepClaimedDelta = (p: StepPlan): CanonicalOperationKey => mintOperationKey({ method: p.exchange.method, endpoint: p.deltaPath, opId: decodeExchangeOp(p.exchange).opId })

function isRevocationShapedExchange(ex: RecordedRequestExchange): boolean {
  const method = (ex.method || 'GET').toUpperCase()
  if (isReadExchange(ex) || ex.status < 200 || ex.status >= 300) return false
  const segs = cleanControlPath(ex.pathAndQuery || '/').toLowerCase().split('/').filter(Boolean)
  return segs.some(s => REVOCATION_ACTION_SEG_RE.test(s)) || (method === 'DELETE' && segs.slice(-3).some(s => REVOCATION_CRED_SEG_RE.test(s)))
}

function inferTemporalCredentialKind(
  revEx: RecordedRequestExchange,
  termEx: RecordedRequestExchange,
): 'token' | 'session' | 'role' | 'invite' | 'pat' | 'async_job' | 'webhook_callback' {
  const combined = `${cleanControlPath(revEx.pathAndQuery || '/')} ${cleanControlPath(termEx.pathAndQuery || '/')}`.toLowerCase()
  if (/(?:^|\/)(?:invites?|invitations?)(?:\/|$)/.test(combined)) return 'invite'
  if (/(?:^|\/)(?:pats?|api[_-]?keys?)(?:\/|$)/.test(combined)) return 'pat'
  if (/(?:^|\/)(?:roles?|memberships?|members?|demote|downgrade)(?:\/|$)/.test(combined)) return 'role'
  if (/(?:^|\/)(?:webhooks?|callbacks?)(?:\/|$)/.test(combined)) return 'webhook_callback'
  if (/(?:^|\/)(?:jobs?|tasks?|async)(?:\/|$)/.test(combined)) return 'async_job'
  if (/(?:^|\/)(?:sessions?|logout|log[_-]out|signout|sign[_-]out|logoff)(?:\/|$)/.test(combined)) return 'session'
  const hasCookie = Object.keys(termEx.requestHeaders ?? {}).some(k => k.toLowerCase() === 'cookie')
  const hasAuth = Object.keys(termEx.requestHeaders ?? {}).some(k => k.toLowerCase() === 'authorization')
  if (hasCookie && !hasAuth) return 'session'
  return 'token'
}

/** Locate a JSON array of objects containing an item whose ID field equals `origId` (depth <= 3, zero prose regexes). */
export function findCollectionArrayMatch(json: unknown, origId: string): CollectionArrayMatch | null {
  const target = origId.trim()
  if (!target || !json || typeof json !== 'object') return null
  const walk = (node: unknown, jsPath: string, depth: number): CollectionArrayMatch | null => {
    if (depth > 3 || !node || typeof node !== 'object') return null
    if (Array.isArray(node)) {
      let matchedIdKey: string | undefined
      let statusKey: string | undefined
      for (const item of node.slice(0, 64)) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) continue
        const rec = item as Record<string, unknown>
        if (!statusKey) {
          if (typeof rec.status === 'string') statusKey = 'status'
          else if (typeof rec.state === 'string') statusKey = 'state'
        }
        if (matchedIdKey === 'id') continue
        for (const [k, v] of Object.entries(rec)) {
          if (!COLLECTION_ID_KEY_RE.test(k)) continue
          if (typeof v !== 'string' && typeof v !== 'number') continue
          if (String(v).trim() === target && (!matchedIdKey || k === 'id')) matchedIdKey = k
        }
      }
      if (matchedIdKey) return { arrayJsPath: jsPath, idKey: matchedIdKey, ...(statusKey ? { statusKey } : {}), itemCount: node.length }
      return null
    }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (!v || typeof v !== 'object') continue
      const nextPath = JS_IDENT_RE.test(k) ? `${jsPath}?.${k}` : `${jsPath}?.[${JSON.stringify(k)}]`
      const hit = walk(v, nextPath, depth + 1)
      if (hit) return hit
    }
    return null
  }
  return walk(json, 'json', 0)
}

/** Extract candidate consumable `(entityId, collectionPath)` pairs from a mutating route path (`/.../<collection>/<id>[/<action>]`). */
export function extractEntityCollectionTargets(pathAndQuery: string, blocked?: ReadonlySet<string>): Array<{ entityId: string; collectionPath: string }> {
  const rawPath = (pathAndQuery || '/').split(/[?#]/, 1)[0] ?? '/'
  const segs = rawPath.split('/').filter(Boolean)
  const out: Array<{ entityId: string; collectionPath: string }> = []
  const seen = new Set<string>()
  const indices = segs.length >= 2 ? [segs.length - 1, segs.length - 2] : []
  for (const i of indices) {
    if (i < 1) continue
    const prefixSegs = segs.slice(0, i)
    if (!prefixSegs.some(s => !/^v\d+$/i.test(s))) continue
    const rawSeg = segs[i]!
    let dec = rawSeg
    try { dec = decodeURIComponent(rawSeg) } catch { /* keep raw */ }
    dec = dec.trim()
    if (dec.length < 4 || /^v\d+$/i.test(dec) || !ENTITY_SEG_RE.test(dec) || SHORT_SKIP_RE.test(dec) || blocked?.has(dec.toLowerCase())) continue
    if (i === segs.length - 2 && TENANT_CONTAINER_SEGS.has(segs[i - 1]!.toLowerCase()) && !LIFECYCLE_ACTION_SEGS.has(segs[i + 1]!.toLowerCase())) continue
    if (seen.has(dec)) continue
    seen.add(dec)
    out.push({ entityId: dec, collectionPath: `/${prefixSegs.join('/')}` })
  }
  return out
}

interface CrossOwnerCompileCtx {
  readonly allow: boolean
  readonly vulnClass: string
  readonly oracleFamily?: string
  readonly targetTenant?: string | null
}
function tracePersonaCandidate(
  handle: string,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
): CrossTenantOwnerCandidate {
  const m = metaByHandle?.get(handle)
  return m ? { ...m, handle } : { handle }
}
function isCrossOwnerTracePersona(
  handle: string | undefined,
  metaByHandle: ReadonlyMap<string, PersonaMetadataInput> | undefined,
  crossOwner: CrossOwnerCompileCtx | undefined,
): boolean {
  if (!handle || !crossOwner?.allow) return false
  return isCrossTenantOwnerEligible({
    actor: tracePersonaCandidate(handle, metaByHandle),
    vulnClass: crossOwner.vulnClass,
    oracleFamily: crossOwner.oracleFamily,
    targetTenant: crossOwner.targetTenant,
  })
}
function classifyTracePersona(
  handle: string,
  metaByHandle: ReadonlyMap<string, PersonaMetadataInput> | undefined,
) {
  return classifyPersonaMetadata(metaByHandle?.get(handle) ?? { handle })
}

function personaPrivilegeRank(
  handle: string,
  allowedSet: ReadonlySet<string> | undefined,
  allowMultiTenant: boolean,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): number {
  const inAllowed = !allowedSet || allowedSet.has(handle)
  const cls = classifyTracePersona(handle, metaByHandle)
  if (!cls.elevated && !cls.multiTenant && !cls.revokedStale) return inAllowed ? 0 : 2
  if (cls.multiTenant) return allowMultiTenant ? (inAllowed ? 1 : 3) : (inAllowed ? 4 : 5)
  if (cls.revokedStale) return inAllowed ? 4 : 5
  if (isCrossOwnerTracePersona(handle, metaByHandle, crossOwner)) return inAllowed ? 1 : 3
  return inAllowed ? 6 : 7
}
function isDisallowedRootPersona(
  handle: string,
  allowedSet: ReadonlySet<string> | undefined,
  allowMultiTenant: boolean,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): boolean {
  const cls = classifyTracePersona(handle, metaByHandle)
  const elevatedBlocked = cls.elevated && !isCrossOwnerTracePersona(handle, metaByHandle, crossOwner)
  return Boolean((allowedSet && !allowedSet.has(handle)) || elevatedBlocked || (!allowMultiTenant && cls.multiTenant))
}
function inferAttackerPersona(
  traceCandidates: Array<string | undefined>,
  allowedPersonas: string[] | undefined,
  allowedSet: ReadonlySet<string> | undefined,
  allowMultiTenant: boolean,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): string | undefined {
  const pickBest = (list: readonly string[]): { handle: string; rank: number } | undefined => {
    if (!list.length) return undefined
    let best = list[0]!, bestRank = personaPrivilegeRank(best, allowedSet, allowMultiTenant, metaByHandle, crossOwner)
    for (let i = 1; i < list.length; i += 1) {
      const cand = list[i]!, rank = personaPrivilegeRank(cand, allowedSet, allowMultiTenant, metaByHandle, crossOwner)
      if (rank < bestRank) { best = cand; bestRank = rank }
    }
    return { handle: best, rank: bestRank }
  }
  const traceUnique: string[] = []
  for (const raw of traceCandidates) { const t = raw?.trim(); if (t && !traceUnique.includes(t)) traceUnique.push(t) }
  if (traceUnique[0] && isCrossOwnerTracePersona(traceUnique[0], metaByHandle, crossOwner) && (!allowedSet || allowedSet.has(traceUnique[0]))) {
    return traceUnique[0]
  }
  const tracePick = pickBest(traceUnique)
  if (tracePick && tracePick.rank <= 1) return tracePick.handle
  const allowedLowPriv = (allowedPersonas ?? []).map(p => p.trim()).filter(p => {
    if (!p) return false
    const cls = classifyTracePersona(p, metaByHandle)
    return (!cls.elevated || isCrossOwnerTracePersona(p, metaByHandle, crossOwner)) && !cls.revokedStale && (!cls.multiTenant || allowMultiTenant)
  })
  const allowedPick = pickBest(allowedLowPriv)
  if (allowedPick && (!tracePick || allowedPick.rank < tracePick.rank)) return allowedPick.handle
  return tracePick?.handle
}

const slugifyChainId = (title: string): string => { const s = title.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 42); return s ? `trace_${s}` : 'trace_chain' }
function normalizeVulnClass(raw: string, oracleFamily: string | undefined, hopCount: number, warnings: string[]) {
  const normOracle = (oracleFamily ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_')
  const validOracleFamily = VALID_ORACLE_FAMILIES.has(normOracle) ? normOracle : undefined
  if (oracleFamily && !validOracleFamily) warnings.push(`Ignoring unrecognized oracleFamily "${oracleFamily}".`)
  const lower = (raw ?? '').trim().toLowerCase(), norm = lower.replace(/[\s-]+/g, '_')
  if (norm === 'cross_tenant_read' && (hopCount >= 2 || validOracleFamily === 'dual_tenant_abac')) return { terminalVulnClass: 'dual_tenant_abac', validOracleFamily }
  if (norm in VULN_ALIASES) return { terminalVulnClass: VULN_ALIASES[norm]!, validOracleFamily }
  if (norm && norm in TERMINAL_CONTRACTS) return { terminalVulnClass: norm, validOracleFamily }
  if (lower && lower in TERMINAL_CONTRACTS) return { terminalVulnClass: lower, validOracleFamily }
  if (validOracleFamily && validOracleFamily in TERMINAL_CONTRACTS) { warnings.push(`Unrecognized vulnClass "${raw}"; mapped to oracleFamily "${validOracleFamily}".`); return { terminalVulnClass: validOracleFamily, validOracleFamily } }
  warnings.push(`Unrecognized vulnClass "${raw}"; defaulted to "broken_access_control".`)
  return { terminalVulnClass: 'broken_access_control', validOracleFamily }
}
function shannonEntropy(v: string): number {
  const m = new Map<string, number>(); for (const c of v) m.set(c, (m.get(c) ?? 0) + 1)
  let h = 0; for (const n of m.values()) { const p = n / v.length; h -= p * Math.log2(p) }
  return h
}
function tryParseJson(raw?: string): unknown {
  if (typeof raw !== 'string') return undefined
  const t = raw.replace(/^\uFEFF/, '').trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined
  try { return JSON.parse(t) } catch { return undefined }
}
/** Zero-RegExp O(n) scanner returning true when a raw JSON object string repeats any key in the same object scope. */
export function hasDuplicateJsonKey(raw?: string): boolean {
  if (typeof raw !== 'string') return false
  const s = raw.trim()
  if (s.length < 7 || s[0] !== '{') return false
  const scopes: Array<Set<string> | null> = []
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (c === 123) { scopes.push(new Set()); continue }
    if (c === 91) { scopes.push(null); continue }
    if (c === 125 || c === 93) { scopes.pop(); continue }
    if (c !== 34) continue
    const start = i + 1
    let end = start
    while (end < s.length) {
      const ch = s.charCodeAt(end)
      if (ch === 92) { end += 2; continue }
      if (ch === 34) break
      end += 1
    }
    const str = s.slice(start, end)
    i = end
    let j = end + 1
    while (j < s.length && (s.charCodeAt(j) === 32 || s.charCodeAt(j) === 9 || s.charCodeAt(j) === 10 || s.charCodeAt(j) === 13)) j += 1
    const top = scopes[scopes.length - 1]
    if (top && j < s.length && s.charCodeAt(j) === 58) {
      if (top.has(str)) return true
      top.add(str)
    }
  }
  return false
}
export type ValidEconomicEquation = 'balance_minting' | 'over_refund' | 'underpaid_fulfillment' | 'ineligible_discount'
const ECON_PAID_KEYS = new Set(['paidamount', 'paid_amount', 'paid', 'paidcents', 'paid_cents', 'orderamount', 'order_amount', 'amountpaid', 'amount_paid', 'totalpaid', 'total_paid'])
const ECON_REFUND_KEYS = new Set(['refundedtotal', 'refunded_total', 'baselinerefunded', 'baseline_refunded', 'refundedamount', 'refunded_amount', 'refunded', 'totalrefunded', 'total_refunded'])
const ECON_BALANCE_KEYS = new Set(['balance', 'balances', 'balancecents', 'balance_cents', 'walletbalance', 'wallet_balance', 'accountbalance', 'account_balance', 'availablebalance', 'available_balance', 'credits', 'creditbalance', 'credit_balance', 'entries', 'transactions', 'ledger'])
const ECON_FULFILLED_KEYS = new Set(['fulfilledvalue', 'fulfilled_value', 'ordertotal', 'order_total', 'totalamount', 'total_amount', 'itemvalue', 'subtotal', 'price', 'value'])
const ECON_STATE_KEYS = new Set(['fulfillmentstate', 'fulfillment_state', 'orderstatus', 'order_status', 'status', 'state'])
const ECON_DISCOUNT_KEYS = new Set(['discountapplied', 'discount_applied', 'discountamount', 'discount_amount', 'discount'])
const ECON_THRESHOLD_KEYS = new Set(['requiredthreshold', 'required_threshold', 'minorderamount', 'min_order_amount', 'minimumsubtotal', 'threshold', 'minspend'])
/** Infer a valid `economic_conservation` equation enum value supported by the confirmation kernel. */
export function inferEconomicEquationFromJson(json: unknown): ValidEconomicEquation {
  if (!json || typeof json !== 'object') return 'balance_minting'
  let hasPaid = false, hasRefund = false, hasBalance = false, hasFulfilled = false, hasState = false, hasDiscount = false, hasThreshold = false
  const walk = (node: unknown, depth: number): void => {
    if (depth > 3 || !node || typeof node !== 'object') return
    if (Array.isArray(node)) { if (depth === 0 && node.length > 0) hasBalance = true; return }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const lk = k.toLowerCase()
      if (typeof v === 'number' && Number.isFinite(v)) {
        if (ECON_PAID_KEYS.has(lk)) hasPaid = true
        if (ECON_REFUND_KEYS.has(lk)) hasRefund = true
        if (ECON_BALANCE_KEYS.has(lk)) hasBalance = true
        if (ECON_FULFILLED_KEYS.has(lk)) hasFulfilled = true
        if (ECON_DISCOUNT_KEYS.has(lk)) hasDiscount = true
        if (ECON_THRESHOLD_KEYS.has(lk)) hasThreshold = true
      } else if (typeof v === 'string' && v.trim()) {
        if (ECON_STATE_KEYS.has(lk)) hasState = true
      } else if (Array.isArray(v) && ECON_BALANCE_KEYS.has(lk)) {
        hasBalance = true
      } else if (v && typeof v === 'object') {
        if (ECON_BALANCE_KEYS.has(lk)) hasBalance = true
        walk(v, depth + 1)
      }
    }
  }
  walk(json, 0)
  if (hasPaid && hasRefund) return 'over_refund'
  if (hasBalance) return 'balance_minting'
  if (hasPaid && hasFulfilled && hasState) return 'underpaid_fulfillment'
  if (hasThreshold && hasDiscount) return 'ineligible_discount'
  return 'balance_minting'
}
function inferEconomicEquation(readbackEx?: RecordedRequestExchange): ValidEconomicEquation {
  return inferEconomicEquationFromJson(readbackEx?.responseJson !== undefined ? readbackEx.responseJson : tryParseJson(readbackEx?.responseBody))
}
const getHeaderCI = (headers: Record<string, string> | undefined, name: string): string | undefined =>
  headers ? Object.entries(headers).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1] : undefined

function extractSources(ex: RecordedRequestExchange, stepIdx: number): ExtractedSource[] {
  const out: ExtractedSource[] = [], rawCookies: string[] = Array.isArray(ex.setCookies) ? [...ex.setCookies] : []
  const scHdr = getHeaderCI(ex.responseHeaders, 'set-cookie')
  if (scHdr) for (const ln of scHdr.split(/\r?\n/)) rawCookies.push(...ln.split(/,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/))
  const seenCk = new Set<string>()
  for (const entry of rawCookies) {
    const pair = entry.split(';', 1)[0]?.trim() ?? '', eq = pair.indexOf('='), name = eq > 0 ? pair.slice(0, eq).trim() : '', value = eq > 0 ? pair.slice(eq + 1).trim() : ''
    if (name && value && !seenCk.has(`${name}=${value}`)) { seenCk.add(`${name}=${value}`); out.push({ stepIdx, kind: 'setCookie', selector: `setCookie:${name}`, value, cookieName: name, isSecretKey: true }) }
  }
  const loc = getHeaderCI(ex.responseHeaders, 'location')?.trim()
  if (loc) try {
    const u = new URL(loc, 'http://kovo-local.invalid')
    for (const [k, v] of [...u.searchParams.entries(), ...(u.hash.length > 1 ? [...new URLSearchParams(u.hash.slice(1)).entries()] : [])])
      if (v) out.push({ stepIdx, kind: 'locationQuery', selector: `locationQuery:${k}`, value: v, paramName: k, isSecretKey: true })
  } catch { /* ignore malformed Location */ }
  const walk = (node: unknown, jp: string, js: string, depth: number, lastKey: string): void => {
    if (depth > 4 || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number') {
      const s = String(node).trim(); if (!s || !jp) return
      out.push({ stepIdx, kind: 'jsonPath', selector: jp, value: s, jsAccess: js, isSecretKey: SECRET_KEY_RE.test(lastKey) || SECRET_KEY_RE.test(jp), isIdKey: ID_KEY_RE.test(lastKey), isUrlKey: URL_KEY_RE.test(lastKey) })
      if (ex.status >= 200 && ex.status < 300 && typeof node === 'string' && !/^\[redacted/i.test(s) && (/^https?:\/\//i.test(s) || (s.startsWith('/') && (s.includes('?') || s.includes('#'))))) {
        try {
          const u = new URL(s, 'http://kovo-local.invalid')
          for (const [k, v] of u.searchParams.entries()) if (v && !v.toLowerCase().includes('[redacted')) out.push({ stepIdx, kind: 'jsonUrlQuery', selector: `${jp}?${k}`, value: v, jsAccess: js, paramName: k, fromHash: false, isSecretKey: true })
          if (u.hash.length > 1) for (const [k, v] of new URLSearchParams(u.hash.slice(1)).entries()) if (v && !v.toLowerCase().includes('[redacted')) out.push({ stepIdx, kind: 'jsonUrlQuery', selector: `${jp}#${k}`, value: v, jsAccess: js, paramName: k, fromHash: true, isSecretKey: true })
        } catch { /* ignore malformed URL */ }
      }
    } else if (Array.isArray(node)) { for (let i = 0; i < Math.min(node.length, 25); i += 1) walk(node[i], `${jp}[${i}]`, `${js}?.[${i}]`, depth + 1, lastKey) }
    else if (typeof node === 'object') { for (const [k, v] of Object.entries(node as Record<string, unknown>)) walk(v, JS_IDENT_RE.test(k) ? (jp ? `${jp}.${k}` : k) : `${jp}[${JSON.stringify(k)}]`, JS_IDENT_RE.test(k) ? `${js}?.${k}` : `${js}?.[${JSON.stringify(k)}]`, depth + 1, k) }
  }
  const parsedJson = ex.responseJson !== undefined ? ex.responseJson : tryParseJson(ex.responseBody)
  if (parsedJson !== undefined) walk(parsedJson, '', 'ex.json', 0, '')
  for (const [k, rawVal] of Object.entries(ex.responseHeaders ?? {})) {
    const l = k.toLowerCase(), val = rawVal.trim()
    if (!val || (!l.startsWith('x-') && l !== 'authorization' && l !== 'location')) continue
    if (l === 'authorization' && /^bearer\s+/i.test(val)) { const tok = val.replace(/^bearer\s+/i, '').trim(); if (tok) out.push({ stepIdx, kind: 'header', selector: `header:${k}`, value: tok, headerName: k, isSecretKey: true }) }
    out.push({ stepIdx, kind: 'header', selector: `header:${k}`, value: val, headerName: k, isSecretKey: l !== 'location' })
  }
  return out
}

function buildBlockedValues(exchanges: RecordedRequestExchange[], allowed?: string[], attacker?: string, runOrigin?: string): Set<string> {
  const blocked = new Set<string>(GENERIC_VALUES)
  const add = (s?: string) => { const t = s?.trim().toLowerCase(); if (t) blocked.add(t) }
  const addOrig = (o?: string) => { if (!o) return; add(o); try { const u = new URL(o); add(u.host); add(u.hostname) } catch { /* ignore */ } }
  add(attacker); (allowed ?? []).forEach(add); addOrig(runOrigin); exchanges.forEach(e => { add(e.persona); addOrig(e.origin) })
  return blocked
}
const isEligible = (v: string, blocked: ReadonlySet<string>): boolean => { const t = v.trim(); return t.length >= 6 && !t.toLowerCase().includes('[redacted') && !blocked.has(t.toLowerCase()) && !REPEATED_CHAR_RE.test(t) && new Set(t).size >= 3 }
const canSeal = (v: string, blocked: ReadonlySet<string>): boolean => isEligible(v, blocked) && shannonEntropy(v.trim()) >= 1.2
/** C9-A: a static endpoint route literal (e.g. an `x-*` matched-path echo) is never a sealable capability. */
const canSealSource = (src: ExtractedSource, blocked: ReadonlySet<string>): boolean => !isStaticRouteLiteral(src.value) && (
  src.kind === 'jsonUrlQuery' ? (src.value.trim().length >= 8 && isEligible(src.value, blocked) && shannonEntropy(src.value.trim()) >= 1.5) : canSeal(src.value, blocked))
const PLAIN_SLUG_RE = /^[a-z][a-z_-]{1,31}$/i
const isPlainNonSecretSlug = (src: ExtractedSource): boolean =>
  src.kind === 'jsonPath' && !src.isSecretKey && !isSignedUrlSource(src) && PLAIN_SLUG_RE.test(src.value.trim()) && !/\d/.test(src.value.trim())
const isShortDynamicId = (src: ExtractedSource, blocked: ReadonlySet<string>): boolean => {
  const t = src.value.trim()
  return src.kind === 'jsonPath' && Boolean(src.isIdKey) && t.length >= 2 && t.length <= 16 && !blocked.has(t.toLowerCase()) && !SHORT_SKIP_RE.test(t) && (/^\d{2,}$/.test(t) || (/[a-z]/i.test(t) && /\d/.test(t)))
}
const isCreatedResourceId = (ex: RecordedRequestExchange, src: ExtractedSource, blocked: ReadonlySet<string>): boolean => {
  if (ex.method.toUpperCase() !== 'POST' || (ex.status !== 200 && ex.status !== 201)) return false
  if (src.kind !== 'jsonPath' || !src.jsAccess || src.isSecretKey || isSignedUrlSource(src)) return false
  const t = src.value.trim()
  return t.length >= 4 && t.length <= 128 && !t.toLowerCase().includes('[redacted') && !blocked.has(t.toLowerCase()) && !REPEATED_CHAR_RE.test(t)
}
const isVerifiableBindingDigest = (raw: string): boolean => {
  const t = raw.trim()
  if (t.length < 5 || t.length > 2048 || /\s/.test(t) || /\[redacted/i.test(t)) return false
  const unique = new Set(t).size, h = shannonEntropy(t)
  if ((t.length >= 8 && /\d/.test(t) && /[a-z]/i.test(t) && unique >= 4 && h >= 2.0) || (t.length >= 16 && unique >= 8 && h >= 3.0)) return true
  if (/^\d+$/.test(t)) return false
  return UUID_VAL_RE.test(t) || /^[0-9a-f]{8,}$/i.test(t) || ((t.includes('-') || t.includes('_')) && /\d/.test(t)) || (/^[a-z0-9]{6,}$/i.test(t) && /[a-z]/i.test(t) && /\d/.test(t))
}
const requestEchoesValue = (ex: RecordedRequestExchange, val: string): boolean => {
  if (!val) return false
  const pq = ex.pathAndQuery || '/'
  if (pq.includes(val)) return true
  if (typeof ex.requestBody === 'string' && ex.requestBody.includes(val)) return true
  if (ex.requestJson !== undefined) {
    try { if (JSON.stringify(ex.requestJson).includes(val)) return true } catch { /* ignore */ }
  }
  return false
}
const isOpaque = (v: string, src: ExtractedSource, blocked: ReadonlySet<string>, sinkKey?: string): boolean => {
  if (!canSealSource(src, blocked)) return false; if (src.kind !== 'jsonPath') return true
  const t = v.trim()
  return t.length >= 12 && (Boolean(src.isSecretKey) || Boolean(sinkKey && SECRET_KEY_RE.test(sinkKey)) || (t.length >= 16 && !SIMPLE_ENTITY_ID_RE.test(t) && shannonEntropy(t) >= 3.0))
}
const buildTemplate = (parts: Array<{ lit?: string; expr?: string }>): string =>
  parts.every(p => p.expr === undefined) ? JSON.stringify(parts.map(p => p.lit ?? '').join(''))
    : `\`${parts.map(p => p.expr !== undefined ? `\${${p.expr}}` : (p.lit ?? '').replace(/\\/g, '\\\\').replace(/`/g, '\\`').replace(/\$\{/g, '\\${')).join('')}\``
function renderJsonBindings(node: unknown, prefix: string, resolve: (val: string, path: string, isString: boolean) => string | undefined): string {
  if (typeof node === 'string' || typeof node === 'number') return resolve(String(node), prefix, typeof node === 'string') ?? JSON.stringify(node)
  if (node === null || typeof node !== 'object') return JSON.stringify(node)
  if (Array.isArray(node)) return `[${node.map((x, i) => renderJsonBindings(x, `${prefix}[${i}]`, resolve)).join(', ')}]`
  return `{ ${Object.entries(node as Record<string, unknown>).map(([k, v]) => `${JS_IDENT_RE.test(k) ? k : JSON.stringify(k)}: ${renderJsonBindings(v, prefix ? `${prefix}.${k}` : k, resolve)}`).join(', ')} }`
}
function detectUniqueFields(bodyJson: unknown, bound: ReadonlySet<string>): string[] {
  const out: string[] = []
  const walk = (n: unknown, pre: string, d: number): void => {
    if (d > 3 || !n || typeof n !== 'object' || Array.isArray(n)) return
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      const p = pre ? `${pre}.${k}` : k
      if (typeof v === 'string' && !bound.has(p) && (UNIQUE_KEY_RE.test(k) || EMAIL_VAL_RE.test(v.trim()))) out.push(p)
      else if (v && typeof v === 'object') walk(v, p, d + 1)
    }
  }
  walk(bodyJson, '', 0); return out
}
const isSignedUrlValue = (v: string): boolean => {
  const t = v.trim()
  return /^https?:\/\//i.test(t) || (t.startsWith('/') && !t.startsWith('//') && (t.includes('?') || /\/[a-zA-Z0-9._-]{16,}/.test(t)))
}
const isSignedUrlSource = (src: ExtractedSource): boolean =>
  isSignedUrlValue(src.value) || Boolean(src.kind === 'jsonPath' && src.isUrlKey)
const stepJsAccess = (jsAccess: string | undefined, stepVar: string): string =>
  jsAccess ? jsAccess.replace(/^ex\./, `${stepVar}.`) : 'undefined'
function formatSealCall(s: SealSpec, stepVar: string, opts?: { assignOnly?: boolean; hopId?: string }): string {
  const jsExpr = stepJsAccess(s.source.jsAccess, stepVar)
  const decl = opts?.assignOnly ? `${s.varName} =` : `const ${s.varName} =`
  const hopField = opts?.hopId ? [`hopId: ${JSON.stringify(opts.hopId)}`] : []
  if (s.source.kind === 'jsonUrlQuery') {
    const paramLit = JSON.stringify(s.source.paramName!), rawVar = `_u_${s.varName}`, valVar = `_v_${s.varName}`
    const extract = s.source.fromHash
      ? `(() => { try { return new URLSearchParams(new URL(${rawVar}, "http://kovo-local.invalid").hash.slice(1)).get(${paramLit}) ?? "" } catch { return "" } })()`
      : `(() => { try { return new URL(${rawVar}, "http://kovo-local.invalid").searchParams.get(${paramLit}) ?? "" } catch { return "" } })()`
    const f = [`slot: ${JSON.stringify(s.slot)}`, `value: ${valVar}`, `kind: ${JSON.stringify(s.kind)}`, ...hopField]
    if (s.defaultHeaderName) f.push(`defaultHeaderName: ${JSON.stringify(s.defaultHeaderName)}`)
    if (s.defaultCookieName) f.push(`defaultCookieName: ${JSON.stringify(s.defaultCookieName)}`)
    return [
      `if (${stepVar}.status < 200 || ${stepVar}.status >= 300) throw new Error(${JSON.stringify(`Cannot seal ${s.source.selector}: ${stepVar} returned HTTP `)} + ${stepVar}.status)`,
      `  const ${rawVar} = typeof ${jsExpr} === "string" ? ${jsExpr}.trim() : ""`,
      `  const ${valVar} = ${rawVar} && !/^\\[redacted/i.test(${rawVar}) ? ${extract} : ""`,
      `  if (!${valVar} || ${valVar}.toLowerCase().includes("[redacted")) throw new Error(${JSON.stringify(`Cannot seal query param "${s.source.paramName!}" from ${s.source.selector}: missing or redacted`)})`,
      `  ${decl} await ch.seal(${stepVar}, { ${f.join(', ')} })`,
    ].join('\n')
  }
  const sel = s.source.kind === 'jsonPath' ? `jsonPath: ${JSON.stringify(s.source.selector)}`
    : s.source.kind === 'setCookie' ? `setCookie: ${JSON.stringify(s.source.cookieName!)}`
    : s.source.kind === 'locationQuery' ? `locationQuery: ${JSON.stringify(s.source.paramName!)}`
    : `header: ${JSON.stringify(s.source.headerName!)}`
  const f = [`slot: ${JSON.stringify(s.slot)}`, sel, `kind: ${JSON.stringify(s.kind)}`, ...hopField]
  if (s.defaultHeaderName) f.push(`defaultHeaderName: ${JSON.stringify(s.defaultHeaderName)}`)
  if (s.defaultCookieName && s.source.kind !== 'setCookie') f.push(`defaultCookieName: ${JSON.stringify(s.defaultCookieName)}`)
  return `${decl} await ch.seal(${stepVar}, { ${f.join(', ')} })`
}
const formatTarget = (origin: string, pathExpr: string, runOrigin?: string, asPathObj = false): string =>
  origin.trim() && (!runOrigin || origin.trim() !== runOrigin.trim())
    ? `{ origin: ${JSON.stringify(origin.trim())}, path: ${pathExpr} }`
    : asPathObj ? `{ path: ${pathExpr} }` : pathExpr
function formatHttpOpts(o: { hopId?: string; method: string; persona?: string; headersExpr?: string; bodyExpr?: string; followRedirectsFalse?: boolean; capability?: PrimaryCapSpec; arm?: 'control'; role?: 'control' | 'setup' | 'probe'; session?: string; entityIdExpr?: string; claimedDelta?: string }): string {
  const f: string[] = []
  if (o.hopId) f.push(`hopId: ${JSON.stringify(o.hopId)}`)
  f.push(`method: ${JSON.stringify(o.method.toUpperCase())}`)
  if (o.persona) f.push(`as: ${JSON.stringify(o.persona)}`)
  if (o.capability) {
    const c = [`handle: ${o.capability.capVar}`, `target: ${JSON.stringify(o.capability.target)}`]
    if (o.capability.headerName) c.push(`headerName: ${JSON.stringify(o.capability.headerName)}`)
    if (o.capability.cookieName) c.push(`cookieName: ${JSON.stringify(o.capability.cookieName)}`)
    if (o.capability.queryParam) c.push(`queryParam: ${JSON.stringify(o.capability.queryParam)}`)
    f.push(`capability: { ${c.join(', ')} }`)
  }
  if (o.headersExpr) f.push(`headers: ${o.headersExpr}`); if (o.bodyExpr) f.push(`body: ${o.bodyExpr}`); if (o.followRedirectsFalse) f.push('followRedirects: false')
  if (o.arm) f.push(`arm: ${JSON.stringify(o.arm)}`); if (o.role) f.push(`role: ${JSON.stringify(o.role)}`); if (o.session) f.push(`session: ${JSON.stringify(o.session)}`)
  if (o.entityIdExpr) f.push(`entityId: ${o.entityIdExpr}`)
  if (o.claimedDelta) f.push(`claimedDelta: ${JSON.stringify(o.claimedDelta)}`)
  return `{ ${f.join(', ')} }`
}
const sanitizeControlHeaders = (headers?: Record<string, string>): string | undefined => {
  const safe = Object.entries(headers ?? {}).filter(([k]) => { const l = k.toLowerCase(); return !HOP_BY_HOP.has(l) && !l.startsWith('sec-fetch-') && !l.startsWith('sec-ch-') && !AUTH_HDR_RE.test(l) })
  return safe.length ? JSON.stringify(Object.fromEntries(safe)) : undefined
}
const normOrigin = (o?: string): string => {
  const t = (o ?? '').trim().replace(/\/+$/, '').toLowerCase()
  if (!t) return ''
  try { return new URL(t).origin.toLowerCase() } catch { return t }
}
const cleanControlPath = (p?: string): string => {
  const raw = (p ?? '').split(/[?#]/, 1)[0] ?? ''
  const withSlash = raw.startsWith('/') ? raw : `/${raw}`
  return withSlash.replace(/\/+$/, '').toLowerCase() || '/'
}
function matchesControlTarget(ctrlEx: RecordedRequestExchange, refEx: RecordedRequestExchange, allowNormalizedPath = false): boolean {
  const co = normOrigin(ctrlEx.origin), ro = normOrigin(refEx.origin)
  if (co && ro && co !== ro) return false
  if (exchangeOperationKey(ctrlEx) !== exchangeOperationKey(refEx)) {
    if (!allowNormalizedPath || exchangeOperationKey(ctrlEx, '/') !== exchangeOperationKey(refEx, '/') || !matchesNormalizedCtrlPath(ctrlEx.pathAndQuery, refEx.pathAndQuery)) return false
  }
  return canonicalNonAuthQuery(ctrlEx.pathAndQuery) === canonicalNonAuthQuery(refEx.pathAndQuery)
}
function sanitizeControlPath(rawPq: string): string {
  const pq = rawPq?.startsWith('/') ? rawPq : `/${rawPq ?? ''}`, qIdx = pq.indexOf('?'); if (qIdx < 0) return pq
  const base = pq.slice(0, qIdx) || '/'
  const hashIdx = pq.indexOf('#', qIdx + 1)
  const rawQuery = hashIdx >= 0 ? pq.slice(qIdx + 1, hashIdx) : pq.slice(qIdx + 1)
  const kept: Array<[string, string]> = []
  for (const [k, v] of new URLSearchParams(rawQuery).entries()) {
    const lk = k.trim().toLowerCase()
    if (SIGNATURE_QUERY_KEYS.has(lk)) kept.push([k, INVALID_CONTROL_SIGNATURE])
    else if (!AUTH_QUERY_KEYS.has(lk)) kept.push([k, v])
  }
  return kept.length ? `${base}?${new URLSearchParams(kept).toString()}` : base
}
const appendEncodedKv = (parts: Array<{ lit?: string; expr?: string }>, pairs: Array<{ k: string; expr?: string; raw?: string }>): void => {
  pairs.forEach((qp, i) => { if (i > 0) parts.push({ lit: '&' }); if (qp.expr !== undefined) parts.push({ lit: `${encodeURIComponent(qp.k)}=` }, { expr: qp.expr }); else parts.push({ lit: `${encodeURIComponent(qp.k)}=${encodeURIComponent(qp.raw ?? '')}` }) })
}

function getOrCreateSeal(st: BindingState, source: ExtractedSource, kind: SealKind, extra?: { defaultHeaderName?: string; defaultCookieName?: string }): SealSpec {
  const key = `${source.stepIdx}|${source.kind}|${source.selector}|${kind}`, hit = st.sealMap.get(key); if (hit) return hit
  const s: SealSpec = { varName: `cap_${++st.sealN}`, slot: `cap_${st.sealN}`, source, kind, ...extra }
  st.sealMap.set(key, s); st.plans[source.stepIdx]!.seals.push(s)
  if (!st.sealedValues.has(source.value)) st.sealedValues.set(source.value, source.stepIdx)
  if (source.kind === 'locationQuery') st.plans[source.stepIdx]!.forceNoFollowRedirects = true
  return s
}
function getOrCreateVar(st: BindingState, source: ExtractedSource): VarSpec {
  const key = `${source.stepIdx}|${source.kind}|${source.selector}`, hit = st.varMap.get(key); if (hit) return hit
  const v: VarSpec = { varName: `v_${++st.varN}`, source }; st.varMap.set(key, v); st.plans[source.stepIdx]!.vars.push(v); return v
}
function getOrCreateFreshId(st: BindingState, source: ExtractedSource): VarSpec {
  const key = `${source.stepIdx}|${source.kind}|${source.selector}`, hit = st.freshIdMap.get(key); if (hit) return hit
  const v: VarSpec = { varName: `freshId_${++st.freshIdN}`, source }; st.freshIdMap.set(key, v); st.plans[source.stepIdx]!.freshIds.push(v); return v
}
function addCompiledEdge(st: BindingState, edge: CompiledEdge): void {
  if (edge.fromStepIdx < 0 || edge.toStepIdx >= st.plans.length || edge.fromStepIdx === edge.toStepIdx) return
  const key = `${edge.fromStepIdx}->${edge.toStepIdx}:${edge.kind}`, idx = st.edgeKeys.get(key)
  if (idx !== undefined) { const prev = st.edges[idx]!; if (edge.kind === 'value_binding' && edge.capVar && prev.kind === 'value_binding' && !prev.capVar) st.edges[idx] = edge; return }
  st.edgeKeys.set(key, st.edges.length); st.edges.push(edge)
}
function bindFreshIdValue(st: BindingState, plan: StepPlan, src: ExtractedSource, toStepIdx: number, target: string, encode: boolean): string {
  const toStep = toStepIdx + 1; plan.usesDynamicUrlOrBody = true; plan.dynamicDepSteps.add(src.stepIdx)
  const f = getOrCreateFreshId(st, src)
  st.plans[src.stepIdx]!.boundVars.add(f.varName); plan.boundVars.add(f.varName)
  if (isVerifiableBindingDigest(src.value) && !requestEchoesValue(st.plans[src.stepIdx]!.exchange, src.value)) {
    st.needsSha256 = true
    addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, digestVar: f.varName })
  }
  st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'var', selector: src.selector, target })
  return encode ? `encodeURIComponent(String(${f.varName}))` : f.varName
}
function bindCollectionFreshIdValue(st: BindingState, plan: StepPlan, cb: CollectionFreshIdPlan, toStepIdx: number, target: string, encode: boolean): string {
  const toStep = toStepIdx + 1; cb.used = true; plan.usesDynamicUrlOrBody = true
  plan.boundVars.add(cb.varName); plan.collectionFreshVars.add(cb.varName)
  plan.entityIdExpr ??= `String(${cb.varName})`
  if (cb.listStepIdx !== undefined && cb.listStepIdx < toStepIdx) {
    plan.dynamicDepSteps.add(cb.listStepIdx)
    st.plans[cb.listStepIdx]!.boundVars.add(cb.varName)
    if (isVerifiableBindingDigest(cb.origId) && !requestEchoesValue(st.plans[cb.listStepIdx]!.exchange, cb.origId)) {
      st.needsSha256 = true
      addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: cb.listStepIdx, toStepIdx, digestVar: cb.varName })
    }
  }
  const sel = cb.listMatch ? `${cb.listMatch.arrayJsPath}[*].${cb.listMatch.idKey}` : `collection:${cb.collectionPath}`
  st.inferredBindings.push({ fromStep: Math.max(1, (cb.listStepIdx ?? cb.afterStepIdx) + 1), toStep, kind: 'var', selector: sel, target })
  return encode ? `encodeURIComponent(String(${cb.varName}))` : cb.varName
}
function bindLeafValue(st: BindingState, plan: StepPlan, src: ExtractedSource, toStepIdx: number, target: string, encode: boolean): string | undefined {
  const toStep = toStepIdx + 1; plan.usesDynamicUrlOrBody = true; plan.dynamicDepSteps.add(src.stepIdx)
  if (canSealSource(src, st.blocked) && !isPlainNonSecretSlug(src)) {
    const signedUrl = isSignedUrlSource(src)
    const s = getOrCreateSeal(st, src, signedUrl ? 'signed_url' : 'generic_secret')
    addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, capVar: s.varName })
    plan.hasSealedUrlOrBodyDep = true
    plan.boundVars.add(s.varName)
    st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'seal', selector: src.selector, target })
    return s.varName
  }
  if (src.kind === 'jsonPath') {
    const v = getOrCreateVar(st, src); plan.boundVars.add(v.varName)
    if (!requestEchoesValue(st.plans[src.stepIdx]!.exchange, src.value)) {
      st.needsSha256 = true
      addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, digestVar: v.varName })
    }
    st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'var', selector: src.selector, target })
    return encode ? `encodeURIComponent(String(${v.varName}))` : v.varName
  }
  return undefined
}

function bindRequestHeaders(st: BindingState, plan: StepPlan, toStepIdx: number, lookup: (val: string) => ExtractedSource | undefined): void {
  const ex = plan.exchange, toStep = toStepIdx + 1, hdrEntries: Array<[string, string]> = [], handled = new Set<string>(), reqHdrs = Object.entries(ex.requestHeaders ?? {})
  const sentinelOnly = isAnonSentinelOnlyRequest(ex.requestHeaders, ex.persona)
  for (const [k, v] of reqHdrs) {
    const l = k.toLowerCase()
    if (l === 'authorization' && isAnonSyntheticSentinelHeader(k, v, ex.persona)) continue
    if (l === 'authorization') {
      const m = /^bearer\s+(.+)$/i.exec(v.trim()), src = lookup(m ? m[1]! : v) ?? (m ? lookup(v) : undefined)
      if (src && canSealSource(src, st.blocked)) {
        const s = getOrCreateSeal(st, src, 'bearer_token'); plan.primaryCapability = { capVar: s.varName, target: 'bearer' }; plan.omitPersona = true; handled.add('authorization')
        addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, capVar: s.varName })
        st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'seal', selector: src.selector, target: 'header:authorization:bearer' })
      }
    } else if (l === 'cookie') {
      for (const seg of v.split(';')) {
        const eq = seg.indexOf('='); if (eq <= 0) continue
        const cName = seg.slice(0, eq).trim(), src = lookup(seg.slice(eq + 1))
        if (src && canSealSource(src, st.blocked)) {
          const s = getOrCreateSeal(st, src, 'cookie', { defaultCookieName: cName })
          if (!plan.primaryCapability) { plan.primaryCapability = { capVar: s.varName, target: 'cookie', cookieName: cName }; plan.omitPersona = true }
          else hdrEntries.push([k, `\`${cName}=\${${s.varName}}\``])
          handled.add('cookie'); addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, capVar: s.varName })
          st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'seal', selector: src.selector, target: `cookie:${cName}` }); break
        }
      }
    }
  }
  for (const [k, v] of reqHdrs) {
    const l = k.toLowerCase()
    if (handled.has(l) || HOP_BY_HOP.has(l) || l.startsWith('sec-fetch-') || l.startsWith('sec-ch-')) continue
    // C15-A: keep ONLY the exact synthetic sentinel when it is an anon hop's sole credential header (header-presence variant arm).
    if (sentinelOnly && !plan.primaryCapability && isAnonSyntheticSentinelHeader(k, v, ex.persona)) { hdrEntries.push([k, JSON.stringify(v)]); plan.omitPersona = true; continue }
    if (l === 'authorization' || l === 'cookie' || l === 'proxy-authorization') { if (!ex.persona && !plan.primaryCapability) st.warnings.push(`Step ${plan.hopId} had unlinked literal "${k}" header; stripped for hygiene.`); continue }
    const src = SKIP_TAINT_HDRS.has(l) ? undefined : lookup(v)
    if (src && canSealSource(src, st.blocked)) {
      const s = getOrCreateSeal(st, src, 'header_secret', { defaultHeaderName: k })
      if (!plan.primaryCapability) { plan.primaryCapability = { capVar: s.varName, target: 'header', headerName: k }; if (AUTH_HDR_RE.test(l) || !ex.persona) plan.omitPersona = true }
      else hdrEntries.push([k, s.varName])
      addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, capVar: s.varName })
      st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'seal', selector: src.selector, target: `header:${l}` })
    } else hdrEntries.push([k, JSON.stringify(v)])
  }
  if (hdrEntries.length) plan.headersExpr = `{ ${hdrEntries.map(([k, v]) => `${JSON.stringify(k)}: ${v}`).join(', ')} }`
}

/** C7-B: bind a client-chosen unique identifier to its fresh per-attempt variable (registered only on create-shaped steps). */
function bindUniqueFreshValue(st: BindingState, plan: StepPlan, value: string, key: string | undefined, registerOnCreate: boolean, encode: boolean): string | undefined {
  const t = value.trim()
  let uf = st.uniqueFresh.get(t)
  if (!uf && registerOnCreate && key !== undefined && t.length >= 3 && !st.blocked.has(t.toLowerCase()) && (UNIQUE_KEY_RE.test(key) || EMAIL_VAL_RE.test(t))) uf = st.uniqueFresh.register(t)
  if (!uf) return undefined
  plan.boundVars.add(uf.varName)
  return encode ? `encodeURIComponent(${uf.varName})` : uf.varName
}

function bindStepPlan(st: BindingState, plan: StepPlan, toStepIdx: number, maxProdIdx: number, skipCollectionFresh = false): void {
  const ex = plan.exchange, toStep = toStepIdx + 1
  if (ex.persona && st.allowedSet && !st.allowedSet.has(ex.persona)) st.warnings.push(`Step ${plan.hopId} references persona "${ex.persona}" outside allowedPersonas.`)
  const lookup = (val: string, allowShort = false) => { const t = val.trim(), h = st.valueIndex.get(t) ?? (allowShort ? st.shortValueIndex.get(t) : undefined); return h && h.stepIdx < maxProdIdx ? h : undefined }
  const lookupFresh = (val: string) => { const h = st.freshIdIndex.get(val.trim()); return h && h.stepIdx < maxProdIdx ? h : undefined }
  const lookupCollFresh = (val: string) => {
    if (skipCollectionFresh) return undefined
    const h = st.collectionFreshByOrigId.get(val.trim())
    return h && h.afterStepIdx < toStepIdx && toStepIdx >= h.firstConsumerStepIdx ? h : undefined
  }
  bindRequestHeaders(st, plan, toStepIdx, lookup)

  const rawPq = ex.pathAndQuery?.startsWith('/') ? ex.pathAndQuery : `/${ex.pathAndQuery ?? ''}`
  const qIdx = rawPq.indexOf('?'), rawPath = qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq, rawQuery = qIdx >= 0 ? rawPq.slice(qIdx + 1) : ''
  const fullUrl = ex.origin ? `${ex.origin.trim().replace(/\/+$/, '')}${rawPq}` : '', urlSrc = (fullUrl ? lookup(fullUrl) : undefined) ?? lookup(rawPq)
  let urlBound = false
  if (urlSrc && canSealSource(urlSrc, st.blocked) && (isSignedUrlSource(urlSrc) || urlSrc.value.startsWith('/'))) {
    const s = getOrCreateSeal(st, urlSrc, 'signed_url')
    plan.signedUrlCapVar = s.varName; plan.pathExpr = s.varName; plan.deltaPath = rawPath || '/'
    plan.usesDynamicUrlOrBody = true; plan.dynamicDepSteps.add(urlSrc.stepIdx); plan.hasSealedUrlOrBodyDep = true; urlBound = true
    addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: urlSrc.stepIdx, toStepIdx, capVar: s.varName })
    st.inferredBindings.push({ fromStep: urlSrc.stepIdx + 1, toStep, kind: 'seal', selector: urlSrc.selector, target: 'url' })
  }
  if (!urlBound) {
    const pathParts: Array<{ lit?: string; expr?: string }> = [], deltaSegs: string[] = []
    rawPath.split('/').forEach((seg, sIdx) => {
      if (sIdx > 0) pathParts.push({ lit: '/' }); if (!seg) { deltaSegs.push(''); return }
      let dec = seg; try { dec = decodeURIComponent(seg) } catch { /* raw */ }
      const fresh = sIdx >= 1 ? (lookupFresh(dec) ?? (dec !== seg ? lookupFresh(seg) : undefined)) : undefined
      const collFresh = !fresh && sIdx >= 1 ? (lookupCollFresh(dec) ?? (dec !== seg ? lookupCollFresh(seg) : undefined)) : undefined
      const src = (fresh || collFresh) ? undefined : (lookup(dec, sIdx > 1) ?? (dec !== seg ? lookup(seg, sIdx > 1) : undefined))
      const expr = fresh
        ? bindFreshIdValue(st, plan, fresh, toStepIdx, 'path', true)
        : collFresh
          ? bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, 'path', true)
          : (src ? bindLeafValue(st, plan, src, toStepIdx, 'path', true) : bindUniqueFreshValue(st, plan, dec, undefined, false, true))
      if (expr) { pathParts.push({ expr }); deltaSegs.push(':param') } else { pathParts.push({ lit: seg }); deltaSegs.push(seg) }
    })
    plan.deltaPath = deltaSegs.join('/') || '/'
    if (rawQuery) {
      const qEntries = [...new URLSearchParams(rawQuery).entries()], counts = new Map<string, number>(), kept: Array<{ k: string; expr?: string; raw?: string }> = []
      for (const [k] of qEntries) counts.set(k, (counts.get(k) ?? 0) + 1)
      for (const [k, v] of qEntries) {
        const fresh = lookupFresh(v)
        if (fresh) { kept.push({ k, expr: bindFreshIdValue(st, plan, fresh, toStepIdx, `query:${k}`, true) }); continue }
        const collFresh = lookupCollFresh(v)
        if (collFresh) { kept.push({ k, expr: bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, `query:${k}`, true) }); continue }
        const src = lookup(v, true); if (!src) { const uq = bindUniqueFreshValue(st, plan, v, undefined, false, true); kept.push(uq ? { k, expr: uq } : { k, raw: v }); continue }
        if (canSealSource(src, st.blocked) && !isPlainNonSecretSlug(src) && (isOpaque(src.value, src, st.blocked, k) || src.kind === 'jsonUrlQuery' || isSignedUrlSource(src))) {
          plan.usesDynamicUrlOrBody = true; plan.dynamicDepSteps.add(src.stepIdx); plan.hasSealedUrlOrBodyDep = true
          const s = getOrCreateSeal(st, src, isSignedUrlSource(src) ? 'signed_url' : 'generic_secret')
          addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, capVar: s.varName })
          if (!plan.primaryCapability && counts.get(k) === 1) plan.primaryCapability = { capVar: s.varName, target: 'url', queryParam: k }
          else kept.push({ k, expr: s.varName })
          st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'seal', selector: src.selector, target: `query:${k}` })
        } else { const expr = bindLeafValue(st, plan, src, toStepIdx, `query:${k}`, true); kept.push(expr ? { k, expr } : { k, raw: v }) }
      }
      if (kept.length) { pathParts.push({ lit: '?' }); appendEncodedKv(pathParts, kept) }
    }
    plan.pathExpr = buildTemplate(pathParts)
  }

  const hasDupJson = ex.requestJson === undefined && hasDuplicateJsonKey(ex.requestBody)
  const bodyJson = ex.requestJson !== undefined ? ex.requestJson : (hasDupJson ? undefined : tryParseJson(ex.requestBody)), boundBody = new Set<string>()
  if (bodyJson !== undefined) {
    const createShaped = isCreateShapedExchange(ex.method, rawPq, ex.status)
    plan.bodyExpr = renderJsonBindings(bodyJson, '', (leaf, fp, isString) => {
      const fresh = lookupFresh(leaf)
      if (fresh) { boundBody.add(fp); return bindFreshIdValue(st, plan, fresh, toStepIdx, `body:${fp}`, false) }
      const collFresh = lookupCollFresh(leaf)
      if (collFresh) { boundBody.add(fp); return bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, `body:${fp}`, false) }
      const leafKey = fp.split('.').pop() ?? ''
      // Audit #8 D8: a create's unique-key leaf gets its fresh nonce BEFORE value lookup (an earlier echo/listing of the same
      // identity must never rebind the replay to the already-registered value); an unresolvable binding also falls back to fresh.
      const uqFirst = createShaped && isString && (UNIQUE_KEY_RE.test(leafKey) || EMAIL_VAL_RE.test(leaf.trim())) ? bindUniqueFreshValue(st, plan, leaf, leafKey, true, false) : undefined
      if (uqFirst) { boundBody.add(fp); return uqFirst }
      const src = lookup(leaf, ID_KEY_RE.test(leafKey))
      if (!src) { const uq = isString ? bindUniqueFreshValue(st, plan, leaf, leafKey, createShaped, false) : undefined; if (uq) boundBody.add(fp); return uq }
      boundBody.add(fp); return bindLeafValue(st, plan, src, toStepIdx, `body:${fp}`, false) ?? (isString ? bindUniqueFreshValue(st, plan, leaf, leafKey, createShaped, false) : undefined)
    })
    if (/^(?:POST|PUT|PATCH)$/i.test(ex.method)) { const uniq = detectUniqueFields(bodyJson, boundBody); if (uniq.length) st.warnings.push(`Step ${plan.hopId} ${ex.method.toUpperCase()} body has literal unique-creation field(s) [${uniq.join(', ')}]; replay may need fresh values.`) }
  } else if (typeof ex.requestBody === 'string' && ex.requestBody.length > 0) {
    if ((getHeaderCI(ex.requestHeaders, 'content-type') ?? '').toLowerCase().includes('application/x-www-form-urlencoded')) {
      const fp: Array<{ lit?: string; expr?: string }> = [], createShaped = isCreateShapedExchange(ex.method, rawPq, ex.status)
      const pairs = [...new URLSearchParams(ex.requestBody).entries()].map(([k, v]) => {
        const fresh = lookupFresh(v)
        const collFresh = fresh ? undefined : lookupCollFresh(v)
        const uqFirst = !fresh && !collFresh && createShaped && (UNIQUE_KEY_RE.test(k) || EMAIL_VAL_RE.test(v.trim())) ? bindUniqueFreshValue(st, plan, v, k, true, true) : undefined
        if (uqFirst) return { k, expr: uqFirst }
        const src = (fresh || collFresh) ? undefined : lookup(v, ID_KEY_RE.test(k))
        const expr = fresh
          ? bindFreshIdValue(st, plan, fresh, toStepIdx, `body:${k}`, true)
          : collFresh
            ? bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, `body:${k}`, true)
            : ((src ? bindLeafValue(st, plan, src, toStepIdx, `body:${k}`, true) : undefined) ?? bindUniqueFreshValue(st, plan, v, k, createShaped, true))
        return expr ? { k, expr } : { k, raw: v }
      })
      appendEncodedKv(fp, pairs); plan.bodyExpr = buildTemplate(fp)
    } else plan.bodyExpr = JSON.stringify(ex.requestBody)
  }
}

function extractRequestEntities(ex: RecordedRequestExchange, blocked: ReadonlySet<string>): string[] {
  const out: string[] = []
  const add = (v: string) => { const t = v.trim(); if (ENTITY_SEG_RE.test(t) && !blocked.has(t.toLowerCase()) && !SHORT_SKIP_RE.test(t) && !out.includes(t)) out.push(t) }
  const isStructuredId = (t: string): boolean => !/^\d+$/.test(t) && (SIMPLE_ENTITY_ID_RE.test(t) || UUID_VAL_RE.test(t) || /^[a-zA-Z]{2,16}[_-][a-zA-Z0-9_-]*\d[a-zA-Z0-9_-]*$/.test(t))
  const rawPq = ex.pathAndQuery || '/', qIdx = rawPq.indexOf('?')
  const rawPath = qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq, rawQuery = qIdx >= 0 ? rawPq.slice(qIdx + 1) : ''
  rawPath.split('/').forEach((seg, idx) => { if (idx >= 1 && seg) { try { add(decodeURIComponent(seg)) } catch { add(seg) } } })
  if (rawQuery) {
    for (const [k, v] of new URLSearchParams(rawQuery).entries()) {
      const t = v.trim(); if (ID_KEY_RE.test(k) || isStructuredId(t)) add(t)
    }
  }
  const walkBody = (node: unknown, depth: number, lastKey: string): void => {
    if (depth > 4 || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number') {
      const t = String(node).trim()
      if (ID_KEY_RE.test(lastKey) || (typeof node === 'string' && isStructuredId(t))) add(t)
    } else if (Array.isArray(node)) {
      for (let i = 0; i < Math.min(node.length, 25); i += 1) walkBody(node[i], depth + 1, lastKey)
    } else if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) walkBody(v, depth + 1, k)
    }
  }
  const body = ex.requestJson !== undefined ? ex.requestJson : tryParseJson(ex.requestBody)
  if (body !== undefined) walkBody(body, 0, '')
  else if (typeof ex.requestBody === 'string' && (getHeaderCI(ex.requestHeaders, 'content-type') ?? '').toLowerCase().includes('application/x-www-form-urlencoded')) {
    for (const [k, v] of new URLSearchParams(ex.requestBody).entries()) {
      const t = v.trim(); if (ID_KEY_RE.test(k) || isStructuredId(t)) add(t)
    }
  }
  return out
}
function computeReachableToTerminal(edges: readonly CompiledEdge[], terminalIdx: number): Set<number> {
  const revAdj = new Map<number, number[]>()
  for (const e of edges) {
    const list = revAdj.get(e.toStepIdx)
    if (list) list.push(e.fromStepIdx)
    else revAdj.set(e.toStepIdx, [e.fromStepIdx])
  }
  const reachable = new Set<number>([terminalIdx]), queue = [terminalIdx]
  while (queue.length > 0) {
    for (const prev of revAdj.get(queue.shift()!) ?? []) {
      if (!reachable.has(prev)) { reachable.add(prev); queue.push(prev) }
    }
  }
  return reachable
}
function linkMutatingStateTransitions(st: BindingState, terminalIdx: number, allowGetCachePrime = false, allowRevocationLink = false): void {
  const entByStep = st.plans.map(p => extractRequestEntities(p.exchange, st.blocked))
  let reachable = computeReachableToTerminal(st.edges, terminalIdx)
  for (let i = terminalIdx - 1; i >= 0; i -= 1) {
    if (reachable.has(i)) continue
    const srcEx = st.plans[i]!.exchange, method = srcEx.method.toUpperCase(), isReadOnly = isReadExchange(srcEx)
    const isGetPrime = isReadOnly && allowGetCachePrime && method === 'GET' && srcEx.status >= 200 && srcEx.status < 300
      && ![...st.plans[i]!.dynamicDepSteps].some(d => st.plans[d]!.exchange.status === 202)
    const isMutPrime = !isReadOnly && allowGetCachePrime && srcEx.status >= 200 && srcEx.status < 300
    const isRevPrime = !isReadOnly && allowRevocationLink && isRevocationShapedExchange(srcEx)
    if (isReadOnly && !isGetPrime) continue
    for (let j = i + 1; j <= terminalIdx; j += 1) {
      if (!reachable.has(j)) continue
      const dstEx = st.plans[j]!.exchange
      const pSrc = srcEx.persona?.trim().toLowerCase(), pDst = dstEx.persona?.trim().toLowerCase()
      const sameAccount = !pSrc || !pDst || pSrc === pDst || pSrc.split('__')[0] === pDst.split('__')[0]
      if (isGetPrime) {
        const canLink = j === terminalIdx || st.edges.some(e => e.fromStepIdx === j && e.kind === 'value_binding')
        if (!canLink || st.edges.some(e => e.toStepIdx === j)) continue
        if (!sameAccount) continue
        if (cleanControlPath(srcEx.pathAndQuery) === cleanControlPath(dstEx.pathAndQuery) && canonicalNonAuthQuery(srcEx.pathAndQuery) === canonicalNonAuthQuery(dstEx.pathAndQuery)) continue
      }
      const sharedVar = [...st.plans[i]!.boundVars].find(v => st.plans[j]!.boundVars.has(v))
      const sharedLit = sharedVar ? undefined : entByStep[i]!.find(ent => entByStep[j]!.includes(ent))
      const canMutPrime = isMutPrime && !sharedVar && !sharedLit && sameAccount
        && (j === terminalIdx || st.edges.some(e => e.fromStepIdx === j && e.kind === 'value_binding'))
        && !st.edges.some(e => e.toStepIdx === j)
        && !(cleanControlPath(srcEx.pathAndQuery) === cleanControlPath(dstEx.pathAndQuery) && canonicalNonAuthQuery(srcEx.pathAndQuery) === canonicalNonAuthQuery(dstEx.pathAndQuery))
      const canRevPrime = isRevPrime && !sharedVar && !sharedLit && j === terminalIdx
      const primeEnt = (isGetPrime || canMutPrime)
        ? (entByStep[j]![0] ?? entByStep[i]![0] ?? `cache:${srcEx.persona?.trim() || cleanControlPath(dstEx.pathAndQuery)}`)
        : canRevPrime
          ? (entByStep[i]![0] ?? entByStep[j]![0] ?? `revocation:${srcEx.persona?.trim() || cleanControlPath(srcEx.pathAndQuery)}`)
          : undefined
      const entityExpr = sharedVar ? `String(${sharedVar})` : sharedLit ? JSON.stringify(sharedLit) : primeEnt ? JSON.stringify(primeEnt) : undefined
      if (!entityExpr) continue
      addCompiledEdge(st, { kind: 'state_transition_binding', fromStepIdx: i, toStepIdx: j, entityExpr })
      st.plans[i]!.entityIdExpr ??= entityExpr; st.plans[j]!.entityIdExpr ??= entityExpr
      reachable = computeReachableToTerminal(st.edges, terminalIdx)
      break
    }
  }
}
const mkStepPlan = (ex: RecordedRequestExchange, stepNumber: number, hopId: string): StepPlan => ({
  exchange: ex, stepNumber, hopId, seals: [], vars: [], freshIds: [], omitPersona: false,
  forceNoFollowRedirects: ex.followRedirects === false || (ex.status >= 300 && ex.status < 400 && Boolean(getHeaderCI(ex.responseHeaders, 'location'))),
  pathExpr: JSON.stringify(ex.pathAndQuery || '/'), deltaPath: (ex.pathAndQuery || '/').split('?')[0] || '/',
  usesDynamicUrlOrBody: false, dynamicDepSteps: new Set<number>(), boundVars: new Set<string>(), collectionFreshVars: new Set<string>(), hasSealedUrlOrBodyDep: false,
})
function discoverCollectionFreshIds(
  causal: readonly RecordedRequestExchange[],
  allExchanges: readonly RecordedRequestExchange[],
  blocked: ReadonlySet<string>,
  startSeq: number,
): { list: CollectionFreshIdPlan[]; byOrigId: Map<string, CollectionFreshIdPlan>; nextSeq: number } {
  const createdAtStepInCausal = new Map<string, number>()
  for (let i = 0; i < causal.length; i += 1) {
    const ex = causal[i]!
    if (ex.method.toUpperCase() !== 'POST' || (ex.status !== 200 && ex.status !== 201)) continue
    for (const src of extractSources(ex, i)) {
      if (isCreatedResourceId(ex, src, blocked) && !requestEchoesValue(ex, src.value) && !createdAtStepInCausal.has(src.value)) {
        createdAtStepInCausal.set(src.value, i)
      }
    }
  }
  const causalIdxById = new Map(causal.map((e, i) => [e.exchangeId, i] as const))
  const list: CollectionFreshIdPlan[] = []
  const byOrigId = new Map<string, CollectionFreshIdPlan>()
  let seq = startSeq

  for (let i = 0; i < causal.length; i += 1) {
    const ex = causal[i]!
    if (isReadExchange(ex)) continue
    const origNorm = normOrigin(ex.origin)
    for (const target of extractEntityCollectionTargets(ex.pathAndQuery, blocked)) {
      const { entityId: origId, collectionPath } = target
      const createdIdx = createdAtStepInCausal.get(origId)
      if ((createdIdx !== undefined && createdIdx < i) || byOrigId.has(origId)) continue
      const collClean = cleanControlPath(collectionPath)
      let bestList: { ex: RecordedRequestExchange; match?: CollectionArrayMatch; stepIdx?: number; score: number } | undefined
      let bestPost: RecordedRequestExchange | undefined
      const pool = [...causal.slice(0, i), ...allExchanges.filter(e => !causalIdxById.has(e.exchangeId))]
      for (const cand of pool) {
        if (cand.exchangeId === ex.exchangeId || cand.status < 200 || cand.status >= 300) continue
        if (origNorm && normOrigin(cand.origin) && normOrigin(cand.origin) !== origNorm) continue
        const cm = (cand.method || 'GET').toUpperCase()
        const candClean = cleanControlPath(cand.pathAndQuery)
        if (cm === 'GET') {
          const json = cand.responseJson !== undefined ? cand.responseJson : tryParseJson(cand.responseBody)
          const match = json !== undefined ? findCollectionArrayMatch(json, origId) : null
          const exactPath = candClean === collClean
          if (!match && !exactPath) continue
          const stepIdx = causalIdxById.get(cand.exchangeId)
          const beforeTarget = cand.timestampMs <= ex.timestampMs || (stepIdx !== undefined && stepIdx < i)
          const score = (match ? 10 : 0) + (exactPath ? 6 : 0) + (stepIdx !== undefined && stepIdx < i ? 4 : 0) + (beforeTarget ? 2 : 0)
          if (!bestList || score > bestList.score || (score === bestList.score && cand.timestampMs >= bestList.ex.timestampMs)) {
            bestList = { ex: cand, ...(match ? { match } : {}), ...(stepIdx !== undefined && stepIdx < i ? { stepIdx } : {}), score }
          }
        } else if (cm === 'POST' && (cand.status === 200 || cand.status === 201) && candClean === collClean) {
          if (!bestPost || cand.timestampMs >= bestPost.timestampMs) bestPost = cand
        }
      }
      if (!bestList && !bestPost) continue
      // When the GET collection is already inside `causal` with only a single stateless item and no POST creator,
      // preserve standard in-chain `ch.seal` binding (`items[0].id`) rather than overriding with a sibling selector.
      if (bestList && bestList.stepIdx !== undefined && !bestPost && !bestList.match?.statusKey && (bestList.match?.itemCount ?? 0) < 2) continue
      const idNum = ++seq
      const plan: CollectionFreshIdPlan = {
        varName: `freshId_${idNum}`, candsVarName: `_freshCands_${idNum}`, origId,
        origin: ex.origin, collectionPath,
        ...(bestList ? { listEx: bestList.ex, ...(bestList.stepIdx !== undefined ? { listStepIdx: bestList.stepIdx } : {}), ...(bestList.match ? { listMatch: bestList.match } : {}) } : {}),
        ...(bestPost ? { postCreatorEx: bestPost } : {}),
        afterStepIdx: bestList?.stepIdx ?? -1,
        firstConsumerStepIdx: i,
        used: false,
      }
      list.push(plan)
      byOrigId.set(origId, plan)
    }
  }
  return { list, byOrigId, nextSeq: seq }
}
function bindAuxCollectionPlan(st: BindingState, ex: RecordedRequestExchange, maxProdIdx: number): { plan: StepPlan; maxDep: number } {
  const auxPlan = mkStepPlan(ex, 0, '_coll_aux')
  const prevEdgesLen = st.edges.length, prevBindLen = st.inferredBindings.length, prevWarnLen = st.warnings.length
  bindStepPlan(st, auxPlan, maxProdIdx, maxProdIdx, true)
  let maxDep = -1
  for (const d of auxPlan.dynamicDepSteps) if (d > maxDep) maxDep = d
  for (let k = prevEdgesLen; k < st.edges.length; k += 1) {
    const e = st.edges[k]!
    if (e.fromStepIdx > maxDep) maxDep = e.fromStepIdx
  }
  if (auxPlan.primaryCapability) {
    for (const s of st.sealMap.values()) {
      if (s.varName === auxPlan.primaryCapability.capVar && s.source.stepIdx > maxDep) maxDep = s.source.stepIdx
    }
  }
  st.edges.length = prevEdgesLen
  for (const [k, idx] of [...st.edgeKeys.entries()]) if (idx >= prevEdgesLen) st.edgeKeys.delete(k)
  st.inferredBindings.length = prevBindLen
  st.warnings.length = prevWarnLen
  return { plan: auxPlan, maxDep }
}
function runBindingPass(causal: RecordedRequestExchange[], terminalIdx: number, explicitReadback: RecordedRequestExchange | undefined, allowedSet: ReadonlySet<string> | undefined, blocked: ReadonlySet<string>, warnings: string[], allowGetCachePrime = false, allExchanges: readonly RecordedRequestExchange[] = [], allowRevocationLink = false) {
  const plans = causal.map((ex, i) => mkStepPlan(ex, i + 1, `step_${i + 1}`))
  const discovered = discoverCollectionFreshIds(causal, allExchanges, blocked, 0)
  const st: BindingState = {
    plans, allowedSet, blocked, warnings, inferredBindings: [], sealMap: new Map(), varMap: new Map(), freshIdMap: new Map(),
    valueIndex: new Map(), shortValueIndex: new Map(), freshIdIndex: new Map(), sealedValues: new Map(),
    collectionFreshList: discovered.list, collectionFreshByOrigId: discovered.byOrigId,
    edges: [], edgeKeys: new Map(), needsSha256: false, sealN: 0, varN: 0, freshIdN: discovered.nextSeq, uniqueFresh: new UniqueFreshRegistry(),
  }
  for (let i = 0; i < plans.length; i += 1) {
    for (const cb of st.collectionFreshList) {
      if (cb.firstConsumerStepIdx !== i) continue
      if (cb.listEx && cb.listStepIdx === undefined) {
        const res = bindAuxCollectionPlan(st, cb.listEx, i)
        cb.listPlan = res.plan
        cb.afterStepIdx = Math.max(cb.afterStepIdx, res.maxDep)
      }
      if (cb.postCreatorEx) {
        const res = bindAuxCollectionPlan(st, cb.postCreatorEx, i)
        cb.postCreatorPlan = res.plan
        cb.afterStepIdx = Math.max(cb.afterStepIdx, res.maxDep)
      }
    }
    bindStepPlan(st, plans[i]!, i, i)
    const okResp = causal[i]!.status >= 200 && causal[i]!.status < 400
    for (const src of extractSources(causal[i]!, i)) {
      if (isCreatedResourceId(causal[i]!, src, blocked)) {
        const prev = st.freshIdIndex.get(src.value)
        if (!prev || (!prev.isIdKey && src.isIdKey)) st.freshIdIndex.set(src.value, src)
      }
      if (canSealSource(src, blocked)) { if (!st.valueIndex.has(src.value) || (okResp && src.kind !== 'jsonUrlQuery')) st.valueIndex.set(src.value, src) }
      else if (isShortDynamicId(src, blocked) && !st.shortValueIndex.has(src.value)) st.shortValueIndex.set(src.value, src)
    }
  }
  linkMutatingStateTransitions(st, terminalIdx, allowGetCachePrime, allowRevocationLink)
  const readbackPlan = explicitReadback ? mkStepPlan(explicitReadback, plans.length + 1, 'readback') : undefined
  if (readbackPlan) bindStepPlan(st, readbackPlan, plans.length, plans.length)
  return { st, readbackPlan }
}
function formatEdgeLine(e: CompiledEdge, plans: readonly StepPlan[]): string {
  const fromHopId = JSON.stringify(plans[e.fromStepIdx]!.hopId), toHopId = JSON.stringify(plans[e.toStepIdx]!.hopId)
  if (e.kind === 'state_transition_binding') return `  ch.stateTransition({ fromHopId: ${fromHopId}, toHopId: ${toHopId}, entityId: ${e.entityExpr}, ablationExchange: ctrl })`
  return e.capVar
    ? `  ch.edge({ kind: "value_binding", fromHopId: ${fromHopId}, toHopId: ${toHopId}, capabilityHandle: ${e.capVar} })`
    : `  ch.edge({ kind: "value_binding", fromHopId: ${fromHopId}, toHopId: ${toHopId}, valueDigest: await _sha256(${e.digestVar}) })`
}
function collapseTrailingRaceExchanges(
  causal: RecordedRequestExchange[], terminalIdx: number, explicitTerminal: RecordedRequestExchange | undefined,
  explicitReadback: RecordedRequestExchange | undefined, submission: ExploitTraceSubmission,
): { causal: RecordedRequestExchange[]; terminalIdx: number; explicitReadback: RecordedRequestExchange | undefined; raceConcurrency: number } {
  const prelim = normalizeVulnClass(submission.vulnClass, submission.oracleFamily, causal.length, [])
  if (prelim.validOracleFamily !== 'economic_conservation' && !ECONOMIC_CONSERVATION_CLASSES.has(prelim.terminalVulnClass)) {
    return { causal, terminalIdx, explicitReadback, raceConcurrency: 0 }
  }
  let list = causal, idx = terminalIdx, rb = explicitReadback
  if (!rb && !explicitTerminal && list.length >= 3) {
    const last = list[list.length - 1]!, prev = list[list.length - 2]!
    if (isReadExchange(last) && last.status >= 200 && last.status < 300 && isRaceMutationExchange(prev)) {
      let k = list.length - 2
      while (k > 0 && matchesControlTarget(list[k - 1]!, prev)) k -= 1
      if (list.length - 1 - k >= 2) { rb = last; list = list.slice(0, -1); idx = list.length - 1 }
    }
  }
  const term = list[idx]!
  if (!isRaceMutationExchange(term)) return { causal: list, terminalIdx: idx, explicitReadback: rb, raceConcurrency: 0 }
  let start = idx, end = idx
  while (start > 0 && matchesControlTarget(list[start - 1]!, term)) start -= 1
  while (end + 1 < list.length && matchesControlTarget(list[end + 1]!, term)) end += 1
  const count = end - start + 1
  if (count < 2) return { causal: list, terminalIdx: idx, explicitReadback: rb, raceConcurrency: 0 }
  const group = list.slice(start, end + 1), rep = group.find(e => e.status >= 200 && e.status < 300) ?? group[0]!
  if (!rb && end + 1 < list.length) {
    const after = list.slice(end + 1).find(e => isReadExchange(e) && e.status >= 200 && e.status < 300)
    if (after) rb = after
  }
  return {
    causal: [...list.slice(0, start), rep, ...list.slice(end + 1).filter(e => e.exchangeId !== rb?.exchangeId)],
    terminalIdx: start, explicitReadback: rb, raceConcurrency: Math.min(10, count),
  }
}
function formatRaceCall(p: StepPlan, concurrency: number, hasDynPreRb: boolean, runOrigin?: string, resolvedPersona?: string): string {
  const reqFields: string[] = [], orig = p.exchange.origin.trim()
  if (orig && (!runOrigin || orig !== runOrigin.trim())) reqFields.push(`origin: ${JSON.stringify(orig)}`)
  reqFields.push(`path: ${p.pathExpr}`, `method: ${JSON.stringify((p.exchange.method || 'POST').toUpperCase())}`)
  const persona = !p.omitPersona ? (resolvedPersona ?? p.exchange.persona?.trim()) : undefined
  if (persona) reqFields.push(`as: ${JSON.stringify(persona)}`)
  if (p.primaryCapability) {
    const c = [`handle: ${p.primaryCapability.capVar}`, `target: ${JSON.stringify(p.primaryCapability.target)}`]
    if (p.primaryCapability.headerName) c.push(`headerName: ${JSON.stringify(p.primaryCapability.headerName)}`)
    if (p.primaryCapability.cookieName) c.push(`cookieName: ${JSON.stringify(p.primaryCapability.cookieName)}`)
    if (p.primaryCapability.queryParam) c.push(`queryParam: ${JSON.stringify(p.primaryCapability.queryParam)}`)
    reqFields.push(`capability: { ${c.join(', ')} }`)
  }
  if (p.headersExpr) reqFields.push(`headers: ${p.headersExpr}`)
  if (p.bodyExpr) reqFields.push(`body: ${p.bodyExpr}`)
  if (p.forceNoFollowRedirects) reqFields.push('followRedirects: false')
  const raceFields = [
    `hopId: ${JSON.stringify(p.hopId)}`, `request: { ${reqFields.join(', ')} }`, `concurrency: ${concurrency}`,
    ...(p.entityIdExpr ? [`entityId: ${p.entityIdExpr}`] : []), ...(hasDynPreRb ? ['baseline: preRb'] : []),
    `claimedDelta: ${JSON.stringify(stepClaimedDelta(p))}`,
  ]
  return `ch.race({ ${raceFields.join(', ')} })`
}

function formatAsyncAwaitLine(
  stepVar: string,
  pollPlan: StepPlan,
  attackerPersona: string | undefined,
  runOrigin?: string,
): string {
  const pollReqFields: string[] = []
  const pollOrig = pollPlan.exchange.origin.trim()
  if (pollOrig && (!runOrigin || pollOrig !== runOrigin.trim())) pollReqFields.push(`origin: ${JSON.stringify(pollOrig)}`)
  pollReqFields.push(`path: ${pollPlan.pathExpr}`, `method: ${JSON.stringify((pollPlan.exchange.method || 'GET').toUpperCase())}`)
  const pollPersona = !pollPlan.omitPersona ? (pollPlan.exchange.persona?.trim() || attackerPersona) : undefined
  if (pollPersona) pollReqFields.push(`as: ${JSON.stringify(pollPersona)}`)
  if (pollPlan.primaryCapability) {
    const c = [`handle: ${pollPlan.primaryCapability.capVar}`, `target: ${JSON.stringify(pollPlan.primaryCapability.target)}`]
    if (pollPlan.primaryCapability.headerName) c.push(`headerName: ${JSON.stringify(pollPlan.primaryCapability.headerName)}`)
    if (pollPlan.primaryCapability.cookieName) c.push(`cookieName: ${JSON.stringify(pollPlan.primaryCapability.cookieName)}`)
    if (pollPlan.primaryCapability.queryParam) c.push(`queryParam: ${JSON.stringify(pollPlan.primaryCapability.queryParam)}`)
    pollReqFields.push(`capability: { ${c.join(', ')} }`)
  }
  if (pollPlan.headersExpr) pollReqFields.push(`headers: ${pollPlan.headersExpr}`)
  pollReqFields.push('role: "setup"')
  const pollPredFields: string[] = [`status: ${pollPlan.exchange.status}`]
  const pollJson = pollPlan.exchange.responseJson !== undefined ? pollPlan.exchange.responseJson : tryParseJson(pollPlan.exchange.responseBody)
  if (pollJson && typeof pollJson === 'object' && !Array.isArray(pollJson)) {
    const rec = pollJson as Record<string, unknown>
    for (const field of ['status', 'state'] as const) {
      const v = rec[field]
      if (typeof v === 'string' && v.trim() && v.trim().length <= 32) {
        pollPredFields.push(`jsonPath: ${JSON.stringify(`$.${field}`)}`, `equals: ${JSON.stringify(v.trim())}`)
        break
      }
    }
  }
  return `  if (${stepVar}.status === 202) await ctx.await_async({ pollRequest: { ${pollReqFields.join(', ')} }, matchPredicate: { ${pollPredFields.join(', ')} }, triggerExchangeId: ${stepVar}.exchangeId })`
}

function resolveStepPersona(
  p: StepPlan, isRoot: boolean, attackerPersona: string | undefined,
  allowedSet: ReadonlySet<string> | undefined, allowMultiTenant: boolean, warnings: string[],
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): string | undefined {
  if (p.omitPersona) return undefined
  const raw = p.exchange.persona?.trim()
  if (!isRoot) return raw || undefined
  if (!raw) return attackerPersona
  if (attackerPersona && raw !== attackerPersona && isDisallowedRootPersona(raw, allowedSet, allowMultiTenant, metaByHandle, crossOwner)
    && personaPrivilegeRank(attackerPersona, allowedSet, allowMultiTenant, metaByHandle, crossOwner) < personaPrivilegeRank(raw, allowedSet, allowMultiTenant, metaByHandle, crossOwner)) {
    warnings.push(`Root hop ${p.hopId} persona "${raw}" replaced with lower-privilege attackerPersona "${attackerPersona}".`)
    return attackerPersona
  }
  return raw
}

function pruneAndBindCausalExchanges(
  initialCausal: RecordedRequestExchange[], initialTermIdx: number, terminalEx: RecordedRequestExchange,
  explicitReadback: RecordedRequestExchange | undefined, allowedSet: ReadonlySet<string> | undefined,
  blocked: ReadonlySet<string>, warnings: string[], allowGetCachePrime = false,
  allExchanges: readonly RecordedRequestExchange[] = [], allowRevocationLink = false,
) {
  let causal = initialCausal, terminalIdx = initialTermIdx
  const passWarnings: string[] = []
  let { st, readbackPlan } = runBindingPass(causal, terminalIdx, explicitReadback, allowedSet, blocked, passWarnings, allowGetCachePrime, allExchanges, allowRevocationLink)
  const reachable = computeReachableToTerminal(st.edges, terminalIdx)
  const prunedPollsBy202Id = new Map<string, RecordedRequestExchange>()
  for (let i = 0; i < causal.length; i += 1) {
    if (!reachable.has(i)) {
      const ex = causal[i]!, m = ex.method.toUpperCase(), kind = isReadExchange(ex) ? 'unlinked read-only recon' : 'unreachable'
      warnings.push(`pruned ${kind} exchange "${ex.exchangeId}" (${m} ${ex.pathAndQuery || '/'})`)
      if (m === 'GET' && ex.status === 200) {
        for (const depIdx of st.plans[i]!.dynamicDepSteps) {
          if (reachable.has(depIdx) && causal[depIdx]!.status === 202) prunedPollsBy202Id.set(causal[depIdx]!.exchangeId, ex)
        }
      }
    }
  }
  if (reachable.size < causal.length) {
    causal = causal.filter((_, i) => reachable.has(i)); terminalIdx = causal.findIndex(e => e.exchangeId === terminalEx.exchangeId)
    ;({ st, readbackPlan } = runBindingPass(causal, terminalIdx, explicitReadback, allowedSet, blocked, warnings, allowGetCachePrime, allExchanges, allowRevocationLink))
  } else warnings.push(...passWarnings)

  const asyncPollsByStep = new Map<number, StepPlan>()
  for (let i = 0; i < st.plans.length; i += 1) {
    if (causal[i]!.status !== 202 || (i >= st.plans.length - 1 && !readbackPlan)) continue
    const pollEx = prunedPollsBy202Id.get(causal[i]!.exchangeId)
    if (!pollEx) continue
    const pollPlan = mkStepPlan(pollEx, st.plans.length + 1, `async_poll_${i + 1}`), prevBindLen = st.inferredBindings.length
    bindStepPlan(st, pollPlan, st.plans.length, i + 1)
    st.inferredBindings.length = prevBindLen
    asyncPollsByStep.set(i, pollPlan)
  }
  return { causal, terminalIdx, st, readbackPlan, asyncPollsByStep }
}

const sameControlAccount = (a?: string, b?: string): boolean => {
  const na = (a ?? '').trim().toLowerCase(), nb = (b ?? '').trim().toLowerCase()
  if (!na || !nb) return true
  return na === nb || na.split('__')[0] === nb.split('__')[0]
}
const formatFreshIdDecl = (f: VarSpec, stepVar: string, assignOnly = false): string => {
  const acc = stepJsAccess(f.source.jsAccess, stepVar), fb = JSON.stringify(f.source.value)
  return `  ${assignOnly ? `${f.varName} =` : `const ${f.varName} =`} (typeof ${acc} === "string" && ${acc}.trim().length > 0 ? ${acc}.trim() : typeof ${acc} === "number" && Number.isFinite(${acc}) ? String(${acc}) : ${fb})`
}
function substitutePathWithMap(rawPq: string, subMap: ReadonlyMap<string, string>): { expr: string; substituted: boolean } {
  if (subMap.size === 0) return { expr: JSON.stringify(rawPq), substituted: false }
  const qIdx = rawPq.indexOf('?'), rawPath = qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq, rawQuery = qIdx >= 0 ? rawPq.slice(qIdx + 1) : ''
  const parts: Array<{ lit?: string; expr?: string }> = []
  let substituted = false
  rawPath.split('/').forEach((seg, idx) => {
    if (idx > 0) parts.push({ lit: '/' })
    if (!seg) return
    let dec = seg; try { dec = decodeURIComponent(seg) } catch { /* raw */ }
    const v = subMap.get(dec) ?? subMap.get(seg)
    if (v) { parts.push({ expr: `encodeURIComponent(String(${v}))` }); substituted = true }
    else parts.push({ lit: seg })
  })
  if (rawQuery) {
    const kept: Array<{ k: string; expr?: string; raw?: string }> = []
    for (const [k, val] of new URLSearchParams(rawQuery).entries()) {
      const v = subMap.get(val)
      if (v) { kept.push({ k, expr: `encodeURIComponent(String(${v}))` }); substituted = true }
      else kept.push({ k, raw: val })
    }
    if (kept.length) { parts.push({ lit: '?' }); appendEncodedKv(parts, kept) }
  }
  return substituted ? { expr: buildTemplate(parts), substituted: true } : { expr: JSON.stringify(rawPq), substituted: false }
}
function formatControlLine(params: {
  effectiveControl: RecordedRequestExchange | undefined; terminalEx: RecordedRequestExchange; termPlan: StepPlan
  ctrlUsesDyn: boolean; attackerPersona: string | undefined; runOrigin: string | undefined
  collectionSubMap?: ReadonlyMap<string, string>; uniqueFresh?: UniqueFreshRegistry; assignOnly?: boolean; indent?: string
  /** Audit #8 D1: an owner-setup chain keeps an observed ANON denied control anonymous (never re-bound to the attacker). */
  keepAnonDeniedControl?: boolean
}): string {
  const { effectiveControl, terminalEx, termPlan, ctrlUsesDyn, attackerPersona, runOrigin, collectionSubMap, uniqueFresh, assignOnly = false, indent = '  ', keepAnonDeniedControl = false } = params
  const srcEx = effectiveControl ?? terminalEx
  const cHasDupJson = srcEx.requestJson === undefined && hasDuplicateJsonKey(srcEx.requestBody)
  const cBodyJson = srcEx.requestJson !== undefined ? srcEx.requestJson : (cHasDupJson ? undefined : tryParseJson(srcEx.requestBody))
  const mergeMaps = (...maps: Array<ReadonlyMap<string, string> | undefined>): Map<string, string> | undefined => {
    const m = new Map<string, string>(); for (const x of maps) for (const [k, v] of x ?? []) m.set(k, v); return m.size > 0 ? m : undefined
  }
  // C7-B: control path/query keep the terminal's fresh identifiers; control bodies get their own distinct fresh values.
  const subMap = mergeMaps(collectionSubMap, uniqueFresh?.substitutionMap()), bodyMap = mergeMaps(collectionSubMap, uniqueFresh?.substitutionMap(true))
  let cBody: string | undefined
  // Audit #8 D7: a control replaying the terminal's dynamic body still gets its own fresh unique identifiers (else the
  // control's create consumes the probe's fresh email/slug and the probe answers a duplicate 4xx).
  if (!effectiveControl && ctrlUsesDyn) cBody = swapToControlFreshVars(termPlan.bodyExpr, uniqueFresh)
  else if (cBodyJson !== undefined) {
    cBody = bodyMap ? renderJsonBindings(cBodyJson, '', leaf => bodyMap.get(leaf.trim())) : JSON.stringify(cBodyJson)
  } else if (srcEx.requestBody && bodyMap && (getHeaderCI(srcEx.requestHeaders, 'content-type') ?? '').toLowerCase().includes('application/x-www-form-urlencoded')) {
    const fp: Array<{ lit?: string; expr?: string }> = []
    appendEncodedKv(fp, [...new URLSearchParams(srcEx.requestBody).entries()].map(([k, v]) => { const e = bodyMap.get(v.trim()); return e ? { k, expr: `encodeURIComponent(${e})` } : { k, raw: v } }))
    cBody = buildTemplate(fp)
  } else if (srcEx.requestBody) cBody = JSON.stringify(srcEx.requestBody)
  const rawCtrlPath = effectiveControl ? (srcEx.pathAndQuery || '/') : sanitizeControlPath(srcEx.pathAndQuery || '/')
  const cPath = (!effectiveControl && ctrlUsesDyn)
    ? termPlan.pathExpr
    : (subMap ? substitutePathWithMap(rawCtrlPath, subMap).expr : JSON.stringify(rawCtrlPath))
  const rawCtrlPersona = effectiveControl ? effectiveControl.persona?.trim() : undefined
  const anonDeniedCtrl = keepAnonDeniedControl && (!effectiveControl || (isAnonReplayPersona(rawCtrlPersona) && [401, 403, 404].includes(effectiveControl.status)))
  const ctrlPersona = anonDeniedCtrl ? undefined : rawCtrlPersona && sameControlAccount(rawCtrlPersona, attackerPersona) ? rawCtrlPersona : (attackerPersona ?? rawCtrlPersona)
  const lhs = assignOnly ? 'ctrl =' : 'const ctrl ='
  const target = formatTarget(srcEx.origin, cPath, runOrigin), headersExpr = sanitizeControlHeaders(srcEx.requestHeaders), method = srcEx.method || 'GET'
  // Audit #10 D1: an anonymous control must reach the wire credential-less. `ch.control(target, opts)` always binds a
  // session jar (SDK default `ctrl_<chainId>`), which the kernel reads as a credentialed control, so every 1-hop anon
  // differential was unconfirmable. Send the anon control unbound via `ctx.http_send` (control arm, no session, no
  // `as:`) and register the returned exchange by reference; persona controls keep their isolated `ctrl_clean` jar.
  if (isAnonReplayPersona(ctrlPersona)) {
    return `${indent}${lhs} await ctx.http_send(${target}, ${formatHttpOpts({ method, headersExpr, bodyExpr: cBody, arm: 'control', role: 'control' })}); ch.control(ctrl)`
  }
  return `${indent}${lhs} await ch.control(${target}, ${formatHttpOpts({ method, persona: ctrlPersona, headersExpr, bodyExpr: cBody, session: 'ctrl_clean' })})`
}
/** Rewrite probe-arm unique-fresh variable references (`uniq_N`) in a compiled expression to their control-arm twins. */
function swapToControlFreshVars(expr: string | undefined, uniqueFresh: UniqueFreshRegistry | undefined): string | undefined {
  if (!expr || !uniqueFresh?.size) return expr
  const ctrlMap = uniqueFresh.substitutionMap(true), probeToCtrl = new Map<string, string>()
  for (const [value, probeVar] of uniqueFresh.substitutionMap()) { const ctrlVar = ctrlMap.get(value); if (ctrlVar) probeToCtrl.set(probeVar, ctrlVar) }
  return expr.replace(UNIQUE_FRESH_IDENT_RE, ident => probeToCtrl.get(ident) ?? ident)
}
function formatCollectionSelectorHelpers(needsCreatedId: boolean): string[] {
  const out = [
    `  const _NON_TERM = new Set(${JSON.stringify([...NON_TERMINAL_ENTITY_STATUSES])})`,
    `  const _TERM = new Set(${JSON.stringify([...TERMINAL_ENTITY_STATUSES])})`,
    `  const _pickFreshIds = (json, origId, idKey, statusKey) => {`,
    `    const findArr = (n, d) => { if (d > 3 || !n || typeof n !== "object") return null; if (Array.isArray(n)) return n.some(x => x && typeof x === "object" && !Array.isArray(x)) ? n : null; for (const v of Object.values(n)) { const h = findArr(v, d + 1); if (h) return h } return null }`,
    `    const raw = (Array.isArray(json) ? json : findArr(json, 0)) || []`,
    `    const idOf = (x) => { for (const k of [idKey, "id", "uuid", "slug", "ref", "code", "handle"]) { if (!k) continue; const v = x[k]; if (typeof v === "string" && v.trim()) return v.trim(); if (typeof v === "number" && Number.isFinite(v)) return String(v) } for (const [k, v] of Object.entries(x)) { if ((k.endsWith("_id") || k.endsWith("Id")) && (typeof v === "string" ? v.trim() : typeof v === "number" && Number.isFinite(v))) return String(v).trim() } return "" }`,
    `    const stOf = (x) => { for (const k of [statusKey, "status", "state"]) { if (k && typeof x[k] === "string") return x[k].trim().toLowerCase() } return "" }`,
    `    const t1 = [], t2 = [], t3 = [], seen = new Set()`,
    `    for (const it of raw) { if (!it || typeof it !== "object" || Array.isArray(it)) continue; const id = idOf(it); if (!id || id === origId || seen.has(id)) continue; seen.add(id); const st = stOf(it); if (st && _NON_TERM.has(st)) t1.push(id); else if (!st || !_TERM.has(st)) t2.push(id); else t3.push(id) }`,
    `    return [...t1, ...t2, ...t3].slice(0, 3)`,
    `  }`,
  ]
  if (needsCreatedId) {
    out.push(
      `  const _pickCreatedId = (json) => {`,
      `    const walk = (n, d) => { if (d > 3 || !n || typeof n !== "object" || Array.isArray(n)) return ""; for (const k of ["id", "uuid", "slug", "ref", "code", "handle"]) { const v = n[k]; if (typeof v === "string" && v.trim()) return v.trim(); if (typeof v === "number" && Number.isFinite(v)) return String(v) } for (const [k, v] of Object.entries(n)) { if ((k.endsWith("_id") || k.endsWith("Id")) && (typeof v === "string" ? v.trim() : typeof v === "number" && Number.isFinite(v))) return String(v).trim() } for (const v of Object.values(n)) { const h = walk(v, d + 1); if (h) return h } return "" }`,
      `    return walk(json, 0)`,
      `  }`,
    )
  }
  return out
}
function resolveAuxPersona(
  auxPlan: StepPlan, attackerPersona: string | undefined,
  allowedSet: ReadonlySet<string> | undefined, allowMultiTenant: boolean,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): string | undefined {
  if (auxPlan.omitPersona || auxPlan.primaryCapability) return undefined
  const raw = auxPlan.exchange.persona?.trim()
  if (raw) {
    if (attackerPersona && raw !== attackerPersona && isDisallowedRootPersona(raw, allowedSet, allowMultiTenant, metaByHandle, crossOwner)) return attackerPersona
    return raw
  }
  const hadAuth = Object.keys(auxPlan.exchange.requestHeaders ?? {}).some(k => AUTH_HDR_RE.test(k))
  return hadAuth ? attackerPersona : undefined
}
function formatCollectionSelectorLines(params: {
  cb: CollectionFreshIdPlan; isRetryTarget: boolean; attackerPersona: string | undefined
  allowedSet: ReadonlySet<string> | undefined; allowMultiTenant: boolean; runOrigin: string | undefined
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>; crossOwner?: CrossOwnerCompileCtx; indent?: string; assignOnly?: boolean
}): string[] {
  const { cb, isRetryTarget, attackerPersona, allowedSet, allowMultiTenant, runOrigin, metaByHandle, crossOwner, indent = '  ', assignOnly = false } = params
  const out: string[] = []
  const idxTag = cb.varName.replace(/^freshId_/, '')
  const idKeyLit = JSON.stringify(cb.listMatch?.idKey ?? 'id')
  const stKeyLit = JSON.stringify(cb.listMatch?.statusKey ?? 'status')
  if (cb.listStepIdx !== undefined) {
    const srcVar = `step_${cb.listStepIdx + 1}`
    const arrExpr = cb.listMatch ? `${cb.listMatch.arrayJsPath.replace(/^json/, `${srcVar}.json`)} ?? ${srcVar}.json` : `${srcVar}.json`
    out.push(`${indent}const ${cb.candsVarName} = _pickFreshIds(${arrExpr}, ${JSON.stringify(cb.origId)}, ${idKeyLit}, ${stKeyLit})`)
  } else if (cb.listPlan) {
    const lp = cb.listPlan
    const lpPersona = resolveAuxPersona(lp, attackerPersona, allowedSet, allowMultiTenant, metaByHandle, crossOwner)
    const lpOpts = formatHttpOpts({ method: lp.exchange.method || 'GET', persona: lpPersona, headersExpr: lp.headersExpr, bodyExpr: lp.bodyExpr, followRedirectsFalse: lp.forceNoFollowRedirects, capability: lp.primaryCapability, role: 'setup' })
    const listVar = `_list_${idxTag}`
    out.push(`${indent}const ${listVar} = await ctx.http_send(${formatTarget(lp.exchange.origin, lp.pathExpr, runOrigin, Boolean(lp.signedUrlCapVar))}, ${lpOpts})`)
    const arrExpr = cb.listMatch ? `${cb.listMatch.arrayJsPath.replace(/^json/, `${listVar}.json`)} ?? ${listVar}.json` : `${listVar}.json`
    out.push(`${indent}const ${cb.candsVarName} = _pickFreshIds(${arrExpr}, ${JSON.stringify(cb.origId)}, ${idKeyLit}, ${stKeyLit})`)
  } else {
    out.push(`${indent}const ${cb.candsVarName} = []`)
  }
  if (cb.postCreatorPlan) {
    const cp = cb.postCreatorPlan
    const cpPersona = resolveAuxPersona(cp, attackerPersona, allowedSet, allowMultiTenant, metaByHandle, crossOwner)
    const cpOpts = formatHttpOpts({ method: cp.exchange.method || 'POST', persona: cpPersona, headersExpr: cp.headersExpr, bodyExpr: cp.bodyExpr, followRedirectsFalse: cp.forceNoFollowRedirects, capability: cp.primaryCapability, role: 'setup' })
    const createVar = `_create_${idxTag}`, createdIdVar = `_createdId_${idxTag}`
    out.push(
      `${indent}if (${cb.candsVarName}.length === 0) {`,
      `${indent}  const ${createVar} = await ctx.http_send(${formatTarget(cp.exchange.origin, cp.pathExpr, runOrigin, Boolean(cp.signedUrlCapVar))}, ${cpOpts})`,
      `${indent}  const ${createdIdVar} = _pickCreatedId(${createVar}.json)`,
      `${indent}  if (${createdIdVar}) ${cb.candsVarName}.push(${createdIdVar})`,
      `${indent}}`,
    )
  }
  out.push(`${indent}if (${cb.candsVarName}.length === 0) ${cb.candsVarName}.push(${JSON.stringify(cb.origId)})`)
  if (!isRetryTarget) out.push(`${indent}${assignOnly ? `${cb.varName} =` : `const ${cb.varName} =`} ${cb.candsVarName}[0]`)
  return out
}
function formatRaceReqObj(p: StepPlan, runOrigin?: string, resolvedPersona?: string): string {
  const reqFields: string[] = [], orig = p.exchange.origin.trim()
  if (orig && (!runOrigin || orig !== runOrigin.trim())) reqFields.push(`origin: ${JSON.stringify(orig)}`)
  reqFields.push(`path: ${p.pathExpr}`, `method: ${JSON.stringify((p.exchange.method || 'POST').toUpperCase())}`)
  const persona = !p.omitPersona ? (resolvedPersona ?? p.exchange.persona?.trim()) : undefined
  if (persona) reqFields.push(`as: ${JSON.stringify(persona)}`)
  if (p.primaryCapability) {
    const c = [`handle: ${p.primaryCapability.capVar}`, `target: ${JSON.stringify(p.primaryCapability.target)}`]
    if (p.primaryCapability.headerName) c.push(`headerName: ${JSON.stringify(p.primaryCapability.headerName)}`)
    if (p.primaryCapability.cookieName) c.push(`cookieName: ${JSON.stringify(p.primaryCapability.cookieName)}`)
    if (p.primaryCapability.queryParam) c.push(`queryParam: ${JSON.stringify(p.primaryCapability.queryParam)}`)
    reqFields.push(`capability: { ${c.join(', ')} }`)
  }
  if (p.headersExpr) reqFields.push(`headers: ${p.headersExpr}`)
  if (p.bodyExpr) reqFields.push(`body: ${p.bodyExpr}`)
  if (p.forceNoFollowRedirects) reqFields.push('followRedirects: false')
  return `{ ${reqFields.join(', ')} }`
}
function formatRecordHopLine(p: StepPlan, st: BindingState, stepIdx: number, isRaceStep: boolean): string {
  const stepVar = `step_${p.stepNumber}`
  const orig = p.exchange.origin.trim()
  const tgtFields = [
    ...(orig ? [`origin: ${JSON.stringify(orig)}`] : []),
    `method: ${JSON.stringify((p.exchange.method || 'GET').toUpperCase())}`,
    `pathAndQuery: ${p.pathExpr}`,
  ]
  const consumedCaps = [...new Set([
    ...(p.primaryCapability ? [p.primaryCapability.capVar] : []),
    ...(p.signedUrlCapVar ? [p.signedUrlCapVar] : []),
    ...st.edges
      .filter((e): e is Extract<CompiledEdge, { kind: 'value_binding' }> => e.toStepIdx === stepIdx && e.kind === 'value_binding' && Boolean(e.capVar))
      .map(e => e.capVar!),
  ])]
  const producedCaps = p.seals.map(s => s.varName)
  const fields = [
    `hopId: ${JSON.stringify(p.hopId)}`,
    `target: { ${tgtFields.join(', ')} }`,
    `exchangeIds: ${isRaceStep ? `(${stepVar}.results ?? []).map(r => r.exchangeId)` : `[${stepVar}.exchangeId]`}`,
    `claimedDelta: ${JSON.stringify(stepClaimedDelta(p))}`,
    ...(p.entityIdExpr ? [`entityId: ${p.entityIdExpr}`] : []),
    ...(consumedCaps.length ? [`consumedCapabilities: [${consumedCaps.join(', ')}]`] : []),
    ...(producedCaps.length ? [`producedCapabilities: [${producedCaps.join(', ')}]`] : []),
  ]
  return `  ch.recordHop({ ${fields.join(', ')} })`
}

const formatPlanHttpOpts = (
  p: StepPlan, fallbackPersona?: string, stepMeta?: { hopId: string; claimedDelta: string },
  role?: 'control' | 'setup' | 'probe', explicitPersona?: string,
): string => formatHttpOpts({
  ...(stepMeta ?? {}), method: p.exchange.method || 'GET',
  persona: p.omitPersona ? undefined : (explicitPersona ?? (p.exchange.persona?.trim() || fallbackPersona)),
  headersExpr: p.headersExpr, bodyExpr: p.bodyExpr, followRedirectsFalse: p.forceNoFollowRedirects,
  capability: p.primaryCapability, ...(role ? { role } : {}), entityIdExpr: p.entityIdExpr,
})

function formatCollectionRetryBlockLines(params: {
  retryCb: CollectionFreshIdPlan; retryStartIdx: number; st: BindingState; terminalIdx: number
  raceConcurrency: number; dynPreRb: boolean; readbackPlan: StepPlan | undefined
  asyncPollsByStep: ReadonlyMap<number, StepPlan>; ctrlUsesRetryCb: boolean; ctrlInRetryAfterIdx: number
  ctrlLine: string; extraSelectorsByStep: ReadonlyMap<number, readonly CollectionFreshIdPlan[]>
  attackerPersona: string | undefined; allowedSet: ReadonlySet<string> | undefined; ownerSetupIdx: ReadonlySet<number>
  allowMultiTenantPersona: boolean; warnings: string[]; runOrigin: string | undefined
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>; crossOwner?: CrossOwnerCompileCtx
}): string[] {
  const { retryCb, retryStartIdx, st, terminalIdx, raceConcurrency, dynPreRb, readbackPlan, asyncPollsByStep, ctrlUsesRetryCb, ctrlInRetryAfterIdx, ctrlLine, extraSelectorsByStep, attackerPersona, allowedSet, allowMultiTenantPersona, warnings, runOrigin, metaByHandle, crossOwner, ownerSetupIdx } = params
  const { plans } = st
  const declaresCtrlInBlock = ctrlUsesRetryCb || ctrlInRetryAfterIdx >= 0
  const out: string[] = [`  ${retryCb.varName} = ${retryCb.candsVarName}[0]`]
  if (declaresCtrlInBlock) out.push('  let ctrl')
  if (dynPreRb && readbackPlan && terminalIdx >= retryStartIdx) out.push('  let preRb')
  for (const rp of plans.slice(retryStartIdx)) {
    out.push(`  let step_${rp.stepNumber}`)
    for (const s of rp.seals) out.push(`  let ${s.varName}`)
    for (const v of rp.vars) out.push(`  let ${v.varName}`)
  }
  out.push(`  for (let _ci = 0; _ci < ${retryCb.candsVarName}.length; _ci++) {`, `    ${retryCb.varName} = ${retryCb.candsVarName}[_ci]`)
  if (ctrlUsesRetryCb) out.push(ctrlLine)
  for (let j = retryStartIdx; j < plans.length; j += 1) {
    const rp = plans[j]!, rStepVar = `step_${rp.stepNumber}`, rIsRace = j === terminalIdx && raceConcurrency >= 2
    const rIsRoot = j === 0 || !st.edges.some(e => e.toStepIdx === j)
    const rPersona = ownerSetupIdx.has(j) ? rp.exchange.persona!.trim() : resolveStepPersona(rp, rIsRoot, attackerPersona, allowedSet, allowMultiTenantPersona, warnings, metaByHandle, crossOwner)
    if (j === terminalIdx && dynPreRb && readbackPlan) {
      out.push(`    preRb = await ctx.http_send(${formatTarget(readbackPlan.exchange.origin, readbackPlan.pathExpr, runOrigin, Boolean(readbackPlan.signedUrlCapVar))}, ${formatPlanHttpOpts(readbackPlan, attackerPersona, undefined, 'control')})`)
    }
    if (rIsRace) {
      const raceReq = formatRaceReqObj(rp, runOrigin, rPersona), raceOpts = rp.entityIdExpr ? `{ entityId: ${rp.entityIdExpr} }` : '{}'
      out.push(
        `    ${rStepVar} = await ctx.race_burst(Array.from({ length: ${raceConcurrency} }, () => (${raceReq})), ${raceOpts})`,
        `    if ((${rStepVar}.results ?? []).every(r => r.status === 409) && _ci + 1 < ${retryCb.candsVarName}.length) continue`,
      )
    } else {
      out.push(`    ${rStepVar} = await ctx.http_send(${formatTarget(rp.exchange.origin, rp.pathExpr, runOrigin, Boolean(rp.signedUrlCapVar))}, ${formatPlanHttpOpts(rp, undefined, undefined, ownerSetupIdx.has(j) ? 'setup' : 'probe', rPersona)})`)
      if (!isReadExchange(rp.exchange)) out.push(`    if (${rStepVar}.status === 409 && _ci + 1 < ${retryCb.candsVarName}.length) continue`)
    }
    for (const s of rp.seals) out.push(`    ${formatSealCall(s, rStepVar, { assignOnly: true, hopId: rp.hopId })}`)
    for (const f of rp.freshIds) out.push(`  ${formatFreshIdDecl(f, rStepVar, true)}`)
    for (const v of rp.vars) out.push(`    ${v.varName} = ${stepJsAccess(v.source.jsAccess, rStepVar)}`)
    if (!rIsRace && rp.exchange.status === 202 && (j < plans.length - 1 || Boolean(readbackPlan))) {
      const pollPlan = asyncPollsByStep.get(j)
      if (pollPlan) out.push(`  ${formatAsyncAwaitLine(rStepVar, pollPlan, attackerPersona, runOrigin)}`)
    }
    for (const extraCb of extraSelectorsByStep.get(j) ?? []) {
      out.push(...formatCollectionSelectorLines({ cb: extraCb, isRetryTarget: false, attackerPersona, allowedSet, allowMultiTenant: allowMultiTenantPersona, runOrigin, metaByHandle, crossOwner, indent: '    ', assignOnly: true }))
    }
    if (!ctrlUsesRetryCb && ctrlInRetryAfterIdx === j) out.push(ctrlLine)
  }
  out.push('    break', '  }')
  for (let j = retryStartIdx; j < plans.length; j += 1) {
    const rp = plans[j]!, rIsRace = j === terminalIdx && raceConcurrency >= 2
    out.push(formatRecordHopLine(rp, st, j, rIsRace))
    for (const e of st.edges.filter(ed => ed.toStepIdx === j)) out.push(formatEdgeLine(e, plans))
  }
  return out
}

function selectInitialCausalExchanges(
  submission: ExploitTraceSubmission, exchanges: RecordedRequestExchange[], warnings: string[],
): { ok: true; causal: RecordedRequestExchange[]; explicitControl?: RecordedRequestExchange; explicitReadback?: RecordedRequestExchange; explicitTerminal?: RecordedRequestExchange } | { ok: false; reason: string; count: number } {
  if (!Array.isArray(exchanges) || !exchanges.length) return { ok: false, reason: 'No recorded exchanges provided.', count: 0 }
  const byId = new Map(exchanges.map(e => [e.exchangeId, e]))
  const explicitControl = submission.controlExchangeId ? byId.get(submission.controlExchangeId) : undefined
  if (submission.controlExchangeId && !explicitControl) warnings.push(`controlExchangeId "${submission.controlExchangeId}" not found; synthesizing clean control.`)
  const explicitReadback = submission.readbackExchangeId ? byId.get(submission.readbackExchangeId) : undefined
  if (submission.readbackExchangeId && !explicitReadback) warnings.push(`readbackExchangeId "${submission.readbackExchangeId}" not found in exchanges.`)
  const explicitTerminal = submission.terminalExchangeId ? byId.get(submission.terminalExchangeId) : undefined
  if (submission.terminalExchangeId && !explicitTerminal) return { ok: false, reason: `Terminal exchange "${submission.terminalExchangeId}" not found in recorded exchanges.`, count: exchanges.length }
  const excluded = new Set([explicitControl, explicitReadback].filter((e): e is RecordedRequestExchange => Boolean(e && e.exchangeId !== explicitTerminal?.exchangeId)).map(e => e.exchangeId))
  const causal: RecordedRequestExchange[] = [], seen = new Set<string>()
  const ordered = submission.exchangeIds?.length
    ? submission.exchangeIds.map(id => { const ex = byId.get(id); if (!ex) warnings.push(`Exchange "${id}" in submission.exchangeIds was not found.`); return ex }).filter((e): e is RecordedRequestExchange => Boolean(e))
    : [...exchanges].sort((a, b) => a.timestampMs - b.timestampMs)
  for (const ex of ordered) if (!seen.has(ex.exchangeId) && !excluded.has(ex.exchangeId)) { seen.add(ex.exchangeId); causal.push(ex) }
  if (explicitTerminal && !seen.has(explicitTerminal.exchangeId)) causal.push(explicitTerminal)
  if (!causal.length) return { ok: false, reason: 'No causal exchanges remain to compile.', count: 0 }
  return { ok: true, causal, explicitControl, explicitReadback, explicitTerminal }
}

/**
 * Audit #8 D1 owner-setup candidates: a non-terminal 2xx mutation by a named owner persona of a DIFFERENT account than the
 * terminal actor, either explicitly tagged by the v9 emitter (`ownerSetupExchangeIds`) or create-shaped. Elevated,
 * multi-tenant, revoked/stale, and non-allowlisted owners never provision a victim object (privilege rank must be 0).
 */
/** Same handle rule as the v9 emitter's `MULTI_TENANT_HANDLE_RE` (tenant-variant `acct__tenant` / dual / multi-tenant handles never own a setup hop). */
const OWNER_MULTI_TENANT_HANDLE_RE = /(?:^|[_-])(?:dual|multi[_-]?tenant|cross[_-]?tenant)(?:[_-]|$)|__/i
function detectOwnerSetupCandidates(
  plans: readonly StepPlan[], terminalIdx: number, submission: ExploitTraceSubmission,
  allowedSet: ReadonlySet<string> | undefined, metaByHandle: ReadonlyMap<string, PersonaMetadataInput> | undefined,
  allowCrossTenantOwner = false,
): Set<number> {
  const out = new Set<number>(), tagged = new Set(submission.ownerSetupExchangeIds ?? [])
  const termActor = plans[terminalIdx]?.exchange.persona?.trim() || submission.attackerPersona?.trim()
  if (isAnonReplayPersona(termActor)) return out
  for (let i = 0; i < terminalIdx; i += 1) {
    const p = plans[i]!, ex = p.exchange, owner = ex.persona?.trim(), method = (ex.method || 'GET').toUpperCase()
    if (p.omitPersona || !owner || isAnonReplayPersona(owner) || sameControlAccount(owner, termActor)) continue
    if (isReadExchange(ex) || ex.status < 200 || ex.status >= 300) continue
    if (!tagged.has(ex.exchangeId) && !isCreateShapedExchange(method, ex.pathAndQuery, ex.status)) continue
    if (OWNER_MULTI_TENANT_HANDLE_RE.test(owner)) continue
    if (personaPrivilegeRank(owner, allowedSet, false, metaByHandle) === 0
      || (allowCrossTenantOwner && isCrossTenantOwnerPair(tracePersonaCandidate(owner, metaByHandle), tracePersonaCandidate(termActor!, metaByHandle)))) {
      out.add(i)
    }
  }
  return out
}
/** Keep only owner-setup hops whose owner differs from a non-elevated (or cross-tenant single-tenant owner) attacker that IS the terminal actor; record every decision. */
function finalizeOwnerSetup(
  plans: readonly StepPlan[], cands: ReadonlySet<number>, submission: ExploitTraceSubmission, termActor: string | undefined,
  attackerPersona: string | undefined, metaByHandle: ReadonlyMap<string, PersonaMetadataInput> | undefined, warnings: string[],
  crossOwner?: CrossOwnerCompileCtx,
): Set<number> {
  const out = new Set<number>()
  const attackerCls = attackerPersona ? classifyTracePersona(attackerPersona, metaByHandle) : null
  const attackerOk = Boolean(
    attackerPersona && !isAnonReplayPersona(attackerPersona) && sameControlAccount(termActor, attackerPersona)
    && (!attackerCls?.elevated || isCrossOwnerTracePersona(attackerPersona, metaByHandle, crossOwner)),
  )
  for (const i of [...cands].sort((a, b) => a - b)) {
    const owner = plans[i]!.exchange.persona!.trim()
    if (!attackerOk || sameControlAccount(owner, attackerPersona)) continue
    const ownerCls = classifyTracePersona(owner, metaByHandle)
    if ((ownerCls.elevated || attackerCls?.elevated) && !isCrossTenantOwnerPair(tracePersonaCandidate(owner, metaByHandle), tracePersonaCandidate(attackerPersona!, metaByHandle))) continue
    out.add(i)
    warnings.push(`Owner-setup hop ${plans[i]!.hopId} replays as owner persona "${owner}" (role: setup); attackerPersona "${attackerPersona}" stays the terminal probe actor.`)
  }
  const kept = new Set([...out].map(i => plans[i]!.exchange.exchangeId))
  for (const id of submission.ownerSetupExchangeIds ?? []) if (!kept.has(id)) warnings.push(`ownerSetup tag on exchange "${id}" ignored (not a cross-actor non-elevated 2xx mutation before a different non-elevated terminal actor).`)
  return out
}

export function compileTraceToKovoVerifyScript(input: {
  submission: ExploitTraceSubmission
  exchanges: RecordedRequestExchange[]
  allowedPersonas?: string[]
  personaMetadata?: readonly PersonaMetadataInput[]
  runOrigin?: string
}): CompiledTraceResult {
  const { submission, exchanges, allowedPersonas, personaMetadata, runOrigin } = input
  const metaByHandle = personaMetadata?.length ? new Map(personaMetadata.map(p => [p.handle, p] as const)) : undefined
  const warnings: string[] = [], uncompilableReasons: string[] = [], chainId = slugifyChainId(submission.title || 'trace')
  const fail = (reason: string, n = 0): CompiledTraceResult => ({
    ok: false, chainId, terminalVulnClass: normalizeVulnClass(submission.vulnClass, submission.oracleFamily, n, warnings).terminalVulnClass,
    inferredBindings: [], controlSynthesized: false, warnings, uncompilableReasons: [reason],
  })
  const init = selectInitialCausalExchanges(submission, exchanges, warnings)
  if (!init.ok) return fail(init.reason, init.count)
  let { causal, explicitReadback } = init
  const { explicitControl, explicitTerminal } = init

  let terminalIdx = explicitTerminal ? causal.findIndex(e => e.exchangeId === explicitTerminal.exchangeId) : causal.length - 1
  const collapsed = collapseTrailingRaceExchanges(causal, terminalIdx, explicitTerminal, explicitReadback, submission)
  causal = collapsed.causal; terminalIdx = collapsed.terminalIdx; explicitReadback = collapsed.explicitReadback
  const terminalEx = causal[terminalIdx]!, raceConcurrency = collapsed.raceConcurrency
  const allowedSet = allowedPersonas?.length ? new Set(allowedPersonas) : undefined
  const blocked = buildBlockedValues(exchanges, allowedPersonas, submission.attackerPersona?.trim() || undefined, runOrigin)
  const prelimNorm = normalizeVulnClass(submission.vulnClass, submission.oracleFamily, causal.length, [])
  const allowGetCachePrime = prelimNorm.validOracleFamily === 'dual_tenant_abac' || prelimNorm.validOracleFamily === 'parser_cache_differential' || prelimNorm.terminalVulnClass === 'dual_tenant_abac' || prelimNorm.terminalVulnClass === 'parser_cache_differential' || /^cross_tenant_/.test(prelimNorm.terminalVulnClass)
  const allowRevocationLink = prelimNorm.validOracleFamily === 'temporal_revocation' || prelimNorm.terminalVulnClass === 'temporal_revocation'
  const bound = pruneAndBindCausalExchanges(causal, terminalIdx, terminalEx, explicitReadback, allowedSet, blocked, warnings, allowGetCachePrime, exchanges, allowRevocationLink)
  causal = bound.causal; terminalIdx = bound.terminalIdx
  const { st, readbackPlan, asyncPollsByStep } = bound

  const normClass = normalizeVulnClass(submission.vulnClass, submission.oracleFamily, causal.length, warnings)
  const { plans } = st, termPlan = plans[terminalIdx]!
  const requestedTemporal = normClass.validOracleFamily === 'temporal_revocation' || normClass.terminalVulnClass === 'temporal_revocation'
  let revStepIdx = -1
  if (requestedTemporal) {
    for (let i = terminalIdx - 1; i >= 0; i -= 1) {
      if (isRevocationShapedExchange(plans[i]!.exchange)) { revStepIdx = i; break }
    }
  }
  const hasTemporalRevocation = requestedTemporal && revStepIdx >= 0
  if (requestedTemporal && !hasTemporalRevocation) {
    warnings.push('No in-chain mutating 2xx revocation exchange found for temporal_revocation; falling back to broken_access_control.')
  }
  let terminalVulnClass = requestedTemporal && !hasTemporalRevocation ? 'broken_access_control' : normClass.terminalVulnClass
  const validOracleFamily = requestedTemporal ? (hasTemporalRevocation ? 'temporal_revocation' : undefined) : normClass.validOracleFamily
  const allowMultiTenantPersona = validOracleFamily === 'dual_tenant_abac' || terminalVulnClass === 'dual_tenant_abac' || /^cross_tenant_/.test(terminalVulnClass)
  const allowCrossTenantOwner = !requestedTemporal && (isCrossTenantOwnerAuthzClass(terminalVulnClass, validOracleFamily) || (validOracleFamily === undefined && isCrossTenantOwnerAuthzClass(submission.vulnClass, validOracleFamily)))
  // C15-A: a 1-hop anon sentinel-only differential stays anon (no `as:` override); its control is the clean no-header anon arm.
  const anonSentinelTrace = causal.length === 1 && !termPlan.primaryCapability && isAnonSentinelOnlyRequest(terminalEx.requestHeaders, terminalEx.persona)
  const ownerSetupCands = anonSentinelTrace ? new Set<number>() : detectOwnerSetupCandidates(plans, terminalIdx, submission, allowedSet, metaByHandle, allowCrossTenantOwner)
  const setupOwnerHandle = [...ownerSetupCands].sort((a, b) => a - b).map(i => plans[i]?.exchange.persona?.trim()).find(Boolean)
  const targetTenant = (setupOwnerHandle ? resolvePersonaCrossTenant(tracePersonaCandidate(setupOwnerHandle, metaByHandle)) : null) ?? extractTargetTenantFromExchange(terminalEx)
  const crossOwner: CrossOwnerCompileCtx = { allow: allowCrossTenantOwner, vulnClass: isCrossTenantOwnerAuthzClass(terminalVulnClass, validOracleFamily) ? terminalVulnClass : submission.vulnClass, ...(validOracleFamily ? { oracleFamily: validOracleFamily } : {}), targetTenant }
  const termActor = terminalEx.persona?.trim() || submission.attackerPersona?.trim()
  const attackerPersona = anonSentinelTrace ? undefined : inferAttackerPersona([submission.attackerPersona, ...(ownerSetupCands.size ? [termActor] : []), ...causal.filter((_, i) => !ownerSetupCands.has(i)).map(e => e.persona), explicitControl?.persona, explicitReadback?.persona, ...exchanges.map(e => e.persona)], allowedPersonas, allowedSet, allowMultiTenantPersona, metaByHandle, crossOwner)
  if (terminalVulnClass === 'dual_tenant_abac' && allowCrossTenantOwner && isCrossOwnerTracePersona(attackerPersona, metaByHandle, crossOwner)) terminalVulnClass = 'cross_tenant'
  if (attackerPersona && allowedSet && !allowedSet.has(attackerPersona)) warnings.push(`Base attackerPersona "${attackerPersona}" is not in allowedPersonas.`)
  const ownerSetupIdx = finalizeOwnerSetup(plans, ownerSetupCands, submission, termActor, attackerPersona, metaByHandle, warnings, crossOwner)
  const isTerminalMutation = !isReadExchange(terminalEx)
  const explicitControlMatches = Boolean(explicitControl && (
    matchesControlTarget(explicitControl, terminalEx)
    || (ownerSetupIdx.size > 0 && isAnonReplayPersona(explicitControl.persona) && (explicitControl.status === 401 || explicitControl.status === 403) && matchesControlTarget(explicitControl, terminalEx, true))
    || (isTerminalMutation && readbackPlan && matchesControlTarget(explicitControl, readbackPlan.exchange))
    || (hasTemporalRevocation && (explicitControl.status === 401 || explicitControl.status === 403))
  ))
  if (explicitControl && !explicitControlMatches) warnings.push(`Ignoring mismatched controlExchangeId "${explicitControl.exchangeId}" (${explicitControl.method} ${explicitControl.pathAndQuery || '/'}); deriving clean control from terminal exchange.`)
  const effectiveControl = explicitControlMatches ? explicitControl : undefined
  const isEconomicConservation = validOracleFamily === 'economic_conservation' || ECONOMIC_CONSERVATION_CLASSES.has(terminalVulnClass)
  const emitBaselineReadback = Boolean(readbackPlan && isEconomicConservation)
  const skipSynthEconCtrl = Boolean(emitBaselineReadback && !effectiveControl && !st.edges.some(e => e.kind === 'state_transition_binding') && isTerminalMutation)
  const controlSynthesized = !effectiveControl && !skipSynthEconCtrl
  // Audit #10 D2b: fail closed instead of replaying a host redaction placeholder literally (it can never re-authorize,
  // and a literal placeholder header also suppresses broker-side header injection).
  const redactedParts: string[] = []
  const noteRedacted = (label: string, pathExpr: string | undefined, headersExpr: string | undefined, bodyExpr: string | undefined): void => {
    if (pathExpr && REDACTION_PLACEHOLDER_RE.test(pathExpr)) redactedParts.push(`${label} path/query`)
    if (headersExpr && REDACTION_PLACEHOLDER_RE.test(headersExpr)) redactedParts.push(`${label} headers`)
    if (bodyExpr && REDACTION_PLACEHOLDER_RE.test(bodyExpr)) warnings.push(`${label} body carries a host redaction placeholder; replay sends it literally.`)
  }
  for (const p of plans) noteRedacted(p.hopId, p.pathExpr, p.headersExpr, p.bodyExpr)
  if (readbackPlan) noteRedacted('readback', readbackPlan.pathExpr, readbackPlan.headersExpr, readbackPlan.bodyExpr)
  if (effectiveControl) noteRedacted('control', effectiveControl.pathAndQuery, sanitizeControlHeaders(effectiveControl.requestHeaders), undefined)
  if (redactedParts.length) {
    uncompilableReasons.push(`redacted_placeholder_in_request: ${[...new Set(redactedParts)].join(', ')} carry a host redaction placeholder ([redacted]); re-record the exchange with the real (non-secret) value or bind it via a sealed capability.`)
    return { ok: false, chainId, terminalVulnClass, inferredBindings: st.inferredBindings, controlSynthesized, warnings, uncompilableReasons }
  }

  const activeCollectionFresh = st.collectionFreshList.filter(cb => cb.used)
  const collectionSubMap = new Map(activeCollectionFresh.map(cb => [cb.origId, cb.varName] as const))
  const retryCb = activeCollectionFresh.filter(cb => plans.some((p, idx) => idx >= cb.firstConsumerStepIdx && p.collectionFreshVars.has(cb.varName) && !isReadExchange(p.exchange))).sort((a, b) => a.firstConsumerStepIdx - b.firstConsumerStepIdx)[0]
  const retryStartIdx = retryCb ? retryCb.firstConsumerStepIdx : -1
  let ctrlUsesRetryCb = Boolean(retryCb && !skipSynthEconCtrl && (termPlan.collectionFreshVars.has(retryCb.varName) || Boolean(effectiveControl && (effectiveControl.pathAndQuery.includes(retryCb.origId) || (effectiveControl.requestBody?.includes(retryCb.origId) ?? false)))))

  let ctrlAfterIdx = -1, ctrlUsesDyn = false
  if (controlSynthesized && termPlan.usesDynamicUrlOrBody && !ctrlUsesRetryCb) {
    const deps = [...termPlan.dynamicDepSteps].sort((a, b) => a - b), maxDep = deps[deps.length - 1] ?? -1
    if (maxDep >= 0 && maxDep < terminalIdx && !termPlan.hasSealedUrlOrBodyDep && plans.slice(0, maxDep + 1).every(p => isReadExchange(p.exchange))) {
      ctrlAfterIdx = maxDep; ctrlUsesDyn = true
      warnings.push(`Synthesized clean control depends on dynamic value(s) from read-only hop(s) (${deps.map(d => `step_${d + 1}`).join(', ')}); placed after step_${maxDep + 1}.`)
    } else warnings.push('Synthesized clean control targets a terminal request with dynamic value(s) from mutating/sealed hop(s); verify control idempotency on replay.')
  }
  if (hasTemporalRevocation && !skipSynthEconCtrl && !ctrlUsesRetryCb && revStepIdx >= 0 && revStepIdx < terminalIdx) {
    ctrlAfterIdx = Math.max(ctrlAfterIdx, revStepIdx)
  }

  const lines: string[] = ['export default async function (ctx) {', `  const ch = ctx.chain(${JSON.stringify(chainId)}, ${JSON.stringify(terminalVulnClass)})`]
  lines.push(...st.uniqueFresh.declarationLines())
  if (st.needsSha256) lines.push('  const _sha256 = async (s) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(s)))), b => b.toString(16).padStart(2, "0")).join("")')
  if (activeCollectionFresh.length > 0) lines.push(...formatCollectionSelectorHelpers(activeCollectionFresh.some(cb => Boolean(cb.postCreatorPlan))))
  const seenHoistedFresh = new Set<string>()
  for (const cb of activeCollectionFresh) {
    if (seenHoistedFresh.has(cb.varName)) continue
    seenHoistedFresh.add(cb.varName)
    lines.push(`  let ${cb.varName} = ${JSON.stringify(cb.origId)}`)
  }
  for (const p of plans) {
    for (const f of p.freshIds) {
      if (seenHoistedFresh.has(f.varName)) continue
      seenHoistedFresh.add(f.varName)
      lines.push(`  let ${f.varName} = ${JSON.stringify(f.source.value)}`)
    }
  }
  const ctrlLine = (assignOnly = false, indent = '  ') => formatControlLine({ effectiveControl, terminalEx, termPlan, ctrlUsesDyn, attackerPersona, runOrigin, collectionSubMap, uniqueFresh: st.uniqueFresh, assignOnly, indent, keepAnonDeniedControl: ownerSetupIdx.size > 0 })
  const ctrlPreview = !skipSynthEconCtrl ? ctrlLine() : ''
  const isIdentChar = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36
  const ctrlRefsVar = (varName: string): boolean => {
    if (!ctrlPreview || !varName) return false
    let pos = ctrlPreview.indexOf(varName)
    while (pos >= 0) {
      const beforeOk = pos === 0 || !isIdentChar(ctrlPreview.charCodeAt(pos - 1))
      const afterIdx = pos + varName.length
      const afterOk = afterIdx >= ctrlPreview.length || !isIdentChar(ctrlPreview.charCodeAt(afterIdx))
      if (beforeOk && afterOk) return true
      pos = ctrlPreview.indexOf(varName, pos + 1)
    }
    return false
  }
  if (retryCb && !skipSynthEconCtrl && !ctrlUsesRetryCb && ctrlRefsVar(retryCb.varName)) {
    ctrlUsesRetryCb = true
  }
  const ctrlPreLoopCbs: CollectionFreshIdPlan[] = []
  if (!skipSynthEconCtrl && !ctrlUsesRetryCb) {
    for (const cb of activeCollectionFresh) {
      if (cb === retryCb || !ctrlRefsVar(cb.varName)) continue
      if (cb.afterStepIdx < 0) ctrlPreLoopCbs.push(cb)
      else ctrlAfterIdx = Math.max(ctrlAfterIdx, cb.afterStepIdx)
    }
  }
  const emittedSelectors = new Set<string>()
  const emitSelector = (cb: CollectionFreshIdPlan): void => {
    if (emittedSelectors.has(cb.varName)) return
    emittedSelectors.add(cb.varName)
    lines.push(...formatCollectionSelectorLines({ cb, isRetryTarget: cb === retryCb, attackerPersona, allowedSet, allowMultiTenant: allowMultiTenantPersona, runOrigin, metaByHandle, crossOwner, assignOnly: true }))
  }

  const dynPreRb = Boolean(emitBaselineReadback && readbackPlan && readbackPlan.usesDynamicUrlOrBody)
  const econEquation = emitBaselineReadback ? inferEconomicEquation(readbackPlan?.exchange) : undefined
  let ctrlEmitted = false
  const deferredCtrlEdges: string[] = []
  const flushDeferredCtrlEdges = (): void => {
    if (deferredCtrlEdges.length === 0) return
    lines.push(...deferredCtrlEdges)
    deferredCtrlEdges.length = 0
  }
  const pushStepEdges = (stepEdges: readonly CompiledEdge[]): void => {
    for (const e of stepEdges) {
      const line = formatEdgeLine(e, plans)
      if (e.kind === 'state_transition_binding' && !ctrlEmitted) deferredCtrlEdges.push(line)
      else lines.push(line)
    }
  }
  if (!skipSynthEconCtrl && !ctrlUsesRetryCb && ctrlAfterIdx < 0) {
    for (const cb of ctrlPreLoopCbs) emitSelector(cb)
    lines.push(ctrlLine())
    ctrlEmitted = true
  }
  if (emitBaselineReadback && readbackPlan && !dynPreRb) {
    const rbEx = readbackPlan.exchange
    lines.push(`  const baseRb = await ch.readback(${formatTarget(rbEx.origin, JSON.stringify(sanitizeControlPath(rbEx.pathAndQuery || '/')), runOrigin)}, ${formatHttpOpts({ method: rbEx.method || 'GET', persona: rbEx.persona?.trim() || attackerPersona, headersExpr: sanitizeControlHeaders(rbEx.requestHeaders) })})`)
  }
  for (const cb of activeCollectionFresh) if (cb.afterStepIdx < 0) emitSelector(cb)

  let emittedViaRetry = false
  for (let i = 0; i < plans.length; i += 1) {
    if (retryCb && i === retryStartIdx) {
      emitSelector(retryCb)
      const ctrlInRetryAfterIdx = !skipSynthEconCtrl && !ctrlUsesRetryCb && !ctrlEmitted && ctrlAfterIdx >= retryStartIdx ? ctrlAfterIdx : -1
      const extraSelectorsByStep = new Map<number, CollectionFreshIdPlan[]>()
      for (const cb of activeCollectionFresh) {
        if (cb === retryCb || emittedSelectors.has(cb.varName) || cb.afterStepIdx < retryStartIdx) continue
        const bucket = extraSelectorsByStep.get(cb.afterStepIdx) ?? []
        bucket.push(cb)
        extraSelectorsByStep.set(cb.afterStepIdx, bucket)
        emittedSelectors.add(cb.varName)
      }
      lines.push(...formatCollectionRetryBlockLines({
        retryCb, retryStartIdx, st, terminalIdx, raceConcurrency, dynPreRb, readbackPlan, asyncPollsByStep,
        ctrlUsesRetryCb, ctrlInRetryAfterIdx, ctrlLine: ctrlLine(true, '    '), extraSelectorsByStep,
        attackerPersona, allowedSet, allowMultiTenantPersona, warnings, runOrigin, metaByHandle, crossOwner, ownerSetupIdx,
      }))
      if (ctrlUsesRetryCb || ctrlInRetryAfterIdx >= 0) {
        ctrlEmitted = true
        flushDeferredCtrlEdges()
      }
      emittedViaRetry = true
      break
    }
    const p = plans[i]!, stepVar = `step_${p.stepNumber}`, isRaceStep = i === terminalIdx && raceConcurrency >= 2
    const stepPersona = ownerSetupIdx.has(i) ? p.exchange.persona!.trim() : resolveStepPersona(p, i === 0 || !st.edges.some(e => e.toStepIdx === i), attackerPersona, allowedSet, allowMultiTenantPersona, warnings, metaByHandle, crossOwner)
    if (i === terminalIdx && dynPreRb && readbackPlan) {
      lines.push(`  const preRb = await ctx.http_send(${formatTarget(readbackPlan.exchange.origin, readbackPlan.pathExpr, runOrigin, Boolean(readbackPlan.signedUrlCapVar))}, ${formatPlanHttpOpts(readbackPlan, attackerPersona, undefined, 'control')})`)
    }
    lines.push(
      isRaceStep ? `  const ${stepVar} = await ${formatRaceCall(p, raceConcurrency, dynPreRb, runOrigin, stepPersona)}` : `  const ${stepVar} = await ch.step(${formatTarget(p.exchange.origin, p.pathExpr, runOrigin, Boolean(p.signedUrlCapVar))}, ${formatPlanHttpOpts(p, undefined, { hopId: p.hopId, claimedDelta: stepClaimedDelta(p) }, ownerSetupIdx.has(i) ? 'setup' : (ownerSetupIdx.size > 0 && i === terminalIdx ? 'probe' : undefined), stepPersona)})`,
      ...p.seals.map(s => `  ${formatSealCall(s, stepVar)}`),
      ...p.freshIds.map(f => formatFreshIdDecl(f, stepVar, true)),
      ...p.vars.map(v => `  const ${v.varName} = ${stepJsAccess(v.source.jsAccess, stepVar)}`),
    )
    pushStepEdges(st.edges.filter(e => e.toStepIdx === i))
    if (!isRaceStep && p.exchange.status === 202 && (i < plans.length - 1 || Boolean(readbackPlan))) {
      const pollPlan = asyncPollsByStep.get(i); if (pollPlan) lines.push(formatAsyncAwaitLine(stepVar, pollPlan, attackerPersona, runOrigin))
    }
    for (const cb of activeCollectionFresh) if (cb.afterStepIdx === i) emitSelector(cb)
    if (!skipSynthEconCtrl && !ctrlUsesRetryCb && !ctrlEmitted && ctrlAfterIdx === i) {
      lines.push(ctrlLine())
      ctrlEmitted = true
      flushDeferredCtrlEdges()
    }
  }
  if (!skipSynthEconCtrl && !ctrlEmitted) {
    lines.push(ctrlLine())
    ctrlEmitted = true
  }
  flushDeferredCtrlEdges()
  if (readbackPlan) lines.push(`  const rb = await ch.readback(${formatTarget(readbackPlan.exchange.origin, readbackPlan.pathExpr, runOrigin, Boolean(readbackPlan.signedUrlCapVar))}, ${formatPlanHttpOpts(readbackPlan, attackerPersona)})`)

  const effOracleFamily = validOracleFamily ?? (emitBaselineReadback ? 'economic_conservation' : undefined)
  const termExExpr = raceConcurrency >= 2 ? (emittedViaRetry ? `(step_${termPlan.stepNumber}.results?.find(r => r.status >= 200 && r.status < 300) ?? step_${termPlan.stepNumber}.results?.[0])` : `step_${termPlan.stepNumber}.results?.[0]`) : `step_${termPlan.stepNumber}`
  const econOracleInput = emitBaselineReadback && readbackPlan && econEquation ? `oracleInput: { equation: ${JSON.stringify(econEquation)}, baselineReadbackExchangeId: ${dynPreRb ? 'preRb' : 'baseRb'}.exchangeId, finalReadbackExchangeId: rb.exchangeId }` : undefined
  const temporalOracleInput = hasTemporalRevocation && !skipSynthEconCtrl
    ? `oracleInput: { credentialKind: ${JSON.stringify(inferTemporalCredentialKind(plans[revStepIdx]!.exchange, terminalEx))}, revocationEventExchangeId: step_${plans[revStepIdx]!.stepNumber}.exchangeId, primaryDeniedCheckExchangeId: ctrl.exchangeId, secondarySuccessExchangeId: ${termExExpr}.exchangeId }`
    : undefined
  const oracleInputLine = temporalOracleInput ?? econOracleInput
  const prove = [
    `terminalHopId: ${JSON.stringify(termPlan.hopId)}`, `terminalExchange: ${termExExpr}`,
    ...(!skipSynthEconCtrl ? ['control: ctrl'] : []), ...(readbackPlan ? ['readback: rb'] : []),
    ...(effOracleFamily ? [`oracleFamily: ${JSON.stringify(effOracleFamily)}`] : []), ...(oracleInputLine ? [oracleInputLine] : []),
    `claimedImpact: ${JSON.stringify((submission.reproNotes?.trim() || submission.title || terminalVulnClass).slice(0, 240))}`,
  ]
  lines.push(
    `  const proof = await ch.prove({ ${prove.join(', ')} })`,
    `  return ctx.result({ title: ${JSON.stringify((submission.title || 'Compiled trace proof').slice(0, 300))}, severity: "high", description: proof.reason || ${JSON.stringify((submission.reproNotes?.trim() || submission.title || 'Compiled trace verification').slice(0, 500))} })`,
    '}',
  )
  const script = `${lines.join('\n')}\n`, bytes = Buffer.byteLength(script, 'utf8')
  if (bytes > MAX_SCRIPT_BYTES) { uncompilableReasons.push(`Compiled script exceeds 64 KiB limit (${bytes} bytes).`); return { ok: false, chainId, terminalVulnClass, inferredBindings: st.inferredBindings, controlSynthesized, warnings, uncompilableReasons } }
  return { ok: true, script, chainId, terminalVulnClass, inferredBindings: st.inferredBindings, controlSynthesized, warnings, uncompilableReasons }
}

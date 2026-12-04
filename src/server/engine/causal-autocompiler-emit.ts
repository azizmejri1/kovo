/**
 * V9-A4 Causal Chain Auto-Compiler emission helpers: `ReplaySpec` assembly and sealed-handle
 * `kovo_verify` snippet synthesis.
 *
 * Type-only imports from `./causal-autocompiler.ts` (zero runtime cycle), zero dynamic `RegExp`,
 * zero prose regexes, zero raw secret values in any emitted artifact.
 */
import { httpChainReplaySpecSchema } from '../../replay-spec.ts'
import { classifyPersonaMetadata, type PersonaMetadataInput } from '../persona-privilege.ts'
import { isCrossTenantOwnerPair } from '../verify/script/agent-script-proof.ts'
import { decodeProtocolRequest, decodeProtocolResponse, isProtocolReadOperation, isSemanticDenial, isSemanticSuccess } from '../protocol/index.ts'
import type {
  BrokerExchangeRecord, CompiledReplaySpec, ControlDescriptor, DerivedCryptoBindingRecord,
  ImpactTier, ReadbackDescriptor, ReplayRequestDescriptor, TerminalSelection,
} from './causal-autocompiler.ts'
import {
  extractCreatedResourceIds, extractEntityCollectionTargets, findCollectionArrayMatch, inferEconomicEquationFromJson,
  NON_TERMINAL_ENTITY_STATUSES, TERMINAL_ENTITY_STATUSES, type CollectionArrayMatch,
} from './option7-helpers.ts'
import { carriesAnonSyntheticSentinel, isSyntheticSentinelAuthorizationHeader, keepReplayHeader } from './replay-header-policy.ts'

type ReplayStepDraft = CompiledReplaySpec['steps'][number]

const AUTHORIZATION_HEADER_RE = /^authorization$/i
const JSON_PATH_RE = /^\$\.([A-Za-z0-9_.-]+)$/
const MUTATING_TIERS: ReadonlySet<ImpactTier> = new Set(['privileged_state_mutation', 'resource_mutation'])
const PREREQ_MUTATING: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PREREQ_READ: ReadonlySet<string> = new Set(['GET', 'HEAD'])
const PREREQ_VERSION_RE = /^v\d+$/i
const PREREQ_ID_SEG_RE = /^(?:\d+|[0-9a-f]{8,}|[a-z]{2,10}_[A-Za-z0-9_-]{4,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*)$/i

const isAnonPersona = (personaId?: string): boolean => { const n = (personaId ?? '').trim().toLowerCase(); return !n || n === 'anon' || n === 'anonymous' || n === 'unauthenticated' || n === 'guest' }
const baseAccountOf = (personaId?: string): string => { const n = (personaId ?? '').trim().toLowerCase(); return isAnonPersona(n) ? '' : (n.split('__')[0] ?? '') }
const sameActorOrAccount = (a?: string, b?: string): boolean => { const na = (a ?? '').trim().toLowerCase(), nb = (b ?? '').trim().toLowerCase(); return !isAnonPersona(na) && !isAnonPersona(nb) && (na === nb || baseAccountOf(na) === baseAccountOf(nb)) }
const MULTI_TENANT_HANDLE_RE = /(?:^|[_-])(?:dual|multi[_-]?tenant|cross[_-]?tenant)(?:[_-]|$)|__/i
const isForbiddenPrereqPersona = (
  priorPersona?: string,
  targetPersona?: string,
  terminalPersona?: string,
  basePersona?: string,
): boolean => {
  if (isAnonPersona(priorPersona)) return false
  const priorCls = classifyPersonaMetadata({ handle: priorPersona! })
  const priorMultiTenant = priorCls.multiTenant || MULTI_TENANT_HANDLE_RE.test(priorPersona!)
  const targetCls = !isAnonPersona(targetPersona) ? classifyPersonaMetadata({ handle: targetPersona! }) : null
  const termCls = !isAnonPersona(terminalPersona) ? classifyPersonaMetadata({ handle: terminalPersona! }) : null
  const baseCls = !isAnonPersona(basePersona) ? classifyPersonaMetadata({ handle: basePersona! }) : null
  const baseMultiTenant = Boolean(baseCls?.multiTenant || (basePersona && MULTI_TENANT_HANDLE_RE.test(basePersona)))
  if (priorCls.elevated && !targetCls?.elevated && !termCls?.elevated && !baseCls?.elevated && !isCrossTenantOwnerPair({ handle: priorPersona! }, { handle: targetPersona ?? terminalPersona ?? '' })) return true
  if (priorMultiTenant && !sameActorOrAccount(priorPersona, targetPersona) && !sameActorOrAccount(priorPersona, terminalPersona) && !baseMultiTenant) return true
  return false
}
const pathEntityIds = (path: string): string[] =>
  path.split('?')[0]!.split('/').filter(s => s.length >= 4 && !PREREQ_VERSION_RE.test(s) && PREREQ_ID_SEG_RE.test(s))
const collectionPrefixOf = (path: string): string =>
  path.split('?')[0]!.toLowerCase().split('/').find(s => s.length > 0 && !PREREQ_VERSION_RE.test(s)) ?? ''
const GENERIC_LINK_TOKENS: ReadonlySet<string> = new Set([
  'true', 'false', 'null', 'undefined', 'draft', 'pending', 'open', 'active', 'inactive', 'approved', 'rejected',
  'completed', 'failed', 'success', 'status', 'state', 'member', 'viewer', 'admin', 'owner', 'finance', 'default',
  'public', 'private', 'localhost', 'application/json', 'text/plain', 'text/html', 'us-east-1', 'us-west-2',
])
const SKIP_LINK_HEADERS: ReadonlySet<string> = new Set([
  'content-type', 'accept', 'accept-language', 'user-agent', 'authorization', 'proxy-authorization', 'cookie',
  'origin', 'referer', 'host', 'connection', 'content-length', 'cache-control', 'pragma',
])
function collectExchangeRequestTokens(ex: BrokerExchangeRecord, out: Set<string>): void {
  const add = (raw: string): void => {
    const t = raw.trim()
    if (t.length < 4 || t.length > 256 || t.startsWith('cap:') || t.toLowerCase().includes('[redacted')) return
    const nfkc = t.normalize('NFKC').trim().toLowerCase()
    if (nfkc.length < 4 || GENERIC_LINK_TOKENS.has(nfkc)) return
    out.add(t)
    out.add(nfkc)
  }
  const [rawPath = '/', rawQuery = ''] = ex.path.split('?')
  for (const seg of rawPath.split('/')) {
    if (!seg || PREREQ_VERSION_RE.test(seg)) continue
    add(seg)
    try { const dec = decodeURIComponent(seg); if (dec !== seg) add(dec) } catch { /* ignore */ }
  }
  if (rawQuery) for (const [, v] of new URLSearchParams(rawQuery).entries()) add(v)
  for (const v of Object.values(ex.query ?? {})) if (typeof v === 'string') add(v)
  for (const [k, v] of Object.entries(ex.headers ?? {})) if (!SKIP_LINK_HEADERS.has(k.toLowerCase()) && typeof v === 'string') add(v)
  const walk = (node: unknown, depth: number): void => {
    if (depth > 4 || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number') { add(String(node)); return }
    if (Array.isArray(node)) { for (let i = 0; i < Math.min(node.length, 24); i += 1) walk(node[i], depth + 1); return }
    if (typeof node === 'object') for (const v of Object.values(node as Record<string, unknown>)) walk(v, depth + 1)
  }
  let bodyNode: unknown = ex.body
  if (typeof bodyNode === 'string') {
    const trimmed = bodyNode.trim()
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try { bodyNode = JSON.parse(trimmed) } catch { /* keep raw string */ }
    }
  }
  walk(bodyNode, 0)
}
const STRUCTURED_LINK_RE = /[\d_\-.@:/]/
const MIXED_CASE_UPPER_RE = /[A-Z]/
const MIXED_CASE_LOWER_RE = /[a-z]/
const isStructuredLinkToken = (t: string): boolean => t.length >= 16 || STRUCTURED_LINK_RE.test(t) || (MIXED_CASE_UPPER_RE.test(t) && MIXED_CASE_LOWER_RE.test(t))
const ROLE_MUTATION_SEGMENTS: ReadonlySet<string> = new Set(['role', 'roles', 'member', 'members', 'membership', 'memberships', 'user', 'users', 'permission', 'permissions', 'grant', 'grants', 'scim'])
const isRoleMutationPath = (path: string): boolean => path.split('?')[0]!.toLowerCase().split('/').some(s => ROLE_MUTATION_SEGMENTS.has(s))

function responseFeedsTarget(prior: BrokerExchangeRecord, target: BrokerExchangeRecord): boolean {
  if (prior.responseJson === undefined || prior.responseJson === null) return false
  const targetTokens = new Set<string>()
  collectExchangeRequestTokens(target, targetTokens)
  if (targetTokens.size === 0) return false
  const priorReqTokens = new Set<string>()
  collectExchangeRequestTokens(prior, priorReqTokens)
  let visited = 0
  const walk = (node: unknown, depth: number): boolean => {
    if (depth > 4 || visited > 96 || node === null || node === undefined) return false
    if (typeof node === 'string' || typeof node === 'number') {
      const t = String(node).trim()
      if (t.length < 4 || t.length > 256 || t.startsWith('cap:') || t.toLowerCase().includes('[redacted')) return false
      if (!isStructuredLinkToken(t)) return false
      const nfkc = t.normalize('NFKC').trim().toLowerCase()
      if (nfkc.length < 4 || GENERIC_LINK_TOKENS.has(nfkc)) return false
      if (priorReqTokens.has(t) || priorReqTokens.has(nfkc)) return false
      return targetTokens.has(t) || targetTokens.has(nfkc)
    }
    visited += 1
    if (Array.isArray(node)) return node.slice(0, 24).some(item => walk(item, depth + 1))
    if (typeof node === 'object') return Object.values(node as Record<string, unknown>).some(v => walk(v, depth + 1))
    return false
  }
  return walk(prior.responseJson, 0)
}
function isParentCollectionRead(prior: BrokerExchangeRecord, target: BrokerExchangeRecord): boolean {
  if (!PREREQ_READ.has(prior.method) || prior.origin !== target.origin) return false
  const priorClean = (prior.path.split('?')[0] ?? '/').replace(/\/+$/, '').toLowerCase() || '/'
  return extractEntityCollectionTargets(target.path).some(t => t.collectionPath.replace(/\/+$/, '').toLowerCase() === priorClean)
}

/** Audit #8 D1 + v10 cross-tenant owner provenance prior: distinct named accounts where both are non-elevated non-multi-tenant OR form a valid single-tenant cross-tenant owner pair (`actorTenant !== targetTenant`). */
const metaCand = (handle: string, md?: readonly PersonaMetadataInput[]) => { const m = md?.find(p => p.handle === handle); return m ? { ...m, handle } : { handle } }
const isElevatedOrMultiTenantHandle = (handle: string, md?: readonly PersonaMetadataInput[]): boolean => { const c = classifyPersonaMetadata(metaCand(handle, md)); return c.elevated || c.multiTenant }
const isOwnerProvenancePrior = (owner?: string, attacker?: string, terminal?: string, md?: readonly PersonaMetadataInput[]): boolean => !isAnonPersona(owner) && !isAnonPersona(attacker) && !sameActorOrAccount(owner, attacker)
  && (isAnonPersona(terminal) || sameActorOrAccount(attacker, terminal)) && !MULTI_TENANT_HANDLE_RE.test(owner!) && !MULTI_TENANT_HANDLE_RE.test(attacker!)
  && ((!isElevatedOrMultiTenantHandle(owner!, md) && !isElevatedOrMultiTenantHandle(attacker!, md)) || isCrossTenantOwnerPair(metaCand(owner!, md), metaCand(attacker!, md)))
const isProtocolReadEx = (ex: { method: string; path?: string; query?: Record<string, string>; headers?: Record<string, string>; body?: unknown }): boolean =>
  ex.path !== undefined ? isProtocolReadOperation(decodeProtocolRequest({ method: ex.method, path: ex.path, query: ex.query, headers: ex.headers, body: ex.body })) : PREREQ_READ.has(ex.method.toUpperCase())
export const isOwnerSetupHop = (hop: { method: string; status: number; personaId?: string; path?: string; headers?: Record<string, string>; body?: unknown }, terminalPersonaId?: string, md?: readonly PersonaMetadataInput[]): boolean => !isProtocolReadEx(hop) && PREREQ_MUTATING.has(hop.method.toUpperCase()) && hop.status >= 200 && hop.status < 300 && !isAnonPersona(terminalPersonaId) && isOwnerProvenancePrior(hop.personaId, terminalPersonaId, terminalPersonaId, md)
export const ownerSetupExchangeIds = (hops: ReadonlyArray<{ exchangeId: string; method: string; status: number; personaId?: string }>, md?: readonly PersonaMetadataInput[]): string[] => hops.slice(0, -1).filter(h => isOwnerSetupHop(h, hops[hops.length - 1]?.personaId, md)).map(h => h.exchangeId)
/** Select up to `maxCount` bounded prior stateful prerequisite exchanges (2xx writes, 202 async triggers, cross-origin value-linked reads, or dual-account primes). */
export function selectStatefulPrerequisites(params: {
  exchanges: readonly BrokerExchangeRecord[]
  target: BrokerExchangeRecord
  excluded: ReadonlySet<string>
  depth: number
  maxCount: number
  resourceFamilyOf: (path: string) => string
  chronologicalKey: (ex: Pick<BrokerExchangeRecord, 'seq' | 'timestamp' | 'exchangeId'>) => string
  walkedParent?: boolean
  terminalPersonaId?: string
  basePersonaId?: string
}): BrokerExchangeRecord[] {
  const { exchanges, target, excluded, depth, maxCount, resourceFamilyOf, chronologicalKey, walkedParent = false, terminalPersonaId, basePersonaId } = params
  if (maxCount <= 0) return []
  const targetIs4xx5xx = depth >= 1 && target.status >= 400 && target.status < 600
  const targetIs2xx = target.status >= 200 && target.status < 300
  if (!targetIs4xx5xx && !targetIs2xx) return []
  const targetIds = new Set(pathEntityIds(target.path))
  const targetColl = collectionPrefixOf(target.path)
  const targetFam = resourceFamilyOf(target.path)
  const targetReq = decodeProtocolRequest({ origin: target.origin, method: target.method, path: target.path, query: target.query, headers: target.headers, body: target.body }), targetIsReadAtRoot = depth === 0 && isProtocolReadOperation(targetReq)
  const targetHadPriorDenied = targetIsReadAtRoot && exchanges.some(ex => { if (ex.seq >= target.seq || ex.origin !== target.origin || ex.method !== target.method) return false; const exReq = decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, query: ex.query, headers: ex.headers, body: ex.body }); if (targetReq.transport !== 'rest' ? (exReq.transport !== targetReq.transport || exReq.operationKey !== targetReq.operationKey) : resourceFamilyOf(ex.path) !== targetFam) return false; return ex.status === 401 || ex.status === 403 || (exReq.transport !== 'rest' && isSemanticDenial(decodeProtocolResponse(exReq, { status: ex.status, headers: ex.responseHeaders, body: ex.responseBody, json: ex.responseJson }))) })
  const sharesEntity = (ex: BrokerExchangeRecord): boolean => targetIds.size > 0 && pathEntityIds(ex.path).some(id => targetIds.has(id)), valueLinkedIds = new Set<string>()
  const cands = exchanges.filter(prior => {
    if (prior.seq >= target.seq || prior.status < 200 || prior.status >= 300 || prior.exchangeId === target.exchangeId || excluded.has(prior.exchangeId)) return false
    const priorReq = decodeProtocolRequest({ origin: prior.origin, method: prior.method, path: prior.path, query: prior.query, headers: prior.headers, body: prior.body })
    if (prior.responseJson !== undefined || typeof prior.responseBody === 'string') { const pRes = decodeProtocolResponse(priorReq, { status: prior.status, headers: prior.responseHeaders, body: prior.responseBody, json: prior.responseJson }); if (priorReq.transport === 'rest' ? isSemanticDenial(pRes) : !isSemanticSuccess(pRes)) return false }
    if (prior.origin === target.origin && prior.method === target.method && prior.path === target.path && prior.personaId === target.personaId && priorReq.operationKey === targetReq.operationKey) return false
    if (isForbiddenPrereqPersona(prior.personaId, target.personaId, terminalPersonaId, basePersonaId)) return false
    const sameOrig = prior.origin === target.origin, sameAcc = sameActorOrAccount(prior.personaId, target.personaId), isRead = isProtocolReadOperation(priorReq), isMut = !isRead && PREREQ_MUTATING.has(prior.method)
    const baseActorCompat = sameAcc || isAnonPersona(prior.personaId) || isAnonPersona(target.personaId)
    if (targetIs4xx5xx) return sameOrig && isMut && baseActorCompat
    const entMatch = sharesEntity(prior), collMatch = targetColl.length > 0 && collectionPrefixOf(prior.path) === targetColl
    const sameFam = resourceFamilyOf(prior.path) === targetFam
    const valueLinked = responseFeedsTarget(prior, target)
    if (!baseActorCompat && !(isMut && (entMatch || valueLinked) && isOwnerProvenancePrior(prior.personaId, target.personaId, terminalPersonaId))) return false
    if (valueLinked) valueLinkedIds.add(prior.exchangeId)
    if (!sameOrig && !(isMut && (entMatch || (collMatch && targetIds.size > 0) || valueLinked)) && !(isRead && valueLinked)) return false
    if (walkedParent) {
      if (isMut) return entMatch || valueLinked || (targetIds.size === 0 && sameFam)
      return isRead && valueLinked && !isParentCollectionRead(prior, target)
    }
    if (isMut) {
      const roleGrantPrereq = targetHadPriorDenied && isRoleMutationPath(prior.path) && (sameAcc || (prior.consumedCapabilities?.length ?? 0) > 0)
      return (!targetIsReadAtRoot || entMatch || collMatch || valueLinked || prior.status === 202 || roleGrantPrereq)
        && (sameAcc || isAnonPersona(target.personaId) || entMatch || valueLinked || roleGrantPrereq)
    }
    return isRead && (valueLinked || (sameAcc && entMatch))
  })
  cands.sort((a, b) =>
    Number(sameActorOrAccount(b.personaId, target.personaId)) - Number(sameActorOrAccount(a.personaId, target.personaId))
    || Number(b.personaId === target.personaId) - Number(a.personaId === target.personaId)
    || Number(sharesEntity(b)) - Number(sharesEntity(a))
    || Number(valueLinkedIds.has(b.exchangeId)) - Number(valueLinkedIds.has(a.exchangeId))
    || Number(b.status === 202) - Number(a.status === 202)
    || Number(PREREQ_MUTATING.has(b.method)) - Number(PREREQ_MUTATING.has(a.method))
    || compareStr(chronologicalKey(b), chronologicalKey(a)),
  )
  const out: BrokerExchangeRecord[] = [], seenFam = new Set<string>()
  const cap = targetIs4xx5xx ? 1 : maxCount
  for (const c of cands) {
    const cReq = decodeProtocolRequest({ origin: c.origin, method: c.method, path: c.path, query: c.query, headers: c.headers, body: c.body })
    const key = cReq.transport !== 'rest' ? `${c.origin}|${cReq.operationKey}` : `${c.origin}|${c.method}|${resourceFamilyOf(c.path)}`
    if (seenFam.has(key)) continue; seenFam.add(key); out.push(c); if (out.length >= cap) break
  }
  return out
}

export interface EmitCapInfo {
  handle: string
  minterExchangeId?: string
  derivation?: { kind: 'hmac' | 'hash'; alg?: string; inputHandles: string[] }
  bindingLocation?: string
  sourceSelector?: string
}

export interface EmitHopModel {
  hopId: string
  exchange: BrokerExchangeRecord
  consumed: Array<{ cap: EmitCapInfo }>
  mintedHandles: string[]
  derivations: DerivedCryptoBindingRecord[]
  request: {
    origin: string; method: string; pathAndQuery: string; headers: Record<string, string>; body: unknown
    personaId?: string; extracts: Array<{ varName: string; from: 'header' | 'json'; selector: string }>
  }
}

export const compareStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
export const clampText = (text: string, max: number): string => (text.length <= max ? text : `${text.slice(0, Math.max(1, max - 3))}...`)

export function pathAndQueryOf(path: string, query?: Record<string, string>): string {
  if (!query || Object.keys(query).length === 0) return path
  const qIdx = path.indexOf('?')
  const basePath = qIdx >= 0 ? path.slice(0, qIdx) : path
  const merged = new Map<string, string>()
  if (qIdx >= 0) for (const [k, v] of new URLSearchParams(path.slice(qIdx + 1)).entries()) merged.set(k, v)
  for (const k of Object.keys(query).sort(compareStr)) merged.set(k, query[k]!)
  const qs = [...merged.keys()].sort(compareStr).map(k => `${encodeURIComponent(k)}=${encodeURIComponent(merged.get(k)!)}`).join('&')
  return qs.length > 0 ? `${basePath}?${qs}` : basePath
}

/** Declarative spec steps never embed a literal Authorization (schema invariant): the anon sentinel lives only in the `kovo_verify` snippet. */
function stepRequestOf(request: { origin: string; method: string; pathAndQuery: string; headers: Record<string, string>; body: unknown; personaId?: string }): ReplayStepDraft['request'] {
  const safeHdrs: Record<string, string> = {}
  for (const [n, v] of Object.entries(request.headers)) {
    const key = n.trim().slice(0, 64)
    if (!key || isSyntheticSentinelAuthorizationHeader(key, v)) continue
    safeHdrs[key] = String(v).slice(0, 1024)
  }
  const rawPq = request.pathAndQuery.startsWith('/') && !request.pathAndQuery.startsWith('//')
    ? request.pathAndQuery : `/${request.pathAndQuery.replace(/^\/+/, '')}`
  const pathAndQuery = (rawPq.length <= 4096 ? rawPq : rawPq.slice(0, 4096)) || '/'
  return {
    origin: request.origin, method: request.method as ReplayStepDraft['request']['method'], pathAndQuery,
    ...(Object.keys(safeHdrs).length > 0 ? { headers: safeHdrs } : {}),
    ...(request.personaId !== undefined ? { persona: request.personaId } : {}),
    ...(request.body !== undefined ? (typeof request.body === 'string' ? { textBody: clampText(request.body, 32_768) } : { jsonBody: request.body }) : {}),
    followRedirects: false,
  }
}

function hopStepOf(hop: EmitHopModel, hopCtx: { index: number; total: number; tier: ImpactTier; family: string; ownerSetup: boolean }): ReplayStepDraft {
  const isTerminalStep = hop.hopId === `hop_${hopCtx.index + 1}`, shortPath = clampText(hop.exchange.path, 160)
  const description = isTerminalStep ? `Terminal probe (${hopCtx.tier}): ${hop.exchange.method} ${shortPath} on resource family ${hopCtx.family}.`
    : `${hopCtx.ownerSetup ? 'Owner setup (victim provisioning, as owner persona) ' : 'Causal '}hop ${hopCtx.index + 1}/${hopCtx.total}: ${hop.exchange.method} ${shortPath} (observed ${hop.exchange.status}; consumed ${hop.consumed.length} sealed capability binding(s); minted ${hop.mintedHandles.length}).`
  const extracts = hop.request.extracts.slice(0, 8).map(e => ({ ...e, selector: e.selector.slice(0, 256) }))
  return {
    id: hop.hopId, role: isTerminalStep ? 'probe' : 'setup', description: clampText(description, 400),
    expectedStatus: hop.exchange.status, request: stepRequestOf(hop.request),
    ...(extracts.length > 0 ? { extract: extracts } : {}),
  }
}

function descriptorStepOf(id: string, role: ReplayStepDraft['role'], prefix: string, descriptor: { request: ReplayRequestDescriptor; expectedStatus?: number[] }, family: string): ReplayStepDraft {
  const request = descriptor.request
  return {
    id, role, description: clampText(`${prefix} (${family}): ${request.method} ${clampText(request.path, 160)}.`, 400),
    ...(role === 'control' ? { expectedStatus: descriptor.expectedStatus?.length ? [...descriptor.expectedStatus] : [401, 403, 404] } : { expectedStatus: [200] }),
    request: stepRequestOf({
      origin: request.origin, method: request.method, pathAndQuery: pathAndQueryOf(request.path, request.query),
      headers: Object.fromEntries(Object.entries(request.headers ?? {}).filter(([name, value]) => keepReplayHeader(name, value, request.personaId)).sort(([a], [b]) => compareStr(a, b))),
      body: request.body, personaId: request.personaId,
    }),
  }
}

/** Assemble and schema-validate the `http_chain` `ReplaySpec` for a compiled causal draft. */
export function buildReplaySpec(params: {
  terminal: TerminalSelection
  control: ControlDescriptor
  hops: readonly EmitHopModel[]
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor }
  onInvalidSpec: (message: string) => Error
}): CompiledReplaySpec {
  const { terminal, control, hops, readbacks, onInvalidSpec } = params
  const mutating = MUTATING_TIERS.has(terminal.impactTier)
  const capCount = new Set(hops.flatMap(hop => [...hop.consumed.map(entry => entry.cap.handle), ...hop.mintedHandles])).size
  const title = clampText(`Auto-compiled causal chain: ${terminal.impactTier} via ${terminal.method} ${terminal.resourceFamily}`, 200)
  const severityRationale = clampText(`The ${terminal.impactTier} terminal on resource family ${terminal.resourceFamily} is reachable only through a ${hops.length}-hop capability chain; the paired control request is expected to be denied (401/403/404).`, 800)
  const impact = clampText(`A ${hops.length}-hop capability chain binding ${capCount} sealed capabilities unlocks ${terminal.method} ${terminal.resourceFamily}; the differential control on the same route fails with 401/403/404, demonstrating that the terminal lacks authorization enforcement.`, 1200)
  const remediation = clampText(`Enforce server-side authorization on the ${terminal.resourceFamily} route family: validate the acting persona's role and the terminal precondition; never accept chain-derived handles or capability bindings as proof of authorization.`, 1500)
  const recheckInstructions = clampText(`Replay the control step (${terminal.method} ${clampText(terminal.path, 120)}) with the base persona and confirm denial; then replay the hop chain and confirm the terminal no longer succeeds.`, 1000)
  const steps: ReplayStepDraft[] = [descriptorStepOf('control', 'control', control.source === 'observed' ? 'Differential control (observed)' : 'Differential control (synthesized)', control, terminal.resourceFamily)]
  for (let i = 0; i < hops.length; i += 1) {
    if (i === hops.length - 1 && readbacks.preMutation !== undefined) steps.push(descriptorStepOf('readback_pre', 'setup', `Pre-mutation readback (${readbacks.preMutation.source})`, readbacks.preMutation, terminal.resourceFamily))
    steps.push(hopStepOf(hops[i]!, { index: i, total: hops.length, tier: terminal.impactTier, family: terminal.resourceFamily, ownerSetup: i < hops.length - 1 && isOwnerSetupHop(hops[i]!.exchange, hops[hops.length - 1]!.exchange.personaId) }))
  }
  if (readbacks.postMutation !== undefined) steps.push(descriptorStepOf('readback_post', 'probe', `Post-mutation readback (${readbacks.postMutation.source})`, readbacks.postMutation, terminal.resourceFamily))
  if (steps.length > 12) steps.splice(1, steps.length - 12)
  const spec: CompiledReplaySpec = {
    version: 1, kind: 'http_chain', origin: terminal.origin, title, category: 'broken-access-control',
    cwe: mutating ? 'CWE-862' : 'CWE-200', severity: mutating ? 'high' : 'medium',
    severityRationale, impact, remediation, recheckInstructions, expectControlDenied: true, spaCatchallControl: false, steps,
  }
  const parsed = httpChainReplaySpecSchema.safeParse(spec)
  if (!parsed.success) throw onInvalidSpec(`Compiled replay draft failed Kovo's ReplaySpec validator (${parsed.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('; ')}).`)
  return spec
}

function collectRequestLiteralTokens(pathAndQuery: string, body: unknown, out: Set<string>): void {
  const qIdx = pathAndQuery.indexOf('?')
  const pathPart = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery
  const queryPart = qIdx >= 0 ? pathAndQuery.slice(qIdx + 1) : ''
  for (const seg of pathPart.split('/')) {
    if (seg.length >= 4) {
      out.add(seg)
      try { const dec = decodeURIComponent(seg); if (dec.length >= 4) out.add(dec) } catch { /* ignore */ }
    }
  }
  if (queryPart) {
    for (const [, v] of new URLSearchParams(queryPart).entries()) if (v.length >= 4) out.add(v)
  }
  const walk = (node: unknown, depth: number): void => {
    if (depth > 4 || node === null || node === undefined) return
    if (typeof node === 'string') { const t = node.trim(); if (t.length >= 4) out.add(t); return }
    if (Array.isArray(node)) { for (let i = 0; i < Math.min(node.length, 16); i += 1) walk(node[i], depth + 1); return }
    if (typeof node === 'object') for (const v of Object.values(node as Record<string, unknown>)) walk(v, depth + 1)
  }
  walk(body, 0)
}

function substituteUrlExpr(origin: string, pathAndQuery: string, activeIds: ReadonlyMap<string, string>): { expr: string; substituted: boolean } {
  if (activeIds.size === 0) return { expr: JSON.stringify(`${origin}${pathAndQuery}`), substituted: false }
  const qIdx = pathAndQuery.indexOf('?')
  const rawPath = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery
  const rawQuery = qIdx >= 0 ? pathAndQuery.slice(qIdx + 1) : ''
  const parts: Array<{ lit?: string; expr?: string }> = [{ lit: origin }]
  let substituted = false
  const segs = rawPath.split('/')
  for (let i = 0; i < segs.length; i += 1) {
    if (i > 0) parts.push({ lit: '/' })
    const seg = segs[i]!
    if (!seg) continue
    let dec = seg
    try { dec = decodeURIComponent(seg) } catch { /* ignore */ }
    const varName = activeIds.get(dec) ?? activeIds.get(seg)
    if (varName) { parts.push({ expr: `encodeURIComponent(${varName})` }); substituted = true }
    else parts.push({ lit: seg })
  }
  if (rawQuery) {
    parts.push({ lit: '?' })
    const entries = [...new URLSearchParams(rawQuery).entries()]
    entries.forEach(([k, v], idx) => {
      if (idx > 0) parts.push({ lit: '&' })
      const varName = activeIds.get(v)
      if (varName) { parts.push({ lit: `${encodeURIComponent(k)}=` }, { expr: `encodeURIComponent(${varName})` }); substituted = true }
      else parts.push({ lit: `${encodeURIComponent(k)}=${encodeURIComponent(v)}` })
    })
  }
  if (!substituted) return { expr: JSON.stringify(`${origin}${pathAndQuery}`), substituted: false }
  const tpl = parts.map(p => (p.expr !== undefined ? `\${${p.expr}}` : (p.lit ?? '').split('\\').join('\\\\').split('`').join('\\`').split('${').join('\\${'))).join('')
  return { expr: `\`${tpl}\``, substituted: true }
}

const SAFE_JS_PROP_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/

function substituteJsonExpr(node: unknown, activeIds: ReadonlyMap<string, string>): { expr: string; substituted: boolean } {
  if (typeof node === 'string') {
    const varName = activeIds.get(node.trim())
    return varName ? { expr: varName, substituted: true } : { expr: JSON.stringify(node), substituted: false }
  }
  if (node === null || typeof node !== 'object') return { expr: JSON.stringify(node), substituted: false }
  if (Array.isArray(node)) {
    let substituted = false
    const items = node.map(item => { const r = substituteJsonExpr(item, activeIds); if (r.substituted) substituted = true; return r.expr })
    return { expr: `[${items.join(', ')}]`, substituted }
  }
  let substituted = false
  const pairs = Object.entries(node as Record<string, unknown>).map(([k, v]) => {
    const r = substituteJsonExpr(v, activeIds)
    if (r.substituted) substituted = true
    return `${SAFE_JS_PROP_RE.test(k) ? k : JSON.stringify(k)}: ${r.expr}`
  })
  return { expr: `{ ${pairs.join(', ')} }`, substituted }
}

interface SnippetCollectionBinding {
  varName: string
  candsVarName: string
  origId: string
  collectionPath: string
  listEx?: BrokerExchangeRecord
  listMatch?: CollectionArrayMatch
  postCreatorEx?: BrokerExchangeRecord
  afterHopIdx: number
  firstConsumerHopIdx: number
}

function discoverSnippetCollectionBindings(params: {
  hops: readonly EmitHopModel[]
  allExchanges: readonly BrokerExchangeRecord[]
  capsByHandle: ReadonlyMap<string, EmitCapInfo>
  hopIdByExchange: ReadonlyMap<string, string>
  assignedValues: Set<string>
  startSeq: number
}): SnippetCollectionBinding[] {
  const { hops, allExchanges, capsByHandle, hopIdByExchange, assignedValues } = params
  let seq = params.startSeq
  const hopIdxByExId = new Map(hops.map((h, idx) => [h.exchange.exchangeId, idx] as const))
  const out: SnippetCollectionBinding[] = []
  const seenOrig = new Set<string>()
  const cleanPath = (p: string): string => (p.split('?')[0] ?? '/').replace(/\/+$/, '').toLowerCase() || '/'

  for (let i = 0; i < hops.length; i += 1) {
    const hop = hops[i]!
    if (isProtocolReadEx(hop.exchange) || !PREREQ_MUTATING.has(hop.exchange.method)) continue
    for (const target of extractEntityCollectionTargets(hop.exchange.path)) {
      const { entityId: origId, collectionPath } = target
      if (assignedValues.has(origId) || seenOrig.has(origId)) continue
      const collClean = cleanPath(collectionPath)
      let bestList: { ex: BrokerExchangeRecord; match?: CollectionArrayMatch; score: number } | undefined
      let bestPost: BrokerExchangeRecord | undefined
      for (const cand of allExchanges) {
        if (cand.exchangeId === hop.exchange.exchangeId || cand.status < 200 || cand.status >= 300) continue
        if (cand.origin !== hop.exchange.origin) continue
        const candClean = cleanPath(cand.path)
        if (PREREQ_READ.has(cand.method)) {
          const match = cand.responseJson !== undefined ? findCollectionArrayMatch(cand.responseJson, origId) : null
          const exactPath = candClean === collClean
          if (!match && !exactPath) continue
          const before = cand.seq < hop.exchange.seq
          const score = (match ? 10 : 0) + (exactPath ? 6 : 0) + (before ? 2 : 0)
          if (!bestList || score > bestList.score || (score === bestList.score && cand.seq >= bestList.ex.seq)) {
            bestList = { ex: cand, ...(match ? { match } : {}), score }
          }
        } else if (cand.method === 'POST' && (cand.status === 200 || cand.status === 201) && candClean === collClean) {
          if (!bestPost || cand.seq >= bestPost.seq) bestPost = cand
        }
      }
      if (!bestList && !bestPost) continue
      seenOrig.add(origId)
      assignedValues.add(origId)
      let afterHopIdx = -1
      const depEx = bestList?.ex ?? bestPost
      for (const h of depEx?.consumedCapabilities ?? []) {
        const minterEx = capsByHandle.get(h)?.minterExchangeId
        const mIdx = minterEx ? hopIdxByExId.get(minterEx) : undefined
        if (mIdx !== undefined && mIdx < i && mIdx > afterHopIdx) afterHopIdx = mIdx
      }
      const listInHops = bestList ? hopIdxByExId.get(bestList.ex.exchangeId) : undefined
      if (listInHops !== undefined && listInHops < i && listInHops > afterHopIdx) afterHopIdx = listInHops
      const num = ++seq
      out.push({
        varName: `freshId_${num}`,
        candsVarName: `_freshCands_${num}`,
        origId,
        collectionPath,
        ...(bestList ? { listEx: bestList.ex, ...(bestList.match ? { listMatch: bestList.match } : {}) } : {}),
        ...(bestPost ? { postCreatorEx: bestPost } : {}),
        afterHopIdx,
        firstConsumerHopIdx: i,
      })
    }
  }
  void hopIdByExchange
  return out
}

function formatSnippetCollectionHelpers(): string[] {
  return [
    `const _NON_TERM = new Set(${JSON.stringify([...NON_TERMINAL_ENTITY_STATUSES])})`,
    `const _TERM = new Set(${JSON.stringify([...TERMINAL_ENTITY_STATUSES])})`,
    `const _pickFreshIds = (json, origId, idKey, statusKey) => {`,
    `  const findArr = (n, d) => { if (d > 3 || !n || typeof n !== 'object') return null; if (Array.isArray(n)) return n.some(x => x && typeof x === 'object' && !Array.isArray(x)) ? n : null; for (const v of Object.values(n)) { const h = findArr(v, d + 1); if (h) return h } return null }`,
    `  const raw = (Array.isArray(json) ? json : findArr(json, 0)) || []`,
    `  const t1 = [], t2 = [], t3 = [], seen = new Set()`,
    `  for (const it of raw) { if (!it || typeof it !== 'object' || Array.isArray(it)) continue; const id = String(it[idKey] ?? it.id ?? '').trim(); if (!id || id === origId || seen.has(id)) continue; seen.add(id); const st = String(it[statusKey] ?? it.status ?? it.state ?? '').trim().toLowerCase(); if (st && _NON_TERM.has(st)) t1.push(id); else if (!st || !_TERM.has(st)) t2.push(id); else t3.push(id) }`,
    `  return [...t1, ...t2, ...t3].slice(0, 3)`,
    `}`,
  ]
}

function formatSnippetAuxCall(
  varName: string,
  ex: BrokerExchangeRecord,
  capsByHandle: ReadonlyMap<string, EmitCapInfo>,
  handleRef: (cap: EmitCapInfo) => string,
): string {
  const opts = [`method: ${JSON.stringify(ex.method)}`]
  const capHandle = (ex.consumedCapabilities ?? [])[0]
  if (capHandle) {
    const capInfo = capsByHandle.get(capHandle)
    const loc = capInfo?.bindingLocation
    const ref = handleRef(capInfo ?? { handle: capHandle })
    if (!loc) opts.push(`capability: { handle: ${ref} }`)
    else if (AUTHORIZATION_HEADER_RE.test(loc)) opts.push(`capability: { handle: ${ref}, target: 'bearer' }`)
    else opts.push(`capability: { handle: ${ref}, target: 'header', headerName: ${JSON.stringify(loc)} }`)
  } else if (ex.personaId && !isAnonPersona(ex.personaId)) {
    opts.push(`as: ${JSON.stringify(ex.personaId)}`)
  }
  if (ex.body !== undefined) opts.push(typeof ex.body === 'string' ? `textBody: ${JSON.stringify(ex.body)}` : `json: ${JSON.stringify(ex.body)}`)
  opts.push(`role: 'setup'`)
  return `const ${varName} = await ctx.http(${JSON.stringify(`${ex.origin}${pathAndQueryOf(ex.path, ex.query)}`)}, { ${opts.join(', ')} })`
}

function formatSnippetCollectionSelector(
  cb: SnippetCollectionBinding,
  isRetryTarget: boolean,
  capsByHandle: ReadonlyMap<string, EmitCapInfo>,
  handleRef: (cap: EmitCapInfo) => string,
): string[] {
  const out: string[] = []
  const idx = cb.varName.replace(/^freshId_/, '')
  const idKey = JSON.stringify(cb.listMatch?.idKey ?? 'id')
  const stKey = JSON.stringify(cb.listMatch?.statusKey ?? 'status')
  if (cb.listEx) {
    const listVar = `_list_${idx}`
    out.push(formatSnippetAuxCall(listVar, cb.listEx, capsByHandle, handleRef))
    const arrExpr = cb.listMatch ? `${cb.listMatch.arrayJsPath.replace(/^json/, `${listVar}.json`)} ?? ${listVar}.json` : `${listVar}.json`
    out.push(`const ${cb.candsVarName} = _pickFreshIds(${arrExpr}, ${JSON.stringify(cb.origId)}, ${idKey}, ${stKey})`)
  } else {
    out.push(`const ${cb.candsVarName} = []`)
  }
  if (cb.postCreatorEx) {
    const createVar = `_create_${idx}`
    out.push(
      `if (${cb.candsVarName}.length === 0) {`,
      `  ${formatSnippetAuxCall(createVar, cb.postCreatorEx, capsByHandle, handleRef)}`,
      `  const _createdId_${idx} = String(${createVar}.json?.id ?? ${createVar}.json?.data?.id ?? '').trim()`,
      `  if (_createdId_${idx}) ${cb.candsVarName}.push(_createdId_${idx})`,
      `}`,
    )
  }
  out.push(`if (${cb.candsVarName}.length === 0) ${cb.candsVarName}.push(${JSON.stringify(cb.origId)})`)
  if (!isRetryTarget) out.push(`const ${cb.varName} = ${cb.candsVarName}[0]`)
  return out
}

const SEAL_URL_QUERY_RE = /^(\$[A-Za-z0-9_.\[\]-]+)\?([A-Za-z0-9_.-]+)$/

function formatSealCapLine(varName: string, hopId: string, sourceSelector: string, assignOnly: boolean, indent: string): string | null {
  const lhs = assignOnly ? `${varName} =` : `const ${varName} =`
  if (sourceSelector.startsWith('header:')) return `${indent}${lhs} await ctx.seal_capability(${hopId}, { header: ${JSON.stringify(sourceSelector.slice(7))} })`
  const qm = SEAL_URL_QUERY_RE.exec(sourceSelector)
  if (qm) return `${indent}${lhs} await ctx.seal_capability(${hopId}, { jsonPath: ${JSON.stringify(qm[1]!)}, urlQueryParam: ${JSON.stringify(qm[2]!)} })`
  if (sourceSelector.startsWith('$.')) return `${indent}${lhs} await ctx.seal_capability(${hopId}, { jsonPath: ${JSON.stringify(sourceSelector)} })`
  return null
}

function formatSnippetHeadersExpr(headers: Record<string, string>, sealedExprByHandle: ReadonlyMap<string, string>): string {
  const pairs = Object.entries(headers).map(([k, v]) => {
    const dyn = sealedExprByHandle.get(v)
    return `${JSON.stringify(k)}: ${dyn ?? JSON.stringify(v)}`
  })
  return `{ ${pairs.join(', ')} }`
}

function formatSnippetHopStmt(params: {
  hop: EmitHopModel
  isTerminal: boolean
  activeIds: ReadonlyMap<string, string>
  sealedExprByHandle: ReadonlyMap<string, string>
  raceConcurrency: number
  handleRef: (cap: EmitCapInfo) => string
  assignOnly: boolean
  indent: string
}): string {
  const { hop, isTerminal, activeIds, sealedExprByHandle, raceConcurrency, handleRef, assignOnly, indent } = params
  const opts: string[] = [`method: ${JSON.stringify(hop.exchange.method)}`]
  const headers = Object.fromEntries(Object.entries(hop.request.headers).filter(([name, value]) => keepReplayHeader(name, value, hop.request.personaId) && !value.includes('{{')))
  const refs = hop.consumed
    .filter(entry => entry.cap.bindingLocation !== 'signing_key')
    .map(entry => ({ entry, ref: handleRef(entry.cap) }))
  const isAuthLoc = (loc?: string): boolean => loc !== undefined && (AUTHORIZATION_HEADER_RE.test(loc) || loc.toLowerCase() === 'header:authorization')
  const primary = refs.find(({ entry }) => isAuthLoc(entry.cap.bindingLocation))
    ?? refs.find(({ ref }) => !ref.startsWith('"'))
    ?? refs.find(({ entry }) => entry.cap.bindingLocation === undefined)
    ?? null
  const mergedIds = new Map<string, string>(activeIds)
  for (const [h, expr] of sealedExprByHandle) mergedIds.set(h, expr)
  let capabilityOpt: string | null = null
  if (primary !== null) {
    const location = primary.entry.cap.bindingLocation
    if (location === undefined) capabilityOpt = `capability: { handle: ${primary.ref} }`
    else if (isAuthLoc(location)) capabilityOpt = `capability: { handle: ${primary.ref}, target: 'bearer' }`
    else if (JSON_PATH_RE.test(location)) capabilityOpt = `capability: { handle: ${primary.ref}, target: 'json', bodyField: ${JSON.stringify(JSON_PATH_RE.exec(location)![1]!)} }`
    else if (location.startsWith('query:')) capabilityOpt = `capability: { handle: ${primary.ref}, target: 'url', queryParam: ${JSON.stringify(location.slice(6).trim())} }`
    else if (location === 'path' || location === 'url') { mergedIds.set(primary.entry.cap.handle, primary.ref) }
    else {
      const hdrName = location.startsWith('header:') ? location.slice(7).trim() : location
      capabilityOpt = `capability: { handle: ${primary.ref}, target: 'header', headerName: ${JSON.stringify(hdrName)} }`; delete headers[hdrName]
    }
  }
  if (Object.keys(headers).length > 0) opts.push(`headers: ${formatSnippetHeadersExpr(headers, sealedExprByHandle)}`)
  if (hop.request.body !== undefined) {
    if (typeof hop.request.body === 'string') opts.push(`textBody: ${JSON.stringify(hop.request.body)}`)
    else opts.push(`json: ${substituteJsonExpr(hop.request.body, mergedIds).expr}`)
  }
  if (capabilityOpt !== null) opts.push(capabilityOpt)
  if (hop.request.personaId !== undefined && !carriesAnonSyntheticSentinel(headers, hop.request.personaId)) opts.push(`as: ${JSON.stringify(hop.request.personaId)}`)
  opts.push(`role: 'probe'`)
  const urlRes = substituteUrlExpr(hop.exchange.origin, hop.request.pathAndQuery, mergedIds)
  const isRaceTerminal = isTerminal && (raceConcurrency >= 2 || hop.exchange.isRaceBurst === true)
  const lhs = assignOnly ? `${hop.hopId} =` : `const ${hop.hopId} =`
  if (isRaceTerminal) {
    const count = Math.max(2, Math.min(10, raceConcurrency >= 2 ? raceConcurrency : 4))
    return `${indent}${lhs} await ctx.race({ request: { url: ${urlRes.expr}, ${opts.join(', ')} }, concurrency: ${count} })`
  }
  return `${indent}${lhs} await ctx.http(${urlRes.expr}, { ${opts.join(', ')} })`
}

function collectSnippetCreatedFreshIds(
  hops: readonly EmitHopModel[],
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor },
): { freshIdsByHop: Map<string, Array<{ varName: string; value: string; jsPath: string }>>; assignedValues: Set<string>; freshSeq: number } {
  const freshIdsByHop = new Map<string, Array<{ varName: string; value: string; jsPath: string }>>()
  let freshSeq = 0
  const assignedValues = new Set<string>()
  for (let i = 0; i < hops.length; i += 1) {
    const hop = hops[i]!
    if (hop.exchange.method !== 'POST' || (hop.exchange.status !== 200 && hop.exchange.status !== 201) || !hop.exchange.responseJson) continue
    const downstream = new Set<string>()
    for (let j = i + 1; j < hops.length; j += 1) collectRequestLiteralTokens(hops[j]!.request.pathAndQuery, hops[j]!.request.body, downstream)
    if (readbacks.preMutation) collectRequestLiteralTokens(pathAndQueryOf(readbacks.preMutation.request.path, readbacks.preMutation.request.query), readbacks.preMutation.request.body, downstream)
    if (readbacks.postMutation) collectRequestLiteralTokens(pathAndQueryOf(readbacks.postMutation.request.path, readbacks.postMutation.request.query), readbacks.postMutation.request.body, downstream)
    const entries: Array<{ varName: string; value: string; jsPath: string }> = []
    for (const cand of extractCreatedResourceIds(hop.exchange.responseJson, downstream)) {
      if (assignedValues.has(cand.value)) continue
      assignedValues.add(cand.value)
      entries.push({ varName: `freshId_${++freshSeq}`, value: cand.value, jsPath: cand.jsPath })
    }
    if (entries.length > 0) freshIdsByHop.set(hop.hopId, entries)
  }
  return { freshIdsByHop, assignedValues, freshSeq }
}

/** Synthesize a sealed-handle-only `kovo_verify` JavaScript snippet for the compiled chain. */
export function buildSnippet(params: {
  capsByHandle: ReadonlyMap<string, EmitCapInfo>
  hops: readonly EmitHopModel[]
  hopIdByExchange: ReadonlyMap<string, string>
  control: ControlDescriptor
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor }
  title: string
  raceConcurrency?: number
  readbackResponseJson?: unknown
  allExchanges?: readonly BrokerExchangeRecord[]
}): string {
  const { capsByHandle, hops, hopIdByExchange, control, readbacks, title, raceConcurrency = 0, readbackResponseJson, allExchanges } = params
  const consumedDownstream = new Map<string, number>()
  for (let i = 0; i < hops.length; i += 1) {
    for (const c of hops[i]!.consumed) consumedDownstream.set(c.cap.handle, Math.max(consumedDownstream.get(c.cap.handle) ?? -1, i))
    for (const d of hops[i]!.derivations) for (const inp of d.inputHandles) consumedDownstream.set(inp, Math.max(consumedDownstream.get(inp) ?? -1, i))
  }
  const sealsByHop = new Map<string, Array<{ varName: string; handle: string; selector: string }>>()
  const sealedExprByHandle = new Map<string, string>()
  let sealSeq = 0
  for (let i = 0; i < hops.length; i += 1) {
    const hop = hops[i]!
    const entries: Array<{ varName: string; handle: string; selector: string }> = []
    for (const h of hop.mintedHandles) {
      const cap = capsByHandle.get(h)
      if (!cap || cap.derivation !== undefined || !cap.sourceSelector || (consumedDownstream.get(h) ?? -1) <= i) continue
      if (!cap.sourceSelector.startsWith('$.') && !cap.sourceSelector.startsWith('header:')) continue
      const varName = `cap_${++sealSeq}`
      entries.push({ varName, handle: h, selector: cap.sourceSelector })
      sealedExprByHandle.set(h, `${varName}.handle`)
    }
    if (entries.length > 0) sealsByHop.set(hop.hopId, entries)
  }
  const handleRef = (cap: EmitCapInfo): string => {
    const minterHop = cap.minterExchangeId !== undefined ? hopIdByExchange.get(cap.minterExchangeId) : undefined
    if (cap.derivation !== undefined && minterHop !== undefined) return `${minterHop}_derived.${cap.derivation.kind === 'hash' ? 'handle' : 'derivedHandle'}`
    return sealedExprByHandle.get(cap.handle) ?? JSON.stringify(cap.handle)
  }
  const httpLine = (id: string, request: ReplayRequestDescriptor, role: string, activeIds: ReadonlyMap<string, string>, assignOnly = false, indent = ''): string => {
    const opts = [`method: ${JSON.stringify(request.method)}`]
    const hdrs = Object.fromEntries(Object.entries(request.headers ?? {}).filter(([n, v]) => keepReplayHeader(n, v, request.personaId)))
    if (Object.keys(hdrs).length > 0) opts.push(`headers: ${JSON.stringify(hdrs)}`)
    if (request.body !== undefined) {
      if (typeof request.body === 'string') opts.push(`textBody: ${JSON.stringify(request.body)}`)
      else opts.push(`json: ${substituteJsonExpr(request.body, activeIds).expr}`)
    }
    if (request.personaId !== undefined && !carriesAnonSyntheticSentinel(hdrs, request.personaId)) opts.push(`as: ${JSON.stringify(request.personaId)}`)
    opts.push(`role: ${JSON.stringify(role)}`)
    const url = substituteUrlExpr(request.origin, pathAndQueryOf(request.path, request.query), activeIds)
    return `${indent}${assignOnly ? `${id} =` : `const ${id} =`} await ctx.http(${url.expr}, { ${opts.join(', ')} })`
  }

  const { freshIdsByHop, assignedValues, freshSeq } = collectSnippetCreatedFreshIds(hops, readbacks)
  const collBindings = discoverSnippetCollectionBindings({
    hops, allExchanges: allExchanges ?? hops.map(h => h.exchange), capsByHandle, hopIdByExchange, assignedValues, startSeq: freshSeq,
  })
  const retryCb = collBindings[0]
  const ctrlBodyStr = control.request.body !== undefined ? (typeof control.request.body === 'string' ? control.request.body : JSON.stringify(control.request.body)) : ''
  const ctrlUsesRetryCb = Boolean(retryCb && (pathAndQueryOf(control.request.path, control.request.query).includes(retryCb.origId) || ctrlBodyStr.includes(retryCb.origId)))

  const lines: string[] = ['// Auto-compiled causal replay draft (defensive differential verification; sealed cap:* handles only).']
  if (collBindings.length > 0) lines.push(...formatSnippetCollectionHelpers())
  if (!ctrlUsesRetryCb) lines.push(httpLine('control', control.request, 'control', new Map()))

  const preRbUsesFreshId = Boolean(readbacks.preMutation && [...assignedValues].some(v => pathAndQueryOf(readbacks.preMutation!.request.path, readbacks.preMutation!.request.query).includes(v)))
  let emittedPreRb = false
  if (readbacks.preMutation !== undefined && !preRbUsesFreshId) {
    lines.push(httpLine('readback_pre', readbacks.preMutation.request, 'readback', new Map()))
    emittedPreRb = true
  }

  const emittedSelectors = new Set<string>()
  const emitCollectionSelector = (cb: SnippetCollectionBinding, activeIds: Map<string, string>): void => {
    if (emittedSelectors.has(cb.varName)) return
    emittedSelectors.add(cb.varName)
    lines.push(...formatSnippetCollectionSelector(cb, cb === retryCb, capsByHandle, handleRef))
    activeIds.set(cb.origId, cb.varName)
  }

  const activeIds = new Map<string, string>()
  for (const cb of collBindings) if (cb.afterHopIdx < 0) emitCollectionSelector(cb, activeIds)

  for (let i = 0; i < hops.length; i += 1) {
    if (retryCb && i === retryCb.firstConsumerHopIdx) {
      emitCollectionSelector(retryCb, activeIds)
      lines.push(`let ${retryCb.varName} = ${retryCb.candsVarName}[0]`)
      if (ctrlUsesRetryCb) lines.push('let control')
      if (readbacks.preMutation !== undefined && !emittedPreRb) lines.push('let readback_pre')
      for (let j = i; j < hops.length; j += 1) {
        lines.push(`let ${hops[j]!.hopId}`)
        for (const s of sealsByHop.get(hops[j]!.hopId) ?? []) lines.push(`let ${s.varName}`)
      }
      lines.push(`for (let _ci = 0; _ci < ${retryCb.candsVarName}.length; _ci++) {`, `  ${retryCb.varName} = ${retryCb.candsVarName}[_ci]`)
      if (ctrlUsesRetryCb) lines.push(httpLine('control', control.request, 'control', activeIds, true, '  '))
      for (let j = i; j < hops.length; j += 1) {
        const rh = hops[j]!, rIsTerm = j === hops.length - 1
        if (rIsTerm && readbacks.preMutation !== undefined && !emittedPreRb) { lines.push(httpLine('readback_pre', readbacks.preMutation.request, 'readback', activeIds, true, '  ')); emittedPreRb = true }
        lines.push(formatSnippetHopStmt({ hop: rh, isTerminal: rIsTerm, activeIds, sealedExprByHandle, raceConcurrency, handleRef, assignOnly: true, indent: '  ' }))
        for (const s of sealsByHop.get(rh.hopId) ?? []) {
          const sl = formatSealCapLine(s.varName, rh.hopId, s.selector, true, '  '); if (sl) lines.push(sl)
        }
        if (PREREQ_MUTATING.has(rh.exchange.method)) {
          const isRaceT = rIsTerm && (raceConcurrency >= 2 || rh.exchange.isRaceBurst === true)
          lines.push(isRaceT ? `  if ((${rh.hopId}.results ?? []).every(r => r.status === 409) && _ci + 1 < ${retryCb.candsVarName}.length) continue` : `  if (${rh.hopId}.status === 409 && _ci + 1 < ${retryCb.candsVarName}.length) continue`)
        }
      }
      lines.push('  break', '}')
      break
    }
    const hop = hops[i]!, isTerminal = i === hops.length - 1
    if (isTerminal && readbacks.preMutation !== undefined && !emittedPreRb) { lines.push(httpLine('readback_pre', readbacks.preMutation.request, 'readback', activeIds)); emittedPreRb = true }
    if (hop.derivations.length > 0) {
      for (const derivation of hop.derivations) {
        const inputHandle = derivation.inputHandles[0] !== undefined ? capsByHandle.get(derivation.inputHandles[0])?.handle ?? derivation.inputHandles[0] : derivation.outputHandle
        const consumer = hops.find(h => h !== hop && h.consumed.some(entry => entry.cap.handle === derivation.outputHandle))
        const payload = consumer?.request.body !== undefined && typeof consumer.request.body !== 'string' ? JSON.stringify(consumer.request.body) : 'null'
        const inputRef = handleRef(capsByHandle.get(inputHandle) ?? { handle: inputHandle })
        lines.push(derivation.kind === 'hash' ? `const ${hop.hopId}_derived = await ctx.hash({ inputHandle: ${inputRef}, alg: 'sha256', encoding: 'hex' })` : `const ${hop.hopId}_derived = await ctx.hmac_sign({ secretHandle: ${inputRef}, payload: ${payload}, alg: 'sha256', encoding: 'hex' })`)
      }
      continue
    }
    lines.push(formatSnippetHopStmt({ hop, isTerminal, activeIds, sealedExprByHandle, raceConcurrency, handleRef, assignOnly: false, indent: '' }))
    for (const s of sealsByHop.get(hop.hopId) ?? []) {
      const sl = formatSealCapLine(s.varName, hop.hopId, s.selector, false, ''); if (sl) lines.push(sl)
    }
    for (const f of freshIdsByHop.get(hop.hopId) ?? []) {
      const acc = `${hop.hopId}.${f.jsPath}`
      lines.push(`const ${f.varName} = (typeof ${acc} === 'string' && ${acc}.length >= 4 ? ${acc} : ${JSON.stringify(f.value)})`)
      activeIds.set(f.value, f.varName)
    }
    for (const cb of collBindings) if (cb.afterHopIdx === i) emitCollectionSelector(cb, activeIds)
  }
  if (readbacks.postMutation !== undefined) lines.push(httpLine('readback_post', readbacks.postMutation.request, 'readback', activeIds))
  const isEconRace = (raceConcurrency >= 2 || hops[hops.length - 1]?.exchange.isRaceBurst === true) && readbacks.preMutation !== undefined && readbacks.postMutation !== undefined
  if (isEconRace) {
    const equation = inferEconomicEquationFromJson(readbackResponseJson)
    lines.push(`return ctx.result({ title: ${JSON.stringify(title)}, oracleFamily: 'economic_conservation', oracleInput: { equation: ${JSON.stringify(equation)}, baselineReadbackExchangeId: readback_pre.exchangeId, finalReadbackExchangeId: readback_post.exchangeId } })`)
  } else {
    lines.push(`return ctx.result({ title: ${JSON.stringify(title)} })`)
  }
  return lines.join('\n')
}

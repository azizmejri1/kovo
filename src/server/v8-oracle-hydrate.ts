/** Host-transcript hydration for v8 extended oracle families and logical-key matching for `state_transition_binding`. */
import { parseBodyFromCarrierText, type WireCredentialProvenance } from './host-fact-log.ts'
import { isHttp2xx as is2xx, isHttpAuthDenied, isHttpDeniedOrNotFound } from './kernel/fact-graph/predicates.ts'; import {
  hasPreProbeBaselineDelta, hasSignatureCarrier, isReadbackBoundToTarget, isReadbackOfNewlyCreatedEntity, selectHostBoundCryptoTargetTenant, sha256Hex,
} from './kernel/invariants/crypto-forgery.ts'; import { shannonEntropy } from './kernel/support/signed-url-parse.ts'; import {
  ROLE_RANK, isReadMethod, normalizeRole, parseRoleMemberships, resolvePersonaIdentity, routeFamily, stepReadsState, type RoleName,
} from './oracle-invariants.ts'; import { buildTerminalClassContractMap, resolveTerminalContractKind, type OracleTerminalContractKind } from './oracle-spec.ts'
import type { ProofReceipt } from './proof-receipt.ts'; import {
  compareChronoAsc, containsExactTenantToken, deriveRecordAuthzDimension, evaluateJsonPathNumber,
  extractIssuedSignedUrl, extractTenantMarkers, findEntityCreationExchange, findNonErrorBatchRecord,
  hasSubstantivePayload, isJobOrHandleStub, isMaskedReadPayload, isPreCreationNonexistenceControl,
  normalizeGuardPath, normalizeTerminalVulnClass, originsAgree, resolveEntityLessReadStateTransition,
  type HostAuthzDimension, type HostSignedRecord, type V8OracleFamily, } from './v8-oracle-families.ts'; type StrRec = Record<string, unknown>
type OptStr = string | null | undefined; type HEntry = HydratableEntry; type HRec = HostSignedRecord; type HIndex = HydratableTranscriptIndex
type EntryMap = ReadonlyMap<string, HEntry>; export interface HydratableEntry {
  exchangeId: string; op?: string; seq?: number; timestampMs?: number; origin?: string
  actorPersona?: string | null; actorRoleLabel?: string | null; actorTenant?: string | null; actorPrivilege?: RoleName | null
  emittedCapabilities?: readonly string[]; observedResponseDigests?: readonly string[]
  consumedCapabilities?: readonly string[]; injectedRequestDigests?: readonly string[]
  cryptoAttestations?: readonly { derivedFromCapabilityId: string; derivedCapabilityId?: string; artifactDigest?: string }[]
  entityId?: string; correlationIds?: readonly string[]; carrierText?: string; hostSignature?: string; evidenceRole?: string
  raceBatchId?: string | null; sessionId?: string | null; consumedCapabilityId?: string | null
  wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null; step: {
    arm: string; method: string; route?: string; pathAndQuery?: string; status: number | null
    actor: { handle?: string | null; role?: string | null; tenant?: string | null; auth?: string }; body?: string; json?: unknown; requestJson?: unknown
    requestHeaders?: Record<string, string> | null; responseHeaders?: Record<string, string> | null; evidenceRole?: string } }
export interface HydratableOobEvent { id: string; delivered: boolean; receivedAtMs?: number; token?: string
  emittedCapabilities?: readonly string[]; observedValueDigests?: readonly string[]; hostSignature?: string } export interface HydratableBrowserTrace {
  id: string; timestampMs?: number; actorPersona?: string | null
  emittedCapabilities?: readonly string[]; observedValueDigests?: readonly string[]; hostSignature?: string } export interface HydratableTranscriptIndex {
  entriesById: EntryMap; oobById?: ReadonlyMap<string, HydratableOobEvent>
  tracesById?: ReadonlyMap<string, HydratableBrowserTrace>; personaRoleLabels?: Readonly<Record<string, string>> }
export interface EconomicAutoHydrateContext { preChainControlExchangeIds: readonly string[]; termHopExchangeIds: readonly string[]
  postChainReadbackExchangeIds: readonly string[]; verifiedPostMutationReadbackId?: string | null
  citedExchangeIds?: readonly string[]; personaRoleLabels?: Readonly<Record<string, string>> }
const hasOwn = Object.hasOwn, words = (s: string): string[] => s.split(' '), wordSet = (s: string): ReadonlySet<string> => new Set(words(s))
const keyVars = (s: string): string[] => words(s).flatMap(w => (w.includes('_') ? [w.replace(/_/g, ''), w] : [w]))
const keyVarSet = (s: string): ReadonlySet<string> => new Set(keyVars(s))
const pluralSet = (s: string): ReadonlySet<string> => new Set(words(s).flatMap(w => (w.endsWith('*') ? [w.slice(0, -1), `${w.slice(0, -1)}s`] : [w])))
const roleKeys = (defs: readonly (readonly [string, string?])[]): string[] => defs.flatMap(([f, a]) => [f, `${f}ExchangeId`, ...(a ? [a] : [])])
const isFiniteTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
const isPosTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts > 0
const posOrOne = (ts: number | undefined): number => (isPosTs(ts) ? ts : 1)
const normLow = (v: OptStr): string => v?.trim().toLowerCase() ?? '', up = (v: OptStr): string => v?.toUpperCase() ?? ''
const tryDec = (s: string): string => { try { return decodeURIComponent(s) } catch { return s } }
const cleanPathSeg = (s: string): string => normLow(tryDec(s).split(';', 1)[0])
const entryUrl = (e: { step: { pathAndQuery?: string; route?: string } }): string => e.step.pathAndQuery ?? e.step.route ?? ''
const entryRoute = (e: { step: { route?: string; pathAndQuery?: string } }): string => e.step.route ?? e.step.pathAndQuery ?? ''
const stripQHash = (u: string): string => u.split(/[?#]/, 1)[0]!
const mapIds = <V>(ids: readonly string[], m: ReadonlyMap<string, V>): V[] => ids.flatMap(id => { const v = m.get(id); return v ? [v] : [] })
const byId = <X, K>(xs: readonly X[] | undefined, k: (x: X) => K): Map<K, X> => new Map((xs ?? []).map(x => [k(x), x]))
const sumNums = (xs: readonly number[]): number => xs.reduce((a, b) => a + b, 0)
const actorOfEntry = (e: HEntry): string | null => e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
export const resolveEntryIdentity = (e: HEntry) => resolvePersonaIdentity({
  roleLabel: e.actorRoleLabel ?? (e.actorTenant === undefined && !e.step.actor.tenant ? e.actorPersona ?? null : null),
  tenantRef: e.actorTenant ?? e.step.actor.tenant ?? null, privilege: e.actorPrivilege ?? e.step.actor.role ?? null,
  handle: e.actorPersona ?? e.step.actor.handle ?? null, }); const roleOfEntry = (e: HEntry): string | null => resolveEntryIdentity(e).role
const PRIV_HANDLE_PREFIX_RE = /^(?:admin|owner|super_?admin|org_?admin|tenant_?admin|root|system|manager|operator|staff|superuser)(?:[_-]|$)/i
const PRIV_HANDLE_SUFFIX_RE = /(?:^|[_-])(?:super_?admin|org_?admin|tenant_?admin|owner|root)$/i
const isPrivHandle = (s: string): boolean => PRIV_HANDLE_PREFIX_RE.test(s) || PRIV_HANDLE_SUFFIX_RE.test(s)
const PRIV_ROLE_WORD_RE = /(?:^|[^a-z])(owner|superadmin|super|admin|administrator|manager|staff|operator|root|superuser)(?:$|[^a-z])/i
const GLOBAL_PRIV_LABEL_RE =
  /(?:^|[\s,:;_@(-])(?:super[\s_-]?admin|platform[\s_-]?admin|sys[\s_-]?admin|global[\s_-]?admin|root|superuser|owner)(?:$|[\s,:;_@)-])/i
const LOW_PRIV_ROLE_SET: ReadonlySet<string> = wordSet(
  'viewer member guest user editor customer anon anonymous unauthenticated revoked demoted readonly basic standard '
  + 'contractor external outsider analyst billing support developer contributor requester reporter subscriber client partner tenant', )
const MIN_TOKEN_LEN = 3
const SIG_HEADER_NAMES: ReadonlySet<string> = wordSet('x-sig x-signature x-hmac-signature x-hub-signature-256 x-webhook-signature x-kovo-derivation')
const SURFACE_SET: ReadonlySet<string> = wordSet('http graphql ws sse browser webhook async_job idp cdn storage')
const DUAL_MODE_SET: ReadonlySet<string> = wordSet('cross_org_transfer dual_org_cache_bleed batch_partial_authz')
const CRED_KIND_SET: ReadonlySet<string> = wordSet('token session role invite pat async_job webhook_callback')
const ECON_EQ_SET: ReadonlySet<string> = wordSet('over_refund balance_minting underpaid_fulfillment ineligible_discount quantity_conservation')
const PARSER_MODE_SET: ReadonlySet<string> = wordSet('parser_differential cache_primed')
const CACHE_MODE_ALIASES: ReadonlySet<string> = wordSet('cache_poisoning cache_deception cache_bleed cache_priming')
const DIFF_KIND_SET: ReadonlySet<string> = wordSet('duplicate_json_key path_normalization header_normalization hop_by_hop_smuggling content_type_confusion')
const IMPACT_KIND_SET: ReadonlySet<string> = wordSet('read mutation'), PIVOT_CTRL_SET: ReadonlySet<string> = wordSet('authz_denied unreachable_internal')
const FORBIDDEN_KEYS: ReadonlySet<string> = wordSet('__proto__ constructor prototype')
const stripBrackets = (s: string): string => s.replace(/\[[^\]]*\]/g, ' '); type AuthCls = 'owner' | 'admin' | 'low' | 'unknown'
interface TMem { readonly cls: AuthCls | null; readonly role: string; readonly tenant: string | null }
function parseExtendedRole(raw: OptStr): AuthCls | null {
  const norm = raw ? stripBrackets(raw).replace(/\([^)]*\)/g, ' ').toLowerCase().replace(/[_-]+/g, ' ').trim() : ''; if (!norm) return null
  if (/(?:^|\s)(?:owner|super\s*admin|superadmin|platform\s*admin|sys\s*admin|global\s*admin|root|superuser)(?:\s|$)/.test(norm)) return 'owner'
  if (/(?:^|\s)(?:admin|administrator|manager|staff|operator)(?:\s|$)/.test(norm)) return 'admin'; const nr = normalizeRole(norm)
  if (nr === 'owner' || nr === 'admin') return nr; if (nr === 'member' || nr === 'viewer') return 'low'; const ws = norm.split(/\s+/).filter(Boolean)
  return ws.length > 0 && ws.every(w => LOW_PRIV_ROLE_SET.has(w)) ? 'low' : PRIV_ROLE_WORD_RE.test(norm) ? 'admin' : 'unknown' }
const TM_AT_RE = /^([a-z0-9_.-]{1,40})@([a-z0-9_.:-]{1,64})$/i, TM_PAREN_RE = /^([^()]*?)\s*\(([^)]{1,64})\)\s*$/
const TM_PAIR_RE = /^([a-z0-9_.-]{1,40})[:@]([a-z0-9_.:-]{1,64})$/i, TM_EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,128}\.[a-z]{2,24}$/i
const TM_TENANT_RE = /^[a-z0-9_.:-]{1,64}$/i, ANON_ROLE_RE = /^(?:unauth(?:enticated)?|anon(?:ymous)?|public|none)$/i
const PAREN_PRIV_RE = /^(?:owner|admin|administrator|super[\s_-]?admin|root|superuser|manager|staff|operator)$/i
const normalizeTargetTenant = (raw: OptStr): string | null => { let s = raw?.trim() ?? ''; if (!s) return null
  if (s.includes('%')) { try { s = decodeURIComponent(s).trim() } catch { return null } } const n = s.toLowerCase(); return TM_TENANT_RE.test(n) ? n : null }
const classifyExplicitRole = (raw: OptStr): AuthCls | null => {
  const w = raw?.trim(); return w ? (ANON_ROLE_RE.test(w) ? 'low' : parseExtendedRole(w)) : null }
const classifyAuthorityRole = (raw: OptStr): 'owner' | 'admin' | 'low' | null => { const c = classifyExplicitRole(raw); return c === 'unknown' ? null : c }
function parseTenantMemberships(label: OptStr): TMem[] { const out: TMem[] = [], seen = new Set<string>()
  const push = (roleRaw: string | null, tenantRaw: string | null, keepUnknown = false): void => {
    const cls = keepUnknown ? classifyExplicitRole(roleRaw) : classifyAuthorityRole(roleRaw)
    const role = cls ? normLow(roleRaw) : '', tenant = normLow(tenantRaw) || null, key = `${cls}|${role}|${tenant}`
    if ((cls || tenant) && !seen.has(key)) { seen.add(key); out.push({ cls, role, tenant }) } }
  const outer = stripBrackets(label ?? '').replace(/\bmemberships\s*=\s*[^\];)]+/gi, ' ')
  for (const part of outer.split(/[,;]+/).map(p => p.trim()).filter(Boolean)) { const at = TM_AT_RE.exec(part), paren = at ? null : TM_PAREN_RE.exec(part)
    if (at) { if (!TM_EMAIL_RE.test(part) || classifyAuthorityRole(at[1])) push(at[1]!, at[2]!, true) } else if (paren) {
      if (PAREN_PRIV_RE.test(paren[2]!.trim())) push(paren[2]!, null, true); else push(paren[1]!, paren[2]!, Boolean(paren[1]?.trim()))
    } else if (classifyAuthorityRole(part)) push(part, null); else if (TM_TENANT_RE.test(part)) push(null, part) }
  for (const m of (label ?? '').matchAll(/\bmemberships\s*=\s*([^\];)]+)/gi)) {
    for (const tok of (m[1] ?? '').split(',')) { const pair = TM_PAIR_RE.exec(tok.trim()); if (pair) push(pair[1]!, pair[2]!, true) } } return out }
export type TenantAuthorityResult = | { readonly authorized: true; readonly scope: 'global' | 'target_tenant' | 'unknown_tenant_conservative'
    readonly role: string; readonly matchedTenant?: string }
  | { readonly authorized: false; readonly scope: 'low_privilege' | 'non_admin_in_target_tenant'; readonly role: string; readonly targetTenant: string }
export function hasAuthorityInTenant(
  principal: { readonly actor?: OptStr; readonly role?: OptStr; readonly roleLabel?: OptStr }, targetTenant: string | null, ): TenantAuthorityResult {
  const ok = (scope: 'global' | 'target_tenant' | 'unknown_tenant_conservative', role: string, matchedTenant?: string): TenantAuthorityResult =>
    matchedTenant !== undefined ? { authorized: true, scope, role, matchedTenant } : { authorized: true, scope, role }
  const nt = normalizeTargetTenant(targetTenant), rawRole = principal.role?.trim() ?? '', label = principal.roleLabel?.trim() ?? ''
  if (principal.actor?.trim() && isPrivHandle(principal.actor.trim())) return ok('global', 'privileged_handle')
  const rCls = !rawRole ? null : ANON_ROLE_RE.test(rawRole) ? 'low' : parseExtendedRole(rawRole), lHead = stripBrackets(label).trim()
  let ms = parseTenantMemberships(label); if (!ms.some(m => m.tenant) && /[@(:]/.test(rawRole)) ms = [...ms, ...parseTenantMemberships(rawRole)]
  if (rCls === 'owner' || ms.some(m => m.cls === 'owner') || (lHead && GLOBAL_PRIV_LABEL_RE.test(lHead))) {
    return nt && ms.some(m => m.cls === 'owner' && m.tenant === nt) ? ok('target_tenant', 'owner', nt) : ok('global', 'owner') }
  if (rCls === 'unknown') return ok('global', rawRole.toLowerCase() || 'unknown')
  const unk = ms.find(m => m.cls === 'unknown'); if (unk) return ok('global', unk.role || 'unknown')
  const lCls = lHead && ms.length === 0 ? parseExtendedRole(lHead) : null
  if (lCls === 'owner' || lCls === 'admin' || (lCls === 'unknown' && rCls !== 'low')) return ok('global', lCls)
  const tWhere = (p: (m: TMem) => boolean): Set<string> => new Set(ms.flatMap(m => (m.tenant && p(m) ? [m.tenant] : [])))
  const lowIn = (t: string | null): string | undefined => (t ? ms.find(m => m.cls === 'low' && m.tenant === t)?.role : undefined)
  const elev = ms.filter(m => m.cls === 'admin'), admT = tWhere(m => m.cls === 'admin')
  if (rCls !== 'admin' && elev.length === 0) { const role = lowIn(nt) || rawRole.toLowerCase() || ms.find(m => m.cls)?.role || 'none'
    return { authorized: false, scope: 'low_privilege', role, targetTenant: nt ?? '' } }
  const eRole = elev[0]?.role || rawRole.toLowerCase() || 'admin', inT = (t: string) => ok('target_tenant', elev.find(m => m.tenant === t)?.role || eRole, t)
  const isMixed = !elev.some(m => m.tenant === null) && tWhere(() => true).size >= 2
    && tWhere(m => m.cls === 'low' && !admT.has(m.tenant!)).size >= 1 && admT.size >= 1
  if (!isMixed) return nt && admT.has(nt) ? inT(nt) : ok('global', eRole)
  if (nt === null) return ok('unknown_tenant_conservative', eRole); return admT.has(nt) ? inT(nt)
    : { authorized: false, scope: 'non_admin_in_target_tenant', role: lowIn(nt) ?? 'none', targetTenant: nt } }
export function isPrivilegedActorOrRole(actor: string | null, role: string | null, actorRoleLabel?: OptStr, targetTenant?: OptStr): boolean {
  const res = hasAuthorityInTenant({ actor, role, roleLabel: actorRoleLabel }, targetTenant ?? null)
  if (targetTenant === undefined && res.scope === 'unknown_tenant_conservative') { const leg = actorRoleLabel ? parseRoleMemberships(actorRoleLabel) : []
    const legAdm = new Set(leg.filter(m => (m.role === 'admin' || m.role === 'owner') && m.tenant).map(m => m.tenant!.toLowerCase()))
    if (legAdm.size >= 1 && leg.some(m => (m.role === 'member' || m.role === 'viewer') && m.tenant && !legAdm.has(m.tenant.toLowerCase()))) return false }
  return res.authorized }
export const mergePersonaRoleLabel = (labels: Readonly<Record<string, string>> | undefined, a: string | null, rl?: OptStr): string | null => {
  const reg = a && labels && hasOwn(labels, a) && typeof labels[a] === 'string' ? labels[a] : undefined
  return reg && rl && reg !== rl ? `${reg}; ${rl}` : (reg ?? rl ?? null) }; export const collectElevatedTenants = (label: OptStr): string[] =>
  [...new Set(parseTenantMemberships(label).filter(m => (m.cls === 'owner' || m.cls === 'admin') && m.tenant).map(m => m.tenant!))]
const GENERIC_STORAGE_SEGS: ReadonlySet<string> = pluralSet(
  'public shared default static asset* all any me self mine my current latest tmp temp cache health status download* export* file* blob* bucket* '
  + 'object* data report* archive* upload* media image* doc* api internal global common root home index new list search null undefined none csv pdf '
  + 'json xml xlsx xls tsv zip tar gz txt html bin billing audit invoice* ledger* summary summaries quarterly monthly weekly daily annual admin user* '
  + 'member* tenant* org* organization* account* workspace* merchant* raw signed private system setting* config template* backup* snapshot* log* '
  + 'metric* event* webhook* job* task* batche* bundle* package*', )
const isGenericStorageSeg = (s: string): boolean => GENERIC_STORAGE_SEGS.has(s.toLowerCase()) || /^v[0-9]{1,3}$/i.test(s); const STRUCT_EID_SEG_RE =
  /^(?:[a-z]{1,8}(?:[_-][a-z0-9]+)+[_-]\d+[_-][0-9a-f]{4,}|(?:[a-z0-9]+[_-])*job[_-](?:[a-z0-9]+[_-])*[a-z0-9]*\d[a-z0-9]*)$/i
const BARE_HANDLE_RE = /^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24,}|(?:id|rec|doc|inv|usr|user|item|obj|job|exp|tok)[_-][a-z0-9]{4,})$/i
const ENTITY_ID_KEY_RE = /^(?:id|[a-z][a-z0-9]*_id|[a-z][a-z0-9]*Id)$/
const TENANT_SCOPE_KEY_RE = /(?:tenant|org|organi[sz]ation|workspace|account|merchant|compan(?:y|ies)|team|customer|realm|owner|group|partner|client|domain)/i
const TENANT_COLL_RE =
  /(?:^|\/)(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?|teams?|compan(?:y|ies))(?:\/(?:create|new|register|provision))?\/?$/i
const TENANT_PATH_OWNER_RE = /(?:^|\/)(?:tenants?|orgs?|organizations?|workspaces?|accounts?|merchants?)\/([a-z0-9][a-z0-9._-]{1,63})(?:\/|$)/gi
const STORAGE_PATH_OWNER_RE = /(?:^|\/)(?:files\/)?(?:exports?|downloads?|buckets?|blobs?)\/([a-z0-9][a-z0-9_-]{1,63})(?=\/)/gi
export const collectServerMintedEntityIds = (entries: Iterable<HEntry>): ReadonlySet<string> => { const out = new Set<string>()
  const walk = (n: unknown, d: number, refl: ReadonlySet<string>): void => { if (d > 4 || !n || typeof n !== 'object' || out.size > 512) return
    for (const [k, v] of Array.isArray(n) ? n.slice(0, 32).map(x => ['', x] as const) : Object.entries(n)) { if (TENANT_SCOPE_KEY_RE.test(k)) continue
      if (typeof v === 'string') { const nv = normLow(v); if (ENTITY_ID_KEY_RE.test(k) && nv.length >= 4 && !refl.has(nv)) out.add(nv) }
      else walk(v, d + 1, refl) } }; for (const e of entries) { if (e.step.arm === 'control' || !is2xx(e.step.status) || stepReadsState(e.step)) continue
    const rawUrl = entryUrl(e).trim(), rawPath = stripQHash(rawUrl); if (TENANT_COLL_RE.test(rawPath)) continue
    const refl = collectReflectedRequestTokens(rawUrl, e.step.requestJson); for (const s of rawPath.split('/')) if (s) refl.add(cleanPathSeg(s))
    walk(e.step.json, 0, refl) } return out }; function collectReflectedRequestTokens(rawUrl: string, requestJson: unknown): Set<string> {
  const out = new Set<string>(); const addStr = (raw: string, depth = 0): void => {
    const s = normLow(raw); if (!s || s.length > 4096) return; out.add(s); if (depth >= 2) return
    if ((s.startsWith('{') && s.endsWith('}')) || (s.startsWith('[') && s.endsWith(']'))) { try { walk(JSON.parse(raw), depth + 1) } catch { /* ignore */ } }
    for (const m of s.matchAll(/(?:^|[\s,;&|])(?:[a-z0-9._-]{1,40})[:=]([a-z0-9._-]{2,64})(?=$|[\s,;&|])/gi)) if (m[1]) out.add(m[1].toLowerCase()) }
  const walk = (node: unknown, depth: number): void => { if (depth > 4 || node == null || out.size > 512) return
    if (typeof node === 'string') addStr(node, depth); else if (Array.isArray(node)) for (const x of node.slice(0, 32)) walk(x, depth + 1)
    else if (typeof node === 'object') for (const v of Object.values(node as StrRec)) walk(v, depth + 1) }
  const qToks = new Set<string>(); if (rawUrl) collectUrlParamTokens(rawUrl, qToks); for (const t of qToks) addStr(t, 0)
  if (requestJson !== undefined) walk(requestJson, 0); return out } export function extractHostTargetMarkers<T extends HEntry>(
  entry: T, knownTenants: ReadonlySet<string>, entryMarkersOf?: (e: T) => ReadonlySet<string>,
  mintedEntityIds?: ReadonlySet<string>, tenantAliases?: Readonly<Record<string, string>>, ): Set<string> {
  const rawUrl = entryUrl(entry).trim(), rawPath = stripQHash(rawUrl), normPath = normalizeGuardPath(rawUrl), pathMarkers = new Set<string>()
  const canon = (t: string): string => (tenantAliases && hasOwn(tenantAliases, t) ? tenantAliases[t]! : t)
  const addPath = (raw: string, allowUnknown: boolean, storageOwner = false): void => { const n = cleanPathSeg(raw); if (!n) return
    const isKnown = knownTenants.has(n) || Boolean(tenantAliases && hasOwn(tenantAliases, n))
    const okUnk = allowUnknown && !BARE_HANDLE_RE.test(n) && !STRUCT_EID_SEG_RE.test(n) && !(storageOwner && mintedEntityIds?.has(n))
    if (isKnown || okUnk) pathMarkers.add(canon(n)) }; for (const m of normPath.matchAll(TENANT_PATH_OWNER_RE)) addPath(m[1]!, true)
  for (const m of normPath.matchAll(STORAGE_PATH_OWNER_RE)) if (!isGenericStorageSeg(m[1]!)) addPath(m[1]!, true, true)
  if (knownTenants.size > 0 || tenantAliases) { for (const s of normPath.split('/')) if (s) addPath(s, false)
    for (const s of rawPath.split('/')) if (s) addPath(s, false) } const rawRefl = collectReflectedRequestTokens(rawUrl, entry.step.requestJson)
  const reflected = tenantAliases ? new Set([...rawRefl, ...[...rawRefl].map(canon)]) : rawRefl
  const resp = new Set<string>([...extractTenantMarkers(entry.step.json, entry.step.body)].map(canon))
  if (resp.size === 0 && entry.step.json === undefined && typeof entry.step.body === 'string' && entry.step.body.trim() && entryMarkersOf) {
    for (const rawT of entryMarkersOf(entry)) { const t = canon(rawT); if (!reflected.has(t) || pathMarkers.has(t)) resp.add(t) } }
  const out = new Set<string>(pathMarkers); for (const t of resp) if (!reflected.has(t) || pathMarkers.has(t)) out.add(t); return out }
export function resolveHostTargetTenant<T>(
  tiers: readonly (readonly (T | undefined)[])[], markersOf: (e: T) => ReadonlySet<string>, tenantAliases?: Readonly<Record<string, string>>,
): string | null { const all = new Set<string>(); for (const tier of tiers) for (const e of tier) if (e) {
    for (const t of markersOf(e)) all.add(tenantAliases && hasOwn(tenantAliases, t) ? tenantAliases[t]! : t) } return all.size === 1 ? [...all][0]! : null }
export const collectHostKnownTenants = <T>(
  labels: Readonly<Record<string, string>> | undefined, entries: Iterable<T>, tenantsOf: (e: T) => readonly string[], ): ReadonlySet<string> => {
  const lt = (l: OptStr): string[] => parseTenantMemberships(l).flatMap(m => (m.tenant ? [m.tenant] : [])); return new Set([
    ...Object.values(labels ?? {}).flatMap(lt),
    ...[...entries].flatMap(e => [...tenantsOf(e), ...lt((e as { actorRoleLabel?: OptStr }).actorRoleLabel)]), ]) }
const LOGIN_ROUTE_RE = /(?:^|\/)(?:login|signin|sign-in|authenticate)(?:\/|$)/i
const LOGIN_TENANT_KEYS: ReadonlySet<string> = keyVarSet('tenant tenant_id org org_id org_slug organization organization_id workspace workspace_id')
const LOGIN_EMAIL_KEYS: ReadonlySet<string> = keyVarSet('email user_email username')
function findFirstStringByKeys(val: unknown, keys: ReadonlySet<string>, depth = 0): string | null {
  if (depth > 3 || val == null || typeof val !== 'object') return null
  if (Array.isArray(val)) { for (const item of val) { const hit = findFirstStringByKeys(item, keys, depth + 1); if (hit) return hit } return null }
  const entries = Object.entries(val as StrRec)
  for (const [k, v] of entries) if (typeof v === 'string' && v.trim() && keys.has(k.toLowerCase())) return v.trim().toLowerCase()
  for (const [, v] of entries) if (v && typeof v === 'object') { const hit = findFirstStringByKeys(v, keys, depth + 1); if (hit) return hit } return null }
const emittedAndDerivedCaps = (e: HEntry): string[] => [
  ...(e.emittedCapabilities ?? []), ...(e.cryptoAttestations ?? []).flatMap(a => (a.derivedCapabilityId ? [a.derivedCapabilityId] : [])), ]
const parentCapsOf = (e: HEntry, actor: string | null): string[] => [
  ...(actor?.startsWith('cap:') ? [actor] : []), ...(e.consumedCapabilities ?? []), ...(e.cryptoAttestations ?? []).map(x => x.derivedFromCapabilityId), ]
const isNamedAct = (a: OptStr, anonRe: RegExp): a is string => Boolean(a && !anonRe.test(a) && !a.startsWith('cap:'))
const attDigest = (e: HEntry | undefined): string | undefined => e?.cryptoAttestations?.[0]?.artifactDigest; export interface CapEmitterOrigin {
  exchangeId: string; arm: string; isLogin: boolean; actor: string | null; role: string | null; roleLabel: string | null; tenant: string | null }
type CapActorSlot = { actor: string | null; role: string | null; roleLabel: string | null }; export interface CapOriginIndex {
  loginTenantOf(cap: string): string | null; loginActorOf(cap: string): CapActorSlot | null
  nonProbeOriginActorOf(cap: string): CapActorSlot | null; emitterActorOf(cap: string): CapEmitterOrigin | null; actorOf(cap: string): string | null }
export function buildCapOriginIndex(entries: Iterable<HEntry>, anonActorRe: RegExp): CapOriginIndex {
  const isHostOp = (e: HEntry): boolean => e.evidenceRole === 'host_capability_op' || e.evidenceRole === 'host_crypto_op'
  const isLoginEx = (e: HEntry): boolean =>
    !isHostOp(e) && up(e.step.method) === 'POST' && is2xx(e.step.status) && LOGIN_ROUTE_RE.test(stripQHash(entryRoute(e)))
  const emitterByCap = new Map<string, HEntry>(); for (const e of entries) for (const cap of emittedAndDerivedCaps(e)) { const prev = emitterByCap.get(cap)
    if (!prev || (isHostOp(prev) && !isHostOp(e)) || (!isLoginEx(prev) && isLoginEx(e))) emitterByCap.set(cap, e) }
  const cleanAct = (a: string | null): string | null => isNamedAct(a, anonActorRe) ? a : null; const slotOf = (e: HEntry): CapActorSlot | null => {
    const actor = cleanAct(actorOfEntry(e)), role = roleOfEntry(e)
    return (actor || role || e.actorRoleLabel) ? { actor, role, roleLabel: e.actorRoleLabel ?? null } : null }
  const directTenant = (e: HEntry): string | null => cleanAct(actorOfEntry(e)) ? resolveEntryIdentity(e).tenant : null
  const loginStr = (e: HEntry, keys: ReadonlySet<string>): string | null =>
    findFirstStringByKeys(e.step.json, keys) ?? findFirstStringByKeys(e.step.requestJson, keys)
  const stepGuard = (cap: string, visited: Set<string>): HEntry | undefined => {
    const e = emitterByCap.get(cap); if (!e || visited.has(cap) || visited.size > 8) return undefined; visited.add(cap); return e }
  const loginTenantOf = (cap: string): string | null => { const e = emitterByCap.get(cap)
    return e && isLoginEx(e) ? (directTenant(e) ?? loginStr(e, LOGIN_TENANT_KEYS) ?? loginStr(e, LOGIN_EMAIL_KEYS)) : null }
  const loginActorOf = (cap: string): CapActorSlot | null => { const e = emitterByCap.get(cap); return e && isLoginEx(e) ? slotOf(e) : null }
  const emitterActorOf = (cap: string, visited = new Set<string>()): CapEmitterOrigin | null => { const e = stepGuard(cap, visited); if (!e) return null
    const mk = (s: CapActorSlot | null, tenant: string | null, isLogin = isLoginEx(e)): CapEmitterOrigin =>
      ({ exchangeId: e.exchangeId, arm: e.step.arm, isLogin, actor: s?.actor ?? null, role: s?.role ?? null, roleLabel: s?.roleLabel ?? null, tenant })
    const s = slotOf(e); if (s) return mk(s, directTenant(e)); for (const parent of parentCapsOf(e, actorOfEntry(e))) {
      const o = emitterActorOf(parent, visited); if (o) return mk(o, o.tenant, isLoginEx(e) || o.isLogin) }
    return mk(null, null) }; const nonProbeOriginActorOf = (cap: string, visited = new Set<string>()): CapActorSlot | null => {
    const e = stepGuard(cap, visited); if (!e || (!isLoginEx(e) && e.step.arm === 'probe')) return null; const o = emitterActorOf(cap)
    if (o && (o.actor || o.role || o.roleLabel)) return { actor: o.actor, role: o.role, roleLabel: o.roleLabel }
    return isLoginEx(e) ? null : { actor: 'unattributed', role: 'owner', roleLabel: 'owner (unattributed)' } }
  const actorOf = (cap: string, visited = new Set<string>()): string | null => { const e = stepGuard(cap, visited); if (!e) return null
    const a = normLow(actorOfEntry(e)); if (isNamedAct(a, anonActorRe)) return a
    for (const nc of parentCapsOf(e, a)) { const hit = actorOf(nc, visited); if (hit) return hit } return isLoginEx(e) ? loginStr(e, LOGIN_EMAIL_KEYS) : null
  }; return { loginTenantOf, loginActorOf, nonProbeOriginActorOf, emitterActorOf: c => emitterActorOf(c), actorOf: c => actorOf(c) } }
const isEntryStub = (e: HEntry): boolean => isJobOrHandleStub(e.step.json, e.step.body, e.step.status, e.step.method, entryRoute(e))
export function isHydratedStub(rec: unknown): boolean { if (!rec || typeof rec !== 'object') return false
  const r = rec as HRec; return isJobOrHandleStub(r.json, r.body, r.status, r.method, r.route) }
export function toOracleRecord(e: HEntry, fallbackSig: string): HRec {
  const digest = e.observedResponseDigests?.[0] ?? attDigest(e) ?? sha256Hex(e.step.body ?? JSON.stringify(e.step.json ?? null)); return {
    id: e.exchangeId, hostSignature: e.hostSignature ?? fallbackSig, timestampMs: posOrOne(e.timestampMs),
    status: e.step.status, method: e.step.method, route: e.step.route ?? e.step.pathAndQuery, pathAndQuery: e.step.pathAndQuery,
    actorId: actorOfEntry(e), tenantId: e.step.actor.tenant ?? null, entityId: e.entityId ?? null, body: e.step.body, json: e.step.json,
    requestHeaders: e.step.requestHeaders ?? null, responseHeaders: e.step.responseHeaders ?? null,
    capabilityHandle: e.emittedCapabilities?.[0] ?? e.consumedCapabilities?.[0] ?? null,
    artifactDigest: digest, derivedFromCapabilityId: e.cryptoAttestations?.[0]?.derivedFromCapabilityId ?? null,
    ...(e.origin?.trim() ? { origin: e.origin.trim() } : {}), } }
function lookupOracleRecord(id: string, idx: HIndex, fallbackSig: string): HRec | undefined {
  const entry = idx.entriesById.get(id); if (entry) return toOracleRecord(entry, fallbackSig)
  const aux = (sig: string | undefined, ts: number | undefined, caps: readonly string[] | undefined) =>
    ({ id, hostSignature: sig ?? fallbackSig, timestampMs: posOrOne(ts), capabilityHandle: caps?.[0] ?? null }); const oob = idx.oobById?.get(id)
  if (oob) return {
    ...aux(oob.hostSignature, oob.receivedAtMs, oob.emittedCapabilities), surface: 'webhook',
    status: oob.delivered ? 200 : 0, artifactDigest: oob.observedValueDigests?.[0] ?? (oob.token ? sha256Hex(oob.token) : null), }
  const tr = idx.tracesById?.get(id); return tr ? {
    ...aux(tr.hostSignature, tr.timestampMs, tr.emittedCapabilities), surface: 'browser',
    actorId: tr.actorPersona ?? null, artifactDigest: tr.observedValueDigests?.[0] ?? null, } : undefined } const MATCHED_REC_FIELDS = [
  'hostSignature', 'timestampMs', 'status', 'method', 'route', 'body', 'json',
  'artifactDigest', 'actorId', 'tenantId', 'capabilityHandle', 'derivedFromCapabilityId', ] as const
export function matchesHydratedRecord(rec: HRec, idx: HIndex, fallbackSig: string): boolean { const ex = lookupOracleRecord(rec.id, idx, fallbackSig)
  return Boolean(ex && MATCHED_REC_FIELDS.every(k => rec[k] === ex[k]) && (rec.origin ?? '') === (ex.origin ?? '')) }
function hydrateRecordValue(raw: unknown, idx: HIndex, fallbackSig: string): unknown { if (raw == null) return undefined
  if (typeof raw === 'string') { const id = raw.trim(); return id ? lookupOracleRecord(id, idx, fallbackSig) : undefined }
  if (!isPlainRec(raw)) return undefined; const id = pickStr(raw, 'exchangeId', 256) ?? pickStr(raw, 'id', 256) ?? ''; if (!id) return undefined
  return lookupOracleRecord(id, idx, fallbackSig)
    ?? (hasOwn(raw, 'hostSignature') && typeof raw.hostSignature === 'string' ? { id, hostSignature: raw.hostSignature, timestampMs: 1 } : undefined) }
function hydrateRoleField(out: StrRec, raw: StrRec, field: string, idx: HIndex, fallbackSig: string, extraAlias?: string): boolean {
  for (const key of [field, `${field}ExchangeId`, ...(extraAlias ? [extraAlias] : [])]) {
    if (hasOwn(raw, key) && raw[key] !== undefined) { out[field] = hydrateRecordValue(raw[key], idx, fallbackSig); return true } } return false }
function hydrateRecordArrayField(out: StrRec, raw: StrRec, field: string, aliases: readonly string[], idx: HIndex, fallbackSig: string): boolean {
  const key = [field, ...aliases].find(k => hasOwn(raw, k) && raw[k] !== undefined); if (!key) return false; const src = raw[key]
  if (Array.isArray(src)) out[field] = src.map(item => hydrateRecordValue(item, idx, fallbackSig))
  else if (typeof src === 'string' || (typeof src === 'object' && src !== null)) {
    const h = hydrateRecordValue(src, idx, fallbackSig); out[field] = h !== undefined ? [h] : [] } else out[field] = []; return true }
const hasBody = (r: { json?: unknown; body?: string }): boolean => r.json !== undefined || (typeof r.body === 'string' && r.body.trim().length > 0)
const hasEntryBody = (e: HEntry): boolean => hasBody(e.step)
const isRecObj = (v: unknown): v is HRec => Boolean(v && typeof v === 'object' && !Array.isArray(v) && typeof (v as HRec).id === 'string')
const pickStr = (raw: StrRec, key: string, max = 256): string | undefined => {
  const v = hasOwn(raw, key) ? raw[key] : undefined; if (typeof v !== 'string') return undefined
  const t = v.trim(); return t.length > 0 && t.length <= max ? t : undefined }
const pickMinToken = (raw: StrRec, key: string, max = 128): string | undefined => {
  const v = pickStr(raw, key, max); return v && v.length >= MIN_TOKEN_LEN ? v : undefined }
const pickEnum = (raw: StrRec, key: string, allowed: ReadonlySet<string>): string | undefined => {
  const s = pickStr(raw, key, 64); return s && allowed.has(s) ? s : undefined }
const pickFiniteNonNeg = (v: unknown): number | undefined => typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined
function parseJsonPayload(json: unknown, body: string | undefined): unknown { if (json !== undefined) return json
  const t = typeof body === 'string' ? body.trim() : ''
  if (t.startsWith('{') || t.startsWith('[')) { try { return JSON.parse(t) } catch { return undefined } } return undefined }
const parseRecJson = (rec: HRec | undefined): unknown => rec ? parseJsonPayload(rec.json, rec.body) : undefined
function findBfsField<T>(root: unknown, keys: readonly string[], pick: (v: unknown) => T | undefined, skipMatched: boolean): T | undefined {
  if (root == null || typeof root !== 'object') return undefined
  const keySet = skipMatched ? new Set(keys) : null, queue: Array<{ node: unknown; depth: number }> = [{ node: root, depth: 0 }]; while (queue.length > 0) {
    const { node, depth } = queue.shift()!; if (depth > 4 || node == null || typeof node !== 'object') continue
    if (Array.isArray(node)) { for (const item of node.slice(0, 32)) queue.push({ node: item, depth: depth + 1 }); continue }
    const entries = Object.entries(node as StrRec)
    for (const k of keys) for (const [ek, ev] of entries) if (ek.toLowerCase() === k) { const hit = pick(ev); if (hit !== undefined) return hit }
    for (const [ek, ev] of entries) {
      if (!(keySet && keySet.has(ek.toLowerCase())) && ev && typeof ev === 'object') queue.push({ node: ev, depth: depth + 1 }) } } return undefined }
const findNumericField = (root: unknown, keys: readonly string[]): number | undefined =>
  findBfsField(root, keys, v => (typeof v === 'number' && Number.isFinite(v) ? v : undefined), true)
const findStringField = (root: unknown, keys: readonly string[]): string | undefined =>
  findBfsField(root, keys, v => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined), false)
const eitherNum = (keys: readonly string[], a: unknown, b: unknown): number | undefined => findNumericField(a, keys) ?? findNumericField(b, keys)
const ACCT_ID_KEYS = keyVars('account_id wallet_id id'), SINGLE_ACCT_ID_KEYS = keyVars('account_id wallet_id user_id id')
const ITEM_BAL_KEYS = keyVars('balance balance_cents available_balance credits funds amount')
const SINGLE_BAL_KEYS = keyVars('balance balance_cents available_balance wallet_balance ledger_balance credits funds')
function extractBalanceMap(rec: HRec | undefined): Record<string, number> | undefined {
  const json = parseRecJson(rec); if (json == null || typeof json !== 'object') return undefined; const obj = json as StrRec
  for (const mapKey of ['balances', 'accounts', 'wallets']) { const sub = hasOwn(obj, mapKey) ? obj[mapKey] : undefined; if (isPlainRec(sub)) {
      const pairs = Object.entries(sub).filter(([k, n]) => !FORBIDDEN_KEYS.has(k) && typeof n === 'number' && Number.isFinite(n))
      if (pairs.length > 0) return Object.fromEntries(pairs as Array<[string, number]>) } if (Array.isArray(sub)) { const pairs = new Map<string, number>()
      for (const item of sub.slice(0, 32)) if (isPlainRec(item)) {
        const acct = findStringField(item, ACCT_ID_KEYS), bal = findNumericField(item, ITEM_BAL_KEYS)
        if (acct && !FORBIDDEN_KEYS.has(acct) && bal !== undefined) pairs.set(acct, bal) } if (pairs.size > 0) return Object.fromEntries(pairs) } }
  const single = findNumericField(json, SINGLE_BAL_KEYS); if (single === undefined) return extractLedgerBalanceMap(json)
  const rawAcct = findStringField(json, SINGLE_ACCT_ID_KEYS)
  return Object.fromEntries([[rawAcct && !FORBIDDEN_KEYS.has(rawAcct) ? rawAcct : 'default', single]]) }
const SECRET_LEAF_KEY_RE = /secret|passw|token|auth|cookie|cred|private|api_?key|jwt|session|sig|hmac/i
function collectLeaves(node: unknown, out: Set<string>, safe = false, depth = 0): void { if (depth > 5 || out.size > 256 || node == null) return
  if (typeof node === 'string') { const t = node.trim(); if (t.length > 0 && t.length <= (safe ? 512 : 1024) && (!safe || !t.includes('[redacted'))) out.add(t)
  } else if (typeof node === 'number' || typeof node === 'boolean') out.add(String(node))
  else if (Array.isArray(node)) for (const x of node) collectLeaves(x, out, safe, depth + 1); else if (typeof node === 'object') {
    for (const [k, x] of Object.entries(node as StrRec)) if (!safe || !SECRET_LEAF_KEY_RE.test(k)) collectLeaves(x, out, safe, depth + 1) } }
const leavesOf = (nodes: readonly unknown[], safe = false): Set<string> => {
  const out = new Set<string>(); for (const n of nodes) collectLeaves(n, out, safe); return out }
const recordContainsToken = (rec: HRec | undefined, token: string): boolean => {
  const n = token.trim(); return Boolean(rec && n.length >= MIN_TOKEN_LEN && leavesOf([parseRecJson(rec)]).has(n)) }
const splitPathAndParams = (pq: string): { segs: string[]; params: Array<[string, string]> } => { if (!pq) return { segs: [], params: [] }
  const [p = '', q = ''] = pq.split('?', 2); return { segs: p.split('/'), params: q ? [...new URLSearchParams(q).entries()] : [] } }
function entryReferencesToken(entry: HEntry | undefined, token: string): boolean {
  const needle = token.trim(); if (!entry || needle.length < MIN_TOKEN_LEN) return false
  if (entry.entityId === needle || entry.correlationIds?.includes(needle)) return true; const { segs, params } = splitPathAndParams(entryUrl(entry))
  if (segs.some(s => s === needle || tryDec(s) === needle) || params.some(([, v]) => v === needle || v.split(',').some(x => x.trim() === needle))) return true
  return leavesOf([entry.step.requestJson]).has(needle) }
/** Fail-closed single-valued header lookup: returns '' when absent, null on non-string values or duplicate case-variant keys. */
function headerLookupCIStrict(headers: Readonly<Record<string, unknown>> | null | undefined, name: string): string | null { if (!headers) return ''
  const target = name.toLowerCase(); let found: string | null = null; for (const [k, v] of Object.entries(headers)) { if (normLow(k) !== target) continue
    if (typeof v !== 'string' || found !== null) return null; found = v.trim() } return found ?? '' }
function deriveHostSurface(entry: HEntry | undefined, rec: HRec | undefined): string | null {
  if (rec?.surface && SURFACE_SET.has(rec.surface)) return rec.surface
  const respCt = headerLookupCIStrict(entry?.step.responseHeaders ?? rec?.responseHeaders, 'content-type')
  const reqUp = headerLookupCIStrict(entry?.step.requestHeaders ?? rec?.requestHeaders, 'upgrade'); if (respCt === null || reqUp === null) return null
  const route = stripQHash(entry ? entryRoute(entry) : (rec?.route ?? '')).toLowerCase(), ct = respCt.toLowerCase(), upH = reqUp.toLowerCase()
  if (/(?:^|\/)graphql(?:\/|$)/.test(route)) return 'graphql'; if (upH === 'websocket' || /(?:^|\/)ws(?:\/|$)/.test(route)) return 'ws'
  if (ct.includes('text/event-stream') || /(?:^|\/)(?:events|stream)(?:\/|$)/.test(route)) return 'sse'
  return /(?:^|\/)webhooks?(?:\/|$)/.test(route) ? 'webhook' : 'http' }
const SIG_QUERY_KEYS: ReadonlySet<string> = wordSet('sig signature hmac mac token x-amz-signature'); const VOLATILE_HDRS: ReadonlySet<string> = wordSet(
  'host content-length connection user-agent accept accept-encoding x-request-id x-correlation-id x-trace-id traceparent tracestate date', )
const TRANSFER_PAIRS: readonly [string, string][] = [
  ['from', 'to'], ['source', 'destination'], ['fromaccount', 'toaccount'], ['sourceaccount', 'destinationaccount'], ['debitaccount', 'creditaccount'], ]
function extractRequestSigDigest(rec: HRec | undefined, entry?: HEntry): string | null | undefined {
  let dig: string | undefined, hasRedactedCarrier = false; const seenHdrs = new Set<string>()
  for (const [k, v] of Object.entries(rec?.requestHeaders ?? entry?.step.requestHeaders ?? {})) {
    const lk = normLow(k); if (lk.includes('[redacted')) { hasRedactedCarrier = true; continue }; if (!SIG_HEADER_NAMES.has(lk)) continue
    if (typeof v !== 'string' || seenHdrs.has(lk)) return null; seenHdrs.add(lk); const t = v.trim(); if (!t) continue
    if (t.toLowerCase().includes('[redacted')) { hasRedactedCarrier = true; continue }
    const d = sha256Hex(t); if (dig !== undefined && dig !== d) return null; dig = d }
  const pq = entry?.step.pathAndQuery ?? rec?.pathAndQuery ?? rec?.route ?? '', qIdx = pq.indexOf('?')
  if (pq.toLowerCase().includes('[redacted')) hasRedactedCarrier = true
  if (qIdx >= 0) { const seenQry = new Set<string>()
    for (const [k, v] of new URLSearchParams(pq.slice(qIdx + 1).split('#', 1)[0]!).entries()) { const lk = normLow(k); if (!SIG_QUERY_KEYS.has(lk)) continue
      if (seenQry.has(lk)) return null; seenQry.add(lk); const t = v.trim(); if (!t || t.toLowerCase().includes('[redacted')) continue
      const d = sha256Hex(t); if (dig !== undefined && dig !== d) return null; dig = d } }
  return hasRedactedCarrier && dig !== undefined ? null : dig }
function extractIssuedSigDigest(entry: HEntry | undefined): string | undefined { if (!entry) return undefined
  const issuedUrl = extractIssuedSignedUrl(entry.step.json, entry.step.body); if (issuedUrl && !issuedUrl.includes('[redacted')) {
    const m = /[?&](?:sig|signature|hmac|mac|token|x-amz-signature)=([^&#]+)/i.exec(issuedUrl); if (m?.[1]) return sha256Hex(tryDec(m[1])) }
  const parsed = parseJsonPayload(entry.step.json, entry.step.body)
  const sigVal = parsed && typeof parsed === 'object' ? findStringField(parsed, ['signature', 'sig', 'hmac', 'mac']) : undefined
  return sigVal && !sigVal.includes('[redacted') ? sha256Hex(sigVal) : undefined } const ANON_HANDLE_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
function extractRequestedActorId(rawInput: StrRec): string | undefined {
  for (const key of ['actor', 'actorIdentity', 'actorUserId', 'actorPersona', 'actorId', 'persona'] as const) {
    const hit = pickStr(rawInput, key, 128); if (hit) return hit; const val = hasOwn(rawInput, key) ? rawInput[key] : undefined
    if (isPlainRec(val)) for (const sub of ['actorId', 'persona', 'userId', 'actorUserId', 'handle', 'id'] as const) {
      const subHit = pickStr(val, sub, 128); if (subHit) return subHit } } return undefined } function deriveDualActorFromTranscript(
  idx: HIndex, citedEntries: readonly (HEntry | undefined)[], rawInput: StrRec, econCtx?: EconomicAutoHydrateContext,
): { actorId: string; rolesByTenant: Record<string, RoleName> } | undefined {
  const rawId = extractRequestedActorId(rawInput), capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_HANDLE_RE)
  const resolveEntryActor = (e: HEntry | undefined): string => { const a = e ? actorOfEntry(e)?.trim() ?? '' : ''; if (!a || ANON_HANDLE_RE.test(a)) return ''
    return a.startsWith('cap:') ? (capIdx.emitterActorOf(a)?.actor?.trim() ?? capIdx.actorOf(a)?.trim() ?? '') : a }
  let citedActors = citedEntries.map(resolveEntryActor).filter(Boolean); if (citedActors.length === 0 && econCtx) {
    const fbIds = [...econCtx.termHopExchangeIds, ...(econCtx.citedExchangeIds ?? []), ...econCtx.preChainControlExchangeIds]
    citedActors = mapIds(fbIds, idx.entriesById).map(resolveEntryActor).filter(Boolean) }
  const actorId = citedActors.length === 0 ? undefined : (rawId ? citedActors.find(a => a.toLowerCase() === rawId.toLowerCase()) : citedActors[0])
  if (!actorId) return undefined; const roleMap = new Map<string, RoleName>(), actorLower = actorId.toLowerCase()
  const recordRole = (tenant: OptStr, role: RoleName | null | undefined): void => { const t = normLow(tenant); if (!t || !role || FORBIDDEN_KEYS.has(t)) return
    const prev = roleMap.get(t); if (!prev || ROLE_RANK[role] > ROLE_RANK[prev]) roleMap.set(t, role) }
  const recordMemberships = (label: OptStr, allowSingle: boolean): void => { if (!label) return
    for (const m of parseRoleMemberships(label)) recordRole(m.tenant, m.role)
    if (allowSingle) { const idn = resolvePersonaIdentity({ roleLabel: label }); recordRole(idn.tenant, idn.role) } }
  for (const e of idx.entriesById.values()) { if (resolveEntryActor(e).toLowerCase() !== actorLower) continue
    const idn = resolveEntryIdentity(e); recordRole(idn.tenant, idn.role)
    if (e.actorRoleLabel && (e.actorRoleLabel.includes('memberships=') || /[,;]/.test(e.actorRoleLabel))) recordMemberships(e.actorRoleLabel, false) }
  const needReg = roleMap.size === 0; for (const reg of [idx.personaRoleLabels, econCtx?.personaRoleLabels]) if (reg) {
    for (const [k, label] of Object.entries(reg)) if (normLow(k) === actorLower && typeof label === 'string') recordMemberships(label, needReg) }
  return { actorId, rolesByTenant: Object.fromEntries(roleMap) } }
function canonicalDiffHeaders(headers: Readonly<Record<string, unknown>> | null | undefined): string | null { if (!headers) return ''
  const pairs: Array<readonly [string, string]> = []; for (const [k, v] of Object.entries(headers)) {
    const lk = normLow(k); if (!lk || VOLATILE_HDRS.has(lk)) continue; if (typeof v !== 'string') return null; pairs.push([lk, v.trim()]) }
  return pairs.sort(([a, av], [b, bv]) => (a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0)).map(([k, v]) => `${k}:${v}`).join('\n') }
function rawRequestBodyText(entry: HEntry | undefined): string { if (!entry) return ''
  const req = entry.step.requestJson; if (typeof req === 'string') return req.trim()
  if (req !== undefined && req !== null) { try { return JSON.stringify(req) } catch { return '' } }
  const response = typeof entry.step.body === 'string' ? entry.step.body : entry.step.json !== undefined ? JSON.stringify(entry.step.json) : null
  return parseBodyFromCarrierText(entry.carrierText, entry.step.requestHeaders, response)?.trim() ?? '' }
function hasDuplicateJsonKeyInRaw(raw: string): boolean { const s = raw.trim(); if (!s.startsWith('{') && !s.startsWith('[')) return false
  const stack: Array<Set<string> | null> = []; for (let i = 0; i < s.length;) { const ch = s[i]!; if (ch === '{') { stack.push(new Set<string>()); i += 1 }
    else if (ch === '[') { stack.push(null); i += 1 } else if (ch === '}' || ch === ']') { stack.pop(); i += 1 } else if (ch === '"') {
      let j = i + 1; while (j < s.length) { if (s[j] === '\\') { j += 2; continue } if (s[j] === '"') break; j += 1 }
      const key = s.slice(i + 1, j); let k = j + 1; while (k < s.length && /\s/.test(s[k]!)) k += 1; const top = stack[stack.length - 1]
      if (s[k] === ':' && top instanceof Set) { if (top.has(key)) return true; top.add(key) } i = j + 1 } else i += 1 } return false }
const isInternalTransferRequest = (req: unknown): boolean => { if (!isPlainRec(req)) return false
  const keys = new Set(Object.keys(req).map(k => k.replace(/[_-]/g, '').toLowerCase()))
  return TRANSFER_PAIRS.some(([from, to]) => keys.has(from) && keys.has(to)) }; export type V8OracleInferenceResult =
  | { kind: 'matched'; family: V8OracleFamily } | { kind: 'ambiguous'; families: V8OracleFamily[] }
  | { kind: 'conflicting'; keys: string[] } | { kind: 'unmapped' }
const toCamelKey = (key: string): string => key.replace(/[_-]+([a-zA-Z0-9])/g, (_, ch: string) => ch.toUpperCase())
const canonInputKey = (k: string): string => (k.includes('_') || k.includes('-')) ? toCamelKey(k) : k
const isPlainRec = (v: unknown): v is StrRec => Boolean(v && typeof v === 'object' && !Array.isArray(v))
function sameJsonVal(a: unknown, b: unknown, depth = 0): boolean { if (Object.is(a, b)) return true
  if (depth > 6 || a == null || b == null || typeof a !== typeof b || typeof a !== 'object') return false; if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => sameJsonVal(x, b[i], depth + 1)) }
  const ka = Object.keys(a as StrRec).filter(k => !FORBIDDEN_KEYS.has(k)).sort()
  const kb = Object.keys(b as StrRec).filter(k => !FORBIDDEN_KEYS.has(k)).sort()
  return ka.length === kb.length && ka.every((k, i) => k === kb[i] && sameJsonVal((a as StrRec)[k], (b as StrRec)[k], depth + 1)) }
function findShallowKeyConflicts(obj: StrRec, prefix: string, bad: Set<string>): void { const seen = new Map<string, unknown>()
  for (const [k, v] of Object.entries(obj)) { if (FORBIDDEN_KEYS.has(k) || v === undefined) continue
    const canon = canonInputKey(k); if (!canon || FORBIDDEN_KEYS.has(canon)) continue
    if (seen.has(canon)) { if (!sameJsonVal(seen.get(canon), v)) bad.add(prefix ? `${prefix}.${canon}` : canon) } else seen.set(canon, v) } }
export function findConflictingOracleInputKeys(rawInput: StrRec): string[] {
  const bad = new Set<string>(); findShallowKeyConflicts(rawInput, '', bad); for (const [k, v] of Object.entries(rawInput)) {
    if (FORBIDDEN_KEYS.has(k) || v == null) continue; const canon = canonInputKey(k); if (canon === 'balancesBefore' || canon === 'balancesAfter') continue
    if (Array.isArray(v)) { v.forEach((item, i) => { if (!isPlainRec(item)) return; findShallowKeyConflicts(item, `${canon}[${i}]`, bad)
        if (canon === 'hops') for (const [hk, hv] of Object.entries(item)) { const hc = canonInputKey(hk)
          if ((hc === 'record' || hc === 'ablationControlDenied') && isPlainRec(hv)) findShallowKeyConflicts(hv, `hops[${i}].${hc}`, bad) } })
    } else if (isPlainRec(v)) { findShallowKeyConflicts(v, canon, bad); if (canon === 'terminalImpact') for (const [tk, tv] of Object.entries(v)) {
        const tc = canonInputKey(tk); if (tc === 'postImpactReadback' && isPlainRec(tv)) findShallowKeyConflicts(tv, `terminalImpact.${tc}`, bad) } } }
  return [...bad] } function normalizeShallowRecordKeys(obj: StrRec): StrRec { const m = new Map<string, unknown>()
  for (const [k, v] of Object.entries(obj)) if (!FORBIDDEN_KEYS.has(k)) m.set(k, v); for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEYS.has(k) || (!k.includes('_') && !k.includes('-'))) continue
    const c = toCamelKey(k); if (c && !FORBIDDEN_KEYS.has(c) && (!m.has(c) || m.get(c) === undefined)) m.set(c, v) }
  return Object.fromEntries(m) } const normalizeRecordRefValue = (val: unknown): unknown =>
  !isPlainRec(val) || (!hasOwn(val, 'exchange_id') && !hasOwn(val, 'host_signature')) ? val : normalizeShallowRecordKeys(val)
const mapNormRec = (obj: StrRec, fn: (k: string, v: unknown) => unknown): StrRec =>
  Object.fromEntries(Object.entries(normalizeShallowRecordKeys(obj)).map(([k, v]) => [k, fn(k, v)]))
export function normalizeV8OracleInputKeys(rawInput: StrRec): StrRec { if (findConflictingOracleInputKeys(rawInput).length > 0) return {}
  return mapNormRec(rawInput, (k, v) => { if (k === 'balancesBefore' || k === 'balancesAfter') return v; if (k === 'hops' && Array.isArray(v)) {
      return v.map(item => !isPlainRec(item) ? item
        : mapNormRec(item, (hk, hv) => (hk === 'record' || hk === 'ablationControlDenied') && hv !== undefined ? normalizeRecordRefValue(hv) : hv)) }
    if ((k === 'terminalImpact' || k === 'actor' || k === 'actorIdentity') && isPlainRec(v)) {
      return k === 'terminalImpact' ? mapNormRec(v, (tk, tv) => tk === 'postImpactReadback' && tv !== undefined ? normalizeRecordRefValue(tv) : tv)
        : normalizeShallowRecordKeys(v) } return Array.isArray(v) ? v.map(normalizeRecordRefValue) : isPlainRec(v) ? normalizeRecordRefValue(v) : v }) }
const DUAL_TRANSFER_ROLES = [['transferRecord', 'transferExchangeId'], ['postTransferReadback'], ['sourceControlDenied', 'sourceControlExchangeId']] as const
const DUAL_BLEED_ROLES = [['baselineDeniedControl', 'baselineControlExchangeId'], ['primeAction'], ['bledAccess']] as const
const DUAL_BATCH_ROLES = [['singleForeignControlDenied', 'singleForeignControlExchangeId'], ['batchRequest']] as const
const DUAL_ROLE_FIELDS = [...DUAL_TRANSFER_ROLES, ...DUAL_BLEED_ROLES, ...DUAL_BATCH_ROLES, ['postMutationReadback']] as const
const TEMPORAL_ROLES = [['preRevocationBaseline'], ['revocationEvent'], ['primaryDeniedCheck'], ['secondarySuccess']] as const; const CRYPTO_ROLES = [
  ['tamperedSignatureControl', 'tamperedControlExchangeId'], ['sourceValidIssuance', 'sourceIssuanceExchangeId'], ['replayedAcceptance', 'replayedExchangeId'],
] as const; const PARSER_DIFF_ROLES = [['differentialProbe']] as const
const CACHE_PRIMED_ROLES = [['victimOrPrimeRequest', 'victimPrimeExchangeId'], ['attackerProbe']] as const
const PARSER_ROLES = [['cleanControl'], ['postMutationReadback'], ...PARSER_DIFF_ROLES, ...CACHE_PRIMED_ROLES] as const
const ECON_ROLES = [['baselineReadback', 'baselineExchangeId'], ['finalReadback', 'finalExchangeId']] as const
const ECON_BAL_RAW_KEYS = words('balancesBefore balancesAfter authorizedDeposits authorizedWithdrawals beforeBalance afterBalance initialBalance finalBalance')
const DUAL_TRANSFER_KEYS = roleKeys(DUAL_TRANSFER_ROLES), DUAL_BLEED_KEYS = roleKeys(DUAL_BLEED_ROLES), DUAL_BATCH_KEYS = roleKeys(DUAL_BATCH_ROLES)
const DUAL_INF_KEYS = [...DUAL_TRANSFER_KEYS, ...DUAL_BLEED_KEYS, ...DUAL_BATCH_KEYS, ...words(
  'sourceTenantId destTenantId observedOwnerTenantId primeTenantId ownTenantId foreignTenantId ownRecordId foreignRecordId '
  + 'returnedForeignIds foreignDataObserved foreignMutationPersisted', )]
const TEMPORAL_INF_KEYS = [...roleKeys(TEMPORAL_ROLES), ...words('credentialKind credentialHandle primarySurface secondarySurface elevatedRoleGranted')]
const ECON_INF_KEYS = ['equation', ...roleKeys(ECON_ROLES), ...ECON_BAL_RAW_KEYS, ...words(
  'actionExchangeIds actionsExchangeIds actionExchangeId paidAmount refundedAmounts baselineRefunded fulfilledValue fulfillmentState '
  + 'subtotalAmount requiredThreshold discountApplied finalTotalPaid raceRequests authorizedCap deltaObserved', )]; const CRYPTO_INF_KEYS = [
  ...roleKeys(CRYPTO_ROLES),
  ...words('sourceScope targetScope sourceSignedResource targetSignedResource tamperedSignatureDigest signatureDigest replayedSignatureDigest'), ]
const PDIFF_KEYS = [...roleKeys(PARSER_DIFF_ROLES),
  ...words('differentialKind differentialFeature impactKind canonicalValue variantValue canonicalRequest variantRequest smuggledRequest parserDiff')]
const CPRIME_KEYS = [...roleKeys(CACHE_PRIMED_ROLES),
  ...words('cacheKey cachePrimeRequest victimReadback cacheBleed victimArtifactDigest cacheHitObserved cleanControlContainsVictimData')]
const PCACHE_INF_KEYS = [...roleKeys([['cleanControl']]), ...PDIFF_KEYS, ...CPRIME_KEYS]
const PIVOT_INF_KEYS = [...roleKeys([['preChainControlDenied', 'preChainControlExchangeId']]), 'attackerOriginPersona']
const hasPresentKey = (obj: StrRec, keys: readonly string[]): boolean => keys.some(k => hasOwn(obj, k) && obj[k] !== undefined && obj[k] !== null)
export function inferV8OracleFamilyDetailed(rawInput: StrRec): V8OracleInferenceResult {
  const conflicts = findConflictingOracleInputKeys(rawInput); if (conflicts.length > 0) return { kind: 'conflicting', keys: conflicts }
  const norm = normalizeV8OracleInputKeys(rawInput), mode = typeof norm.mode === 'string' ? normLow(norm.mode).replace(/[\s-]+/g, '_') : ''
  const matches: V8OracleFamily[] = []; if (DUAL_MODE_SET.has(mode) || hasPresentKey(norm, DUAL_INF_KEYS)) matches.push('dual_tenant_abac')
  if (hasPresentKey(norm, TEMPORAL_INF_KEYS)) matches.push('temporal_revocation')
  if (hasPresentKey(norm, ECON_INF_KEYS) || (Array.isArray(norm.actions) && norm.actions.length > 0)) matches.push('economic_conservation')
  if (hasPresentKey(norm, CRYPTO_INF_KEYS) || (hasPresentKey(norm, ['sourceTenant']) && hasPresentKey(norm, ['targetTenant']))) {
    matches.push('cryptographic_scope_replay') }
  if (PARSER_MODE_SET.has(mode) || DIFF_KIND_SET.has(mode) || CACHE_MODE_ALIASES.has(mode) || hasPresentKey(norm, PCACHE_INF_KEYS)) {
    matches.push('parser_cache_differential') } const hasPivotHop = Array.isArray(norm.hops) && norm.hops.length > 0
    && (hasPresentKey(norm, ['terminalImpact']) || norm.hops.some(h => isPlainRec(h) && (hasOwn(h, 'surface') || hasOwn(h, 'role'))))
  if (hasPresentKey(norm, PIVOT_INF_KEYS) || (typeof norm.controlKind === 'string' && PIVOT_CTRL_SET.has(normLow(norm.controlKind))) || hasPivotHop) {
    matches.push('cross_surface_pivot') }
  return matches.length === 1 ? { kind: 'matched', family: matches[0]! } : matches.length > 1 ? { kind: 'ambiguous', families: matches } : { kind: 'unmapped' }
} function resolveDualAbacMode(raw: StrRec): string | undefined {
  if (hasOwn(raw, 'mode') && raw.mode !== undefined) return pickEnum(raw, 'mode', DUAL_MODE_SET); const hits = ([
    [DUAL_TRANSFER_KEYS, 'cross_org_transfer'], [DUAL_BLEED_KEYS, 'dual_org_cache_bleed'], [DUAL_BATCH_KEYS, 'batch_partial_authz'],
  ] as const).flatMap(([ks, m]) => hasPresentKey(raw, ks) ? [m] : []); return hits.length === 1 ? hits[0] : undefined }
function resolveParserCacheMode(raw: StrRec): { mode?: 'parser_differential' | 'cache_primed'; inferredDifferentialKind?: string } {
  const hasDiff = hasPresentKey(raw, PDIFF_KEYS), hasCache = hasPresentKey(raw, CPRIME_KEYS); if (hasDiff && hasCache) return {}
  if (hasOwn(raw, 'mode') && raw.mode !== undefined) {
    const rawMode = pickStr(raw, 'mode', 64), norm = rawMode ? rawMode.toLowerCase().replace(/[\s-]+/g, '_') : ''
    if (norm === 'parser_differential' || norm === 'cache_primed') return { mode: norm }; if (DIFF_KIND_SET.has(norm)) {
      return (hasOwn(raw, 'differentialKind') && raw.differentialKind !== undefined && pickEnum(raw, 'differentialKind', DIFF_KIND_SET) !== norm)
        ? {} : { mode: 'parser_differential', inferredDifferentialKind: norm } } return CACHE_MODE_ALIASES.has(norm) ? { mode: 'cache_primed' } : {} }
  return hasDiff ? { mode: 'parser_differential' } : hasCache ? { mode: 'cache_primed' } : {} } const ECON_KEYS = {
  paid: keyVars('paid_amount paid paid_cents order_amount amount_paid total_paid'),
  refTotal: keyVars('refunded_total baseline_refunded refunded_amount refunded total_refunded'),
  actRefund: keyVars('refunded refund_amount refunded_amount refundedcents credited amount'),
  charged: keyVars('paid_amount paid amount_paid chargedamount charged'),
  fulfilled: keyVars('fulfilled_value order_total total_amount itemvalue subtotal price value'),
  state: keyVars('fulfillment_state order_status status state'),
  subtotal: keyVars('subtotal_amount subtotal cartsubtotal prediscounttotal'),
  threshold: keyVars('required_threshold min_order_amount minimumsubtotal threshold minspend'),
  discount: keyVars('discount_applied discount_amount discount'),
  total: keyVars('final_total_paid total_paid finaltotal total'), } as const
function resolveEconomicEquation(raw: StrRec, baseRec: HRec | undefined, finRec: HRec | undefined): string | undefined {
  if (hasOwn(raw, 'equation') && raw.equation !== undefined) return pickEnum(raw, 'equation', ECON_EQ_SET); const rawHits = ([
    [['refundedAmounts', 'baselineRefunded'], 'over_refund'], [ECON_BAL_RAW_KEYS, 'balance_minting'],
    [['fulfilledValue', 'fulfillmentState'], 'underpaid_fulfillment'],
    [['subtotalAmount', 'requiredThreshold', 'discountApplied', 'finalTotalPaid'], 'ineligible_discount'],
  ] as const).flatMap(([ks, eq]) => hasPresentKey(raw, ks) ? [eq] : []); if (rawHits.length === 1) return rawHits[0]; if (rawHits.length > 1) return undefined
  const baseJson = parseRecJson(baseRec), finJson = parseRecJson(finRec), K = ECON_KEYS, hostHits: string[] = []
  if (eitherNum(K.paid, baseJson, finJson) !== undefined && eitherNum(K.refTotal, finJson, baseJson) !== undefined) hostHits.push('over_refund')
  if (extractBalanceMap(baseRec) !== undefined && extractBalanceMap(finRec) !== undefined) hostHits.push('balance_minting')
  if (findNumericField(finJson, K.charged) !== undefined && findNumericField(finJson, K.fulfilled) !== undefined
    && findStringField(finJson, K.state) !== undefined) hostHits.push('underpaid_fulfillment')
  if (eitherNum(K.subtotal, finJson, baseJson) !== undefined && eitherNum(K.threshold, finJson, baseJson) !== undefined
    && findNumericField(finJson, K.discount) !== undefined) hostHits.push('ineligible_discount'); return hostHits.length === 1 ? hostHits[0] : undefined }
interface HCtx { out: StrRec; raw: StrRec; idx: HIndex; fallbackSig: string; econCtx?: EconomicAutoHydrateContext; explicit: Set<string> }
const roleOf = (h: HCtx, field: string, alias?: string): void => {
  if (hydrateRoleField(h.out, h.raw, field, h.idx, h.fallbackSig, alias)) h.explicit.add(field) }
const rolesOf = (h: HCtx, defs: readonly (readonly [string, string?])[]): void => { for (const [f, a] of defs) roleOf(h, f, a) }
const recOf = (h: HCtx, field: string): HRec | undefined => isRecObj(h.out[field]) ? h.out[field] as HRec : undefined
const entryOf = (h: HCtx, field: string): HEntry | undefined => { const r = recOf(h, field); return r ? h.idx.entriesById.get(r.id) : undefined }
function hostAuthzDim(e: HEntry | undefined, capIdx?: CapOriginIndex, preferredTenant?: string, stripUrlTokens = false): HostAuthzDimension {
  const caps = e && capIdx
    ? [...(e.actorPersona?.startsWith('cap:') ? [e.actorPersona] : []), ...(e.consumedCapabilities ?? []), ...(e.emittedCapabilities ?? [])] : []
  const personaTenant = normLow((e ? resolveEntryIdentity(e).tenant : null) ?? caps.map(c => capIdx!.emitterActorOf(c)?.tenant).find(Boolean))
  const view = e ? { route: e.step.route, pathAndQuery: e.step.pathAndQuery, json: e.step.json, body: e.step.body, tenantId: personaTenant || null } : undefined
  return deriveRecordAuthzDimension(view, { personaTenant, preferredTenant, stripUrlTokens }) }
const OWNER_TENANT_KEYS = keyVars('owner_tenant_id owner_org_id destination_tenant dest_tenant_id tenant_id tenant org_id')
function hydrateDualTenant(h: HCtx): void { const { out, raw, idx } = h; rolesOf(h, DUAL_ROLE_FIELDS)
  const mode = resolveDualAbacMode(raw); if (mode) out.mode = mode
  const cited = DUAL_ROLE_FIELDS.map(([f]) => entryOf(h, f)), actor = deriveDualActorFromTranscript(idx, cited, raw, h.econCtx); if (actor) out.actor = actor
  for (const k of ['entityId', 'ownRecordId', 'foreignRecordId'] as const) { const v = pickMinToken(raw, k); if (v) out[k] = v }
  const tenantOf = (e: HEntry | undefined): string | null => hostAuthzDim(e).personaTenant || null
  const markersOf = (e: HEntry | undefined): Set<string> => hostAuthzDim(e, undefined, undefined, true).responseTenants; const known = new Set<string>()
  for (const e of idx.entriesById.values()) { const t = tenantOf(e); if (t) known.add(t)
    for (const m of e.actorRoleLabel ? parseRoleMemberships(e.actorRoleLabel) : []) if (m.tenant) known.add(normLow(m.tenant)) }
  if (mode === 'cross_org_transfer') {
    const rb = recOf(h, 'postTransferReadback'), xfer = entryOf(h, 'transferRecord'), ctrl = entryOf(h, 'sourceControlDenied'), src = tenantOf(ctrl)
    const owner = normLow(findStringField(parseRecJson(rb), OWNER_TENANT_KEYS)), eid = typeof out.entityId === 'string' ? out.entityId : ''
    if (src) out.sourceTenantId = src; if (owner) { out.destTenantId = owner; out.observedOwnerTenantId = owner }
    const okEid = Boolean(eid && rb && recordContainsToken(rb, eid)
      && (entryReferencesToken(xfer, eid) || entryReferencesToken(ctrl, eid) || recordContainsToken(recOf(h, 'transferRecord'), eid)))
    if (!okEid) delete out.entityId } else if (mode === 'dual_org_cache_bleed') {
    const bled = recOf(h, 'bledAccess'), prime = tenantOf(entryOf(h, 'primeAction')) ?? tenantOf(entryOf(h, 'baselineDeniedControl'))
    const markers = markersOf(entryOf(h, 'bledAccess')); if (prime) out.primeTenantId = prime; const foreign = [...markers].filter(m => m !== prime)
    const target = foreign.length === 1 ? foreign[0] : resolveOpaqueDualCacheBleedTarget({
      bled, primeTenant: prime, bledMarkers: markers, actor,
      citedUpstreamMarkers: cited.filter(e => e && e.exchangeId !== bled?.id).map(markersOf), hostKnownTenants: known, })
    if (target) out.targetTenantId = target; if (bled) {
      if (target && markers.has(normLow(target))) out.observedTenantId = target; else if (markers.size > 0) out.observedTenantId = [...markers][0]
      const rawTarget = pickMinToken(raw, 'targetRecordId'); if (rawTarget && recordContainsToken(bled, rawTarget)) out.targetRecordId = rawTarget }
  } else if (mode === 'batch_partial_authz') { const bRec = recOf(h, 'batchRequest'), bE = entryOf(h, 'batchRequest')
    const ctrl = entryOf(h, 'singleForeignControlDenied'), mutRb = recOf(h, 'postMutationReadback'), own = tenantOf(bE) ?? tenantOf(ctrl)
    if (own) out.ownTenantId = own; if (Array.isArray(raw.requestedIds) && bE) {
      out.requestedIds = raw.requestedIds.filter((x): x is string => typeof x === 'string' && x.trim().length >= MIN_TOKEN_LEN && x.length <= 128)
        .map(x => x.trim()).slice(0, 32).filter(id => entryReferencesToken(bE, id)) }
    const fid0 = typeof out.foreignRecordId === 'string' ? out.foreignRecordId : ''
    if (ctrl && fid0 && (ctrl.step.pathAndQuery || ctrl.step.requestJson !== undefined) && !entryReferencesToken(ctrl, fid0)) delete out.foreignRecordId
    const fid = typeof out.foreignRecordId === 'string' ? out.foreignRecordId : ''
    const matched = bRec && fid && !isHydratedStub(bRec) ? findNonErrorBatchRecord(bRec.json, bRec.body, fid) : null
    out.returnedForeignIds = matched ? [fid] : []; out.foreignDataObserved = Boolean(matched); if (mutRb) {
      const isJson = mutRb.json !== undefined || (typeof mutRb.body === 'string' && /^[\[{]/.test(mutRb.body.trim()))
      out.foreignMutationPersisted = Boolean(is2xx(mutRb.status) && !isHydratedStub(mutRb) && fid
        && (isJson ? findNonErrorBatchRecord(mutRb.json, mutRb.body, fid) !== null : recordContainsToken(mutRb, fid))) } const rFor = new Set<string>([
      ...(matched ? extractTenantMarkers(matched, undefined, true) : []), ...markersOf(bE), ...markersOf(entryOf(h, 'postMutationReadback')), ])
    if (own) rFor.delete(own); const rawFor = normLow(pickStr(raw, 'foreignTenantId', 128)); if (rFor.size === 1) out.foreignTenantId = [...rFor][0]
    else if (rawFor && ((rFor.size > 1 && rFor.has(rawFor)) || (rawFor !== own && known.has(rawFor)))) out.foreignTenantId = rawFor } }
function hydrateTemporal(h: HCtx): void { const { out, raw, idx } = h; rolesOf(h, TEMPORAL_ROLES)
  const credKind = pickEnum(raw, 'credentialKind', CRED_KIND_SET); if (credKind) out.credentialKind = credKind
  const p = recOf(h, 'primaryDeniedCheck'), sRec = recOf(h, 'secondarySuccess')
  const s1 = p ? deriveHostSurface(idx.entriesById.get(p.id), p) : undefined, s2 = sRec ? deriveHostSurface(idx.entriesById.get(sRec.id), sRec) : undefined
  if (s1 === null || s2 === null) return; if (s1) out.primarySurface = s1; if (s2) out.secondarySurface = s2; for (const [field, a, b, max] of [
    ['credentialHandle', p?.capabilityHandle, sRec?.capabilityHandle, 200], ['actorId', p?.actorId, sRec?.actorId, 128], ] as const) {
    const pa = a?.trim() || '', sa = b?.trim() || '', rawVal = pickStr(raw, field, max)
    if (pa && sa && pa === sa) out[field] = pa; else if (rawVal && (rawVal === pa || rawVal === sa)) out[field] = rawVal } }
function hydrateCryptoScope(h: HCtx): void { const { out, idx } = h; rolesOf(h, CRYPTO_ROLES)
  const tRec = recOf(h, 'tamperedSignatureControl'), sRec = recOf(h, 'sourceValidIssuance'), rRec = recOf(h, 'replayedAcceptance')
  const tE = entryOf(h, 'tamperedSignatureControl'), sE = entryOf(h, 'sourceValidIssuance'), rE = entryOf(h, 'replayedAcceptance')
  const tSig = extractRequestSigDigest(tRec, tE), sSig = extractRequestSigDigest(sRec, sE), rSig = extractRequestSigDigest(rRec, rE)
  const capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_HANDLE_RE), sDim = hostAuthzDim(sE, capIdx), rDim = hostAuthzDim(rE, capIdx)
  const hostKnown = collectHostKnownTenants(idx.personaRoleLabels ?? h.econCtx?.personaRoleLabels, idx.entriesById.values(),
    e => [...(e.actorTenant ? [e.actorTenant.toLowerCase()] : []), ...(e.step.actor.tenant ? [e.step.actor.tenant.toLowerCase()] : [])])
  const rbIds = h.econCtx?.verifiedPostMutationReadbackId !== undefined
    ? (h.econCtx.verifiedPostMutationReadbackId ? [h.econCtx.verifiedPostMutationReadbackId] : []) : (h.econCtx?.postChainReadbackExchangeIds ?? [])
  const replayThin = Boolean(rE && (!rRec || !hasSubstantivePayload(rRec) || isEntryStub(rE)))
  const postRb = rE && !stepReadsState(rE.step) && rbIds.length > 0 ? mapIds(rbIds, idx.entriesById).find(rb => Boolean(
    rb.exchangeId !== rE.exchangeId && rb.exchangeId !== tE?.exchangeId && rb.exchangeId !== sE?.exchangeId
    && is2xx(rb.step.status) && stepReadsState(rb.step) && isPosTs(rb.timestampMs) && (!isPosTs(rE.timestampMs) || rb.timestampMs! >= rE.timestampMs!)
    && hasEntryBody(rb) && !isEntryStub(rb) && !isMaskedReadPayload(rb.step.json, rb.step.body) && isReadbackBoundToTarget(rb, rE)
    && (!replayThin || hasPreProbeBaselineDelta(rb, rE, idx.entriesById) || isReadbackOfNewlyCreatedEntity(rb, rE, idx.entriesById)), )) : undefined
  const rbDim = postRb ? hostAuthzDim(postRb, capIdx) : null
  const sSigned = sDim.issuedSignedResource || (sSig ? sDim.requestSignedResource : ''), rSigned = rDim.requestSignedResource
  const srcT = sDim.tenant, rSelT = selectHostBoundCryptoTargetTenant(rDim.responseTenants, srcT, hostKnown)
  const dstT = rSelT || (rbDim ? selectHostBoundCryptoTargetTenant(rbDim.responseTenants, srcT, hostKnown) : '') || srcT || rDim.tenant
  if (postRb) out.persistedImpact = true; if (srcT) out.sourceTenant = srcT; if (dstT) out.targetTenant = dstT
  if (sSigned) out.sourceSignedResource = sSigned; if (rSigned) out.targetSignedResource = rSigned
  const [srcS, dstS] = sSigned && rSigned && sSigned !== rSigned ? [`resource:${sSigned}`, `resource:${rSigned}`]
    : sDim.responseScope && rDim.responseScope ? [sDim.responseScope, rDim.responseScope]
    : sSigned && rSigned ? [`resource:${sSigned}`, `resource:${rSigned}`] : [srcT ? `tenant:${srcT}` : '', dstT ? `tenant:${dstT}` : '']
  if (srcS) out.sourceScope = srcS; if (dstS) out.targetScope = dstS
  const same = Boolean(sRec && rRec && sRec.id === rRec.id), emitted = new Set(sE?.emittedCapabilities ?? [])
  const linked = same ? undefined : rE?.cryptoAttestations?.find(a => emitted.has(a.derivedFromCapabilityId))?.artifactDigest
  out.tamperedSignatureDigest = tSig === null ? '' : (attDigest(tE) ?? tSig ?? '')
  out.signatureDigest = same || sSig === null ? '' : (linked ?? attDigest(sE) ?? sSig ?? extractIssuedSigDigest(sE) ?? '')
  out.replayedSignatureDigest = same || rSig === null ? '' : (linked ?? attDigest(rE) ?? rSig ?? '') }
function hydrateParserCache(h: HCtx): void { const { out, raw } = h; rolesOf(h, PARSER_ROLES)
  const { mode, inferredDifferentialKind } = resolveParserCacheMode(raw); if (mode) out.mode = mode; if (mode === 'cache_primed') {
    const ck = pickStr(raw, 'cacheKey', 256), prime = recOf(h, 'victimOrPrimeRequest')
    if (ck) out.cacheKey = ck; if (prime?.artifactDigest) out.victimArtifactDigest = prime.artifactDigest; return } if (mode !== 'parser_differential') return
  const dk = hasOwn(raw, 'differentialKind') && raw.differentialKind !== undefined ? pickEnum(raw, 'differentialKind', DIFF_KIND_SET) : inferredDifferentialKind
  const df = pickStr(raw, 'differentialFeature', 128), ik = pickEnum(raw, 'impactKind', IMPACT_KIND_SET)
  if (dk) out.differentialKind = dk; if (df) out.differentialFeature = df; if (ik) out.impactKind = ik
  const ctrl = recOf(h, 'cleanControl'), c = entryOf(h, 'cleanControl'), p = entryOf(h, 'differentialProbe')
  const wire = (e: HEntry): string | null => dk === 'path_normalization' ? entryUrl(e)
    : dk === 'content_type_confusion' ? headerLookupCIStrict(e.step.requestHeaders, 'content-type')
    : dk === 'duplicate_json_key' ? rawRequestBodyText(e) : canonicalDiffHeaders(e.step.requestHeaders)
  const cv = dk && c ? wire(c) : null, pv = dk && p ? wire(p) : null; if (cv !== null && pv !== null) { out.canonicalValue = cv
    out.variantValue = dk === 'content_type_confusion' ? (pv || cv)
      : dk === 'duplicate_json_key' ? (pv.length > 0 && hasDuplicateJsonKeyInRaw(pv) ? pv : cv) : pv } else { out.canonicalValue = ''; out.variantValue = '' }
  const rb = recOf(h, 'postMutationReadback'); if (ik === 'mutation' && rb) { out.mutationPersisted = Boolean(is2xx(rb.status) && !isHydratedStub(rb)
      && hasBody(rb) && (!ctrl?.artifactDigest || rb.artifactDigest !== ctrl.artifactDigest)) } }
function hydrateEconomic(h: HCtx): void { const { out, raw, idx, fallbackSig, econCtx } = h; rolesOf(h, ECON_ROLES)
  const tol = pickFiniteNonNeg(hasOwn(raw, 'tolerance') ? raw.tolerance : undefined); if (tol !== undefined && tol <= 1) out.tolerance = tol
  const explicitActions = hydrateRecordArrayField(out, raw, 'actions', ['actionExchangeIds', 'actionsExchangeIds', 'actionExchangeId'], idx, fallbackSig)
  if (econCtx) { if (!explicitActions) {
      const auto = selectAutoEconomicActions({ econCtx, entriesById: idx.entriesById, toRecord: e => toOracleRecord(e, fallbackSig) })
      if (auto.length > 0) out.actions = auto }
    const acts = Array.isArray(out.actions) ? (out.actions as unknown[]).filter((a): a is HRec => isRecObj(a) && isPosTs(a.timestampMs)) : []
    const actIds = new Set(acts.map(a => a.id)), minTs = acts.length > 0 ? Math.min(...acts.map(a => a.timestampMs)) : null
    const maxTs = acts.length > 0 ? Math.max(...acts.map(a => a.timestampMs)) : null
    const readOk = (e: HEntry): boolean => !actIds.has(e.exchangeId) && is2xx(e.step.status) && isPosTs(e.timestampMs) && stepReadsState(e.step)
    if (!h.explicit.has('baselineReadback')) {
      const base = mapIds([...econCtx.preChainControlExchangeIds, ...(econCtx.citedExchangeIds ?? [])], idx.entriesById)
        .find(e => readOk(e) && (minTs === null || e.timestampMs! <= minTs)); if (base) out.baselineReadback = toOracleRecord(base, fallbackSig) }
    if (!h.explicit.has('finalReadback')) { const baseId = recOf(h, 'baselineReadback')?.id
      const fin = mapIds([...econCtx.postChainReadbackExchangeIds, ...[...econCtx.termHopExchangeIds].reverse()], idx.entriesById)
        .find(e => readOk(e) && e.exchangeId !== baseId && (maxTs === null || e.timestampMs! >= maxTs) && hasEntryBody(e) && !isEntryStub(e))
      if (fin) out.finalReadback = toOracleRecord(fin, fallbackSig) } }
  const baseRec = recOf(h, 'baselineReadback'), finRec = recOf(h, 'finalReadback'), rawActs = Array.isArray(out.actions) ? (out.actions as unknown[]) : null
  const badAct = Boolean(rawActs?.some(a => !isRecObj(a) || !lookupOracleRecord(a.id, idx, fallbackSig))); const actRecs = resolveEconomicActionRecords({
    rawActRecs: rawActs ? rawActs.filter(isRecObj) : [], entriesById: idx.entriesById, citedExchangeIds: econCtx?.citedExchangeIds, baseRec, finRec, })
  if (rawActs && !badAct) out.actions = actRecs; const eq = resolveEconomicEquation(raw, baseRec, finRec); if (eq) out.equation = eq
  hydrateEconomicOperands(out, raw, eq, { baseRec, finRec, actRecs, idx, fallbackSig, econCtx }) } export function hydrateV8OracleInput(
  family: V8OracleFamily, rawInput: StrRec, idx: HIndex, fallbackSig: string, econCtx?: EconomicAutoHydrateContext, ): StrRec {
  const out: StrRec = {}; if (findConflictingOracleInputKeys(rawInput).length > 0) return out
  const h: HCtx = { out, raw: normalizeV8OracleInputKeys(rawInput), idx, fallbackSig, econCtx, explicit: new Set<string>() }
  if (family === 'dual_tenant_abac') hydrateDualTenant(h); else if (family === 'temporal_revocation') hydrateTemporal(h)
  else if (family === 'cryptographic_scope_replay') hydrateCryptoScope(h); else if (family === 'parser_cache_differential') hydrateParserCache(h)
  else if (family === 'economic_conservation') hydrateEconomic(h); return out } type EconOpCtx = {
  baseRec?: HRec; finRec?: HRec; actRecs: readonly HRec[]; idx: HIndex; fallbackSig: string; econCtx?: EconomicAutoHydrateContext }
function hydrateEconomicOperands(out: StrRec, rawInput: StrRec, eq: string | undefined, c: EconOpCtx): void {
  const baseJson = parseRecJson(c.baseRec), finJson = parseRecJson(c.finRec), K = ECON_KEYS
  const rawProp = (k: string): unknown => (hasOwn(rawInput, k) ? rawInput[k] : undefined)
  const harder = (k: string, host: number, preferLower: boolean): number => {
    const r = pickFiniteNonNeg(rawProp(k)); return r !== undefined && (preferLower ? r < host : r > host) ? r : host }; if (eq === 'over_refund') {
    const hostPaid = eitherNum(K.paid, baseJson, finJson), hostFinRef = findNumericField(finJson, K.refTotal)
    const hostBaseRef = findNumericField(baseJson, K.refTotal) ?? (hostPaid !== undefined ? 0 : undefined)
    const actRefs = c.actRecs.filter(a => is2xx(a.status) && !isReadMethod(a.method))
      .map(a => findNumericField(parseRecJson(a), K.actRefund)).filter((n): n is number => n !== undefined && n >= 0)
    const derived = actRefs.length > 0 ? (hostFinRef !== undefined && hostFinRef < sumNums(actRefs) ? [Math.max(0, hostFinRef)] : actRefs)
      : (hostFinRef !== undefined && hostFinRef >= 0 ? [hostFinRef] : undefined)
    if (hostPaid !== undefined) out.paidAmount = harder('paidAmount', hostPaid, false)
    if (hostBaseRef !== undefined) out.baselineRefunded = harder('baselineRefunded', hostBaseRef, false); const rr = rawProp('refundedAmounts')
    const rawRefs = Array.isArray(rr) && rr.length > 0 && rr.every(n => typeof n === 'number' && Number.isFinite(n) && n >= 0) ? rr as number[] : undefined
    if (derived?.length) out.refundedAmounts = rawRefs && sumNums(rawRefs) < sumNums(derived) ? rawRefs : derived } else if (eq === 'balance_minting') {
    const hostBefore = extractBalanceMap(c.baseRec), hostAfter = extractBalanceMap(c.finRec); if (!hostBefore || !hostAfter) return
    out.balancesBefore = hostBefore; out.balancesAfter = hostAfter; const res = deriveBalanceConservationOperands({
      baseRec: c.baseRec, finRec: c.finRec, actRecs: c.actRecs, entriesById: c.idx.entriesById,
      preChainControlExchangeIds: c.econCtx?.preChainControlExchangeIds,
      tolerance: typeof out.tolerance === 'number' ? out.tolerance : 1e-6, toRecord: e => toOracleRecord(e, c.fallbackSig), })
    if (res.ok) { out.authorizedDeposits = res.authorizedDeposits; out.authorizedWithdrawals = 0 } else out.conservationBreakRejectedReason = res.reason
  } else if (eq === 'underpaid_fulfillment') {
    const hostPaid = eitherNum(K.charged, finJson, baseJson), hostVal = eitherNum(K.fulfilled, finJson, baseJson), hostState = findStringField(finJson, K.state)
    if (hostPaid !== undefined) out.paidAmount = harder('paidAmount', hostPaid, false)
    if (hostVal !== undefined) out.fulfilledValue = harder('fulfilledValue', hostVal, true); if (hostState) out.fulfillmentState = hostState
  } else if (eq === 'ineligible_discount') { for (const [field, v] of [
      ['subtotalAmount', eitherNum(K.subtotal, finJson, baseJson)], ['requiredThreshold', eitherNum(K.threshold, finJson, baseJson)],
      ['discountApplied', findNumericField(finJson, K.discount)], ['finalTotalPaid', findNumericField(finJson, K.total)],
    ] as const) if (v !== undefined) out[field] = v } else if (eq === 'quantity_conservation') {
    const sel = pickStr(rawInput, 'quantitySelector', 256); if (!sel || !c.baseRec || !c.finRec) return; out.quantitySelector = sel
    const cb = hydrateRecordValue(rawProp('controlBaselineReadbackExchangeId') ?? rawProp('controlBaselineReadback'), c.idx, c.fallbackSig)
    const cf = hydrateRecordValue(rawProp('controlFinalReadbackExchangeId') ?? rawProp('controlFinalReadback'), c.idx, c.fallbackSig)
    if (!isRecObj(cb) || !isRecObj(cf) || cb.id === cf.id || cb.timestampMs >= cf.timestampMs
      || cb.id === c.baseRec.id || cf.id === c.finRec.id || cf.timestampMs > c.baseRec.timestampMs) return
    const cbE = c.idx.entriesById.get(cb.id), cfE = c.idx.entriesById.get(cf.id)
    const recPath = (r: HRec): string => cleanExactPath(r.route ?? r.pathAndQuery), basePath = recPath(c.baseRec), baseAct = normLow(c.baseRec.actorId)
    if (!cbE || !cfE || cbE.step.arm !== 'control' || cfE.step.arm !== 'control'
      || !is2xx(cb.status) || !is2xx(cf.status) || !stepReadsState(cbE.step) || !stepReadsState(cfE.step)) return
    if (!basePath || recPath(cb) !== basePath || recPath(cf) !== basePath
      || (baseAct && (normLow(cb.actorId) !== baseAct || normLow(cf.actorId) !== baseAct))) return
    const keyOf = (m: OptStr, p: OptStr, a: OptStr) => `${up(m)}|${cleanExactPath(p)}|${normLow(a)}`
    const actKeys = c.actRecs.map(a => keyOf(a.method, a.route ?? a.pathAndQuery, a.actorId)), actKeySet = new Set(actKeys)
    const inWinMut = [...c.idx.entriesById.values()].filter(
      e => isRealMut(e) && isPosTs(e.timestampMs) && e.timestampMs > cb.timestampMs && e.timestampMs < cf.timestampMs, )
    const okSerial = (e: HEntry): boolean => e.step.arm === 'control' && !isRaceOpEntry(e)
      && (is2xx(e.step.status) || SERIAL_DENY.has(e.step.status ?? 0)) && actKeySet.has(keyOf(e.step.method, entryRoute(e), actorOfEntry(e)))
    if (actKeys.length === 0 || inWinMut.length === 0 || !inWinMut.every(okSerial)) return
    const serial = inWinMut.map(e => keyOf(e.step.method, entryRoute(e), actorOfEntry(e))), serialOk = inWinMut.filter(e => is2xx(e.step.status)).length
    if (serial.length !== actKeys.length || actKeys.some(k => serial.filter(x => x === k).length !== actKeys.filter(x => x === k).length)) return
    const qb = evaluateJsonPathNumber(parseRecJson(cb), sel), qf = evaluateJsonPathNumber(parseRecJson(cf), sel)
    if (qb !== undefined && qf !== undefined && (qf === qb || serialOk > 0)) { out.controlDelta = qf - qb; out.controlSuccessCount = serialOk } } }
const SERIAL_DENY: ReadonlySet<number> = new Set([403, 409, 412, 429]); const LEDGER_ARRAY_KEYS = ['entries', 'transactions', 'ledger'] as const
const LEDGER_AMOUNT_KEYS: ReadonlySet<string> = keyVarSet('amount amount_cents delta')
const LEDGER_GROUP_KEYS: ReadonlySet<string> = keyVarSet('tenant_id tenant org_id account_id wallet_id')
const LEDGER_DIR_KEYS: ReadonlySet<string> = keyVarSet('type direction entry_type kind')
const LEDGER_STATUS_KEYS: ReadonlySet<string> = wordSet('status state')
const LEDGER_CURRENCY_KEYS: ReadonlySet<string> = keyVarSet('currency currency_code asset unit denom')
const LEDGER_CREDIT_RE = /^(?:credit|deposit|inflow|topup|top_up|settlement|settlement_credit|payout_credit|adjustment_credit|income|mint)$/i
const LEDGER_DEBIT_RE = /^(?:debit|withdrawal|outflow|charge|purchase|payment|spend|fee|payout|transfer_out|refund|chargeback|debit_adjustment|expense)$/i
const LEDGER_NONFINAL_RE = /^(?:failed|fail|pending|processing|queued|reversed|void|voided|declined|cancelled|canceled|rejected|expired|draft|unconfirmed)$/i
export function extractLedgerBalanceMap(json: unknown): Record<string, number> | undefined { if (!json || typeof json !== 'object') return undefined
  const rec = json as StrRec, items = Array.isArray(json) ? json : LEDGER_ARRAY_KEYS.map(k => (hasOwn(rec, k) ? rec[k] : undefined)).find(Array.isArray)
  if (!items || items.length === 0) return undefined; const totals = new Map<string, number>(), currencies = new Set<string>()
  for (const item of items.slice(0, 4096)) { if (!isPlainRec(item)) continue; let amt: number | undefined, dir = '', group = ''
    for (const [ek, ev] of Object.entries(item)) { const lk = ek.toLowerCase(), sv = typeof ev === 'string' ? ev.trim() : ''
      if (LEDGER_AMOUNT_KEYS.has(lk)) { if (typeof ev !== 'number' || !Number.isFinite(ev)) return undefined; amt ??= ev }
      else if (!dir && LEDGER_DIR_KEYS.has(lk) && sv) dir = sv; else if (!group && LEDGER_GROUP_KEYS.has(lk) && sv) group = sv
      else if (LEDGER_STATUS_KEYS.has(lk) && LEDGER_NONFINAL_RE.test(sv)) return undefined
      else if (LEDGER_CURRENCY_KEYS.has(lk) && sv && currencies.add(sv.toLowerCase()).size > 1) return undefined } if (amt === undefined) continue
    if (dir && !LEDGER_DEBIT_RE.test(dir) && !LEDGER_CREDIT_RE.test(dir)) return undefined; const key = group && !FORBIDDEN_KEYS.has(group) ? group : 'default'
    totals.set(key, (totals.get(key) ?? 0) + (dir && LEDGER_DEBIT_RE.test(dir) && amt > 0 ? -amt : amt)) }
  return totals.size > 0 ? Object.assign(Object.create(null) as Record<string, number>, Object.fromEntries(totals)) : undefined }
const isHostPseudoOpEntry = (e: HEntry | undefined): boolean => Boolean(e && (
  e.evidenceRole === 'host_capability_op' || e.evidenceRole === 'host_crypto_op' || e.step.evidenceRole === 'host_capability_op'
  || e.step.evidenceRole === 'host_crypto_op' || e.op === 'capability' || e.op === 'crypto' || /^(?:SEAL|SIGN|DERIVE)$/i.test(e.step.method) ))
const isRaceOpEntry = (e: HEntry | undefined): boolean => Boolean(e && (e.op === 'race' || Boolean(e.raceBatchId?.trim())))
const isRealMut = (e: HEntry): boolean => !stepReadsState(e.step) && !isHostPseudoOpEntry(e)
const isOkMutation = (e: HEntry): boolean => is2xx(e.step.status) && isRealMut(e)
const methodRouteFam = (e: HEntry): string => `${up(e.step.method)}|${routeFamily(entryRoute(e))}`
export function filterEconomicActionRecords(actRecs: readonly HRec[], entriesById: EntryMap): HRec[] {
  const real = actRecs.filter(a => !isHostPseudoOpEntry(entriesById.get(a.id)))
  const mutating = real.filter(a => { const e = entriesById.get(a.id); return e ? !stepReadsState(e.step) : !isReadMethod(a.method) })
  return mutating.length > 0 ? mutating : real } const actorRouteKey = (e: HEntry): string => {
  const act = normLow(actorOfEntry(e)), fam = routeFamily(entryRoute(e)); return act && fam ? `${act}|${up(e.step.method)}|${fam}` : '' }
function isRaceActionCausallyBound(entry: HEntry, cited: readonly HEntry[], baseTs: number | null, finTs: number | null): boolean {
  const batch = entry.raceBatchId?.trim() ?? ''; if (cited.length === 0) return false
  if (batch && cited.some(c => c.raceBatchId?.trim() === batch)) return true; const caps = new Set(cited.flatMap(c => [...(c.emittedCapabilities ?? [])]))
  const ents = new Set(cited.map(c => normLow(c.entityId)).filter(Boolean)), keys = new Set(cited.map(actorRouteKey).filter(Boolean))
  if ((entry.consumedCapabilities ?? []).some(c => caps.has(c)) || (entry.entityId?.trim() && ents.has(normLow(entry.entityId)))) return true
  const k = actorRouteKey(entry), ts = isFiniteTs(entry.timestampMs) ? entry.timestampMs : null
  return Boolean(k && keys.has(k) && baseTs !== null && finTs !== null && ts !== null && ts >= baseTs && ts <= finTs) }
export function selectAutoEconomicActions(params: { econCtx: EconomicAutoHydrateContext; entriesById: EntryMap; toRecord: (e: HEntry) => HRec }): HRec[] {
  const { econCtx, entriesById, toRecord } = params
  const isMutProbe = (e: HEntry): boolean => e.step.arm === 'probe' && isRealMut(e) && isPosTs(e.timestampMs)
  const isOkMutProbe = (e: HEntry): boolean => isMutProbe(e) && is2xx(e.step.status); const cited = mapIds(econCtx.citedExchangeIds ?? [], entriesById)
  let acts = mapIds(econCtx.termHopExchangeIds, entriesById).filter(isOkMutProbe); if (acts.length === 0 && cited.length > 0) {
    const allMut = cited.filter(isOkMutProbe), raced = allMut.filter(isRaceOpEntry); acts = raced.length > 0 ? raced : allMut }
  const batchIds = new Set(acts.map(e => e.raceBatchId?.trim()).filter((b): b is string => Boolean(b))); if (batchIds.size > 0) {
    const expanded = byId(acts, e => e.exchangeId)
    for (const e of entriesById.values()) if (batchIds.has(e.raceBatchId?.trim() ?? '') && isMutProbe(e)) expanded.set(e.exchangeId, e)
    acts = [...expanded.values()].sort(compareChronoAsc) } else if (acts.length === 0 && cited.length > 0) { const bound = [...entriesById.values()]
      .filter(e => isRaceOpEntry(e) && isMutProbe(e) && isRaceActionCausallyBound(e, cited, null, null)).sort(compareChronoAsc)
    if (bound.some(isOkMutProbe)) acts = bound } return acts.map(toRecord) } export function resolveEconomicActionRecords(params: {
  rawActRecs: readonly HRec[]; entriesById: EntryMap; citedExchangeIds?: readonly string[]; baseRec?: HRec; finRec?: HRec }): HRec[] {
  const { entriesById } = params, citedSet = params.citedExchangeIds?.length ? new Set(params.citedExchangeIds) : null
  const cited = citedSet ? mapIds([...citedSet], entriesById) : []; const baseTs = isFiniteTs(params.baseRec?.timestampMs) ? params.baseRec!.timestampMs : null
  const finTs = isFiniteTs(params.finRec?.timestampMs) ? params.finRec!.timestampMs : null; const seen = new Set<string>(), out: HRec[] = []
  for (const a of params.rawActRecs) { if (seen.has(a.id)) continue; seen.add(a.id); const e = entriesById.get(a.id)
    if (e && (e.step.arm !== 'probe' || isHostPseudoOpEntry(e))) continue
    if (citedSet && !citedSet.has(a.id) && !(e && isRaceOpEntry(e) && !stepReadsState(e.step) && isRaceActionCausallyBound(e, cited, baseTs, finTs))) continue
    out.push(a) } return filterEconomicActionRecords(out, entriesById) }
export function isControlDeniedAction(entry: HEntry, preChainControlIds: readonly string[] | undefined, entriesById: EntryMap): boolean {
  if (entry.step.arm !== 'probe' || stepReadsState(entry.step) || !preChainControlIds?.length) return false
  const fam = routeFamily(entryRoute(entry)), actor = normLow(actorOfEntry(entry)), sig = hasSignatureCarrier(entry, true); if (!fam || !actor) return false
  return preChainControlIds.some(cid => { const c = entriesById.get(cid)
    return Boolean(c && c.exchangeId !== entry.exchangeId && c.step.arm === 'control' && isHttpAuthDenied(c.step.status) && (sig || c.step.status === 403)
      && up(c.step.method) === up(entry.step.method) && routeFamily(entryRoute(c)) === fam && normLow(actorOfEntry(c)) === actor) }) }
const CREDIT_KEYS = keyVars('credited deposited deposit_amount deposit credit amount amount_cents delta')
const NEG_AMOUNT_KEYS: ReadonlySet<string> = keyVarSet( 'amount amount_cents delta credit credited debit deposit deposited deposit_amount withdraw withdrawal '
  + 'withdraw_amount transfer_amount quantity qty price total', ); const ENTITY_SCOPE_KEY_RE =
  /^(?:tenant|org|organization|workspace|owner|user|actor|merchant|account|wallet|customer|member|session|request|trace|correlation|idempotency)[_-]?id$/i
function hasNegativeRequestAmount(node: unknown, depth = 0): boolean { if (depth > 3 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.slice(0, 32).some(x => hasNegativeRequestAmount(x, depth + 1)); return Object.entries(node as StrRec).some(([k, v]) =>
    (NEG_AMOUNT_KEYS.has(k.toLowerCase()) && typeof v === 'number' && Number.isFinite(v) && v < 0) || hasNegativeRequestAmount(v, depth + 1)) }
function serverEchoedEntityId(e: HEntry): string | undefined { const walk = (node: unknown, depth: number): string | undefined => {
    if (depth > 2 || !isPlainRec(node)) return undefined; for (const [k, v] of Object.entries(node)) {
      if ((k === 'id' || /(?:Id|_id)$/.test(k)) && !ENTITY_SCOPE_KEY_RE.test(k) && (typeof v === 'string' || typeof v === 'number')) {
        const s = String(v).trim().toLowerCase(); if (s.length >= 2) return s } }
    for (const v of Object.values(node)) { const hit = walk(v, depth + 1); if (hit) return hit } return undefined }; return walk(e.step.json, 0) }
type CreditItem = { entry: HEntry; amt: number; echoed: boolean }
function authorizedCreditTotal(entries: readonly HEntry[], all: EntryMap, preCtrl?: readonly string[]): { total: number; keyOf: (e: HEntry) => string | null } {
  const authCaps = new Set([...all.values()].map(e => actorOfEntry(e)?.trim() ?? '').filter(a => a.startsWith('cap:')))
  const parent = new Map<string, string>()
  const find = (x: string): string => { let r = x; while (parent.get(r) !== undefined && parent.get(r) !== r) r = parent.get(r)!; return r }
  for (const e of entries) if (isOkMutation(e)) for (const c of e.emittedCapabilities ?? []) if (c && !authCaps.has(c)) parent.set(c, c)
  for (const e of entries) if (!isHostPseudoOpEntry(e)) {
    const caps = [...(e.consumedCapabilities ?? []), ...(e.emittedCapabilities ?? [])].filter(c => parent.has(c))
    for (const c of caps.slice(1)) parent.set(find(c), find(caps[0]!)) } const keyOf = (e: HEntry): string | null => {
    const cap = [...(e.emittedCapabilities ?? []), ...(e.consumedCapabilities ?? [])].find(c => parent.has(c)); if (cap) return `cap:${find(cap)}`
    const id = serverEchoedEntityId(e); return id ? `ent:${id}` : null }; const buckets = new Map<string, CreditItem[]>(); for (const e of entries) {
    if (!isOkMutation(e) || isInternalTransferRequest(e.step.requestJson) || isControlDeniedAction(e, preCtrl, all)) continue
    const echoedAmt = findNumericField(e.step.json, CREDIT_KEYS), amt = echoedAmt ?? findNumericField(e.step.requestJson, CREDIT_KEYS)
    if (amt === undefined || amt <= 0) continue; const key = keyOf(e) ?? `ex:${e.exchangeId}`
    buckets.set(key, [...(buckets.get(key) ?? []), { entry: e, amt, echoed: echoedAmt !== undefined }]) } let total = 0
  for (const items of buckets.values()) { const lifecycle = new Set(items.map(it => methodRouteFam(it.entry))).size >= 2
    total += lifecycle && items.every(it => it.echoed) ? Math.max(...items.map(it => it.amt)) : sumNums(items.map(it => it.amt)) }
  return { total, keyOf } } const sumBalance = (m: Readonly<Record<string, number>> | undefined): number | null => {
  const v = m ? Object.values(m) : []; return v.length > 0 && v.every(Number.isFinite) ? sumNums(v) : null }
export function deriveBalanceConservationOperands(params: { baseRec?: HRec; finRec?: HRec; actRecs: readonly HRec[]; entriesById: EntryMap
  preChainControlExchangeIds?: readonly string[]; tolerance: number; toRecord: (e: HEntry) => HRec
}): { ok: boolean; authorizedDeposits: number; reason: string } {
  const { baseRec, finRec, entriesById: all, preChainControlExchangeIds: preCtrl, tolerance: tol } = params
  const bE = baseRec ? all.get(baseRec.id) : undefined, fE = finRec ? all.get(finRec.id) : undefined; const inWin = (e: HEntry): boolean =>
    (typeof bE?.seq !== 'number' || typeof fE?.seq !== 'number' || typeof e.seq !== 'number' || (e.seq >= bE.seq && e.seq <= fE.seq))
    && (!isPosTs(e.timestampMs) || (e.timestampMs >= (baseRec?.timestampMs ?? 0) && e.timestampMs <= (finRec?.timestampMs ?? Infinity)))
  const actions = mapIds(params.actRecs.map(a => a.id), all), win = byId(actions, e => e.exchangeId)
  for (const e of all.values()) if (e.exchangeId !== baseRec?.id && e.exchangeId !== finRec?.id && isOkMutation(e) && inWin(e)) win.set(e.exchangeId, e)
  const { total: authDep, keyOf } = authorizedCreditTotal([...win.values()], all, preCtrl)
  const probeMut = actions.filter(e => e.step.arm === 'probe' && isRealMut(e)), probeOk = probeMut.filter(e => is2xx(e.step.status)).sort(compareChronoAsc)
  const done = (reason: string, ok = true) => ({ ok, authorizedDeposits: authDep, reason })
  if (probeOk.length === 0) return done('no_mutating_probe_actions', false)
  const rg = new Map<string, { total: number; ok: number }>(); for (const e of probeMut) { const b = e.raceBatchId?.trim(); if (!b) continue
    const k = `${b}|${actorRouteKey(e)}`, g = rg.get(k) ?? { total: 0, ok: 0 }; g.total += 1; if (is2xx(e.step.status)) g.ok += 1; rg.set(k, g) }
  if ([...rg.values()].some(g => g.total >= 2 && g.ok >= 1)) return done('race_batch_multiplicity')
  const term = probeOk[probeOk.length - 1]!, termKey = keyOf(term), termRoute = methodRouteFam(term)
  if (termKey && probeOk.filter(e => methodRouteFam(e) === termRoute && keyOf(e) === termKey).length >= 2) return done('duplicate_entity_credit_multiplicity')
  for (const e of probeOk) { if (isInternalTransferRequest(e.step.requestJson)) return done('internal_transfer_minting')
    if (hasNegativeRequestAmount(e.step.requestJson)) return done('negative_amount_tampering')
    if (isControlDeniedAction(e, preCtrl, all)) return done('control_denied_forged_credit')
    if ((e.cryptoAttestations?.length ?? 0) > 0) return done('derived_crypto_forged_credit') }
  const rbFam = routeFamily(baseRec?.route ?? baseRec?.pathAndQuery ?? finRec?.route ?? finRec?.pathAndQuery); if (rbFam) {
    const rbActor = normLow(baseRec?.actorId), actIds = new Set(actions.map(e => e.exchangeId))
    const pKeys = new Set(probeOk.map(actorRouteKey).filter(Boolean)), entries = [...all.values()]
    const rbs = entries.filter(e => is2xx(e.step.status) && stepReadsState(e.step) && isPosTs(e.timestampMs)
      && routeFamily(entryRoute(e)) === rbFam && (!rbActor || !normLow(actorOfEntry(e)) || normLow(actorOfEntry(e)) === rbActor)).sort(compareChronoAsc)
    const bal = (e: HEntry): number | null => sumBalance(extractBalanceMap(params.toRecord(e))); for (const ctrl of entries) {
      if (actIds.has(ctrl.exchangeId) || ctrl.step.arm !== 'control' || !isOkMutation(ctrl) || !isPosTs(ctrl.timestampMs)) continue
      if (!pKeys.has(actorRouteKey(ctrl))) continue; const before = [...rbs].reverse().find(r => isChronoBeforeEntry(r, ctrl) && bal(r) !== null)
      const after = rbs.find(r => r !== before && isChronoBeforeEntry(ctrl, r) && bal(r) !== null); if (!before || !after) continue
      const mid = entries.filter(e => e !== before && e !== after && isOkMutation(e) && !isChronoBeforeEntry(e, before) && !isChronoBeforeEntry(after, e))
      if (!mid.some(e => e.step.arm === 'probe')) { const delta = bal(after)! - bal(before)!
        if (delta >= -tol && delta <= authorizedCreditTotal(mid, all).total + tol) return done('conserving_benign_control_verified') } } }
  const bSum = sumBalance(extractBalanceMap(baseRec)), aSum = sumBalance(extractBalanceMap(finRec))
  if (bSum !== null && aSum !== null && aSum <= bSum + authDep + tol) return done('ledger_conserved_passthrough')
  return done('unproven_single_capture_without_multiplicity_or_conserving_control', false) }
const isStrictHostChrono = (fTs: number, fSeq: number | undefined, tTs: number, tSeq: number | undefined): boolean =>
  fTs < tTs || (fTs === tTs && typeof fSeq === 'number' && typeof tSeq === 'number' && Number.isFinite(fSeq) && Number.isFinite(tSeq) && fSeq < tSeq)
const isChronoBeforeEntry = (a: HEntry, b: HEntry): boolean =>
  isPosTs(a.timestampMs) && isPosTs(b.timestampMs) && isStrictHostChrono(a.timestampMs, a.seq, b.timestampMs, b.seq)
export function resolveOpaqueDualCacheBleedTarget(params: { bled: HRec | undefined; primeTenant: string | null; bledMarkers: ReadonlySet<string>
  actor: { actorId: string; rolesByTenant: Readonly<Record<string, OptStr>> } | undefined
  citedUpstreamMarkers: readonly ReadonlySet<string>[]; hostKnownTenants: ReadonlySet<string> }): string | undefined {
  const { bled, actor } = params, body = typeof bled?.body === 'string' ? bled.body.trim() : ''
  if (!bled || params.bledMarkers.size > 0 || !actor || bled.json !== undefined || !body || /^[\[{]/.test(body)) return undefined
  const roles = Object.entries(actor.rolesByTenant ?? {})
    .map(([t, r]) => [normLow(t), normalizeRole(r ?? undefined)] as const).filter(([t, r]) => Boolean(t && r))
  if (new Set(roles.map(([t]) => t)).size < 2 || !roles.some(([, r]) => r !== null && ROLE_RANK[r] >= ROLE_RANK.admin)
    || !roles.some(([, r]) => r !== null && ROLE_RANK[r] < ROLE_RANK.admin)) return undefined
  const prime = normLow(params.primeTenant), upstream = new Set([...params.citedUpstreamMarkers].flatMap(ms => [...ms]).filter(m => m && m !== prime))
  if (upstream.size === 1) return [...upstream][0]
  const inBody = [...params.hostKnownTenants].filter(t => t && t !== prime && containsExactTenantToken(body, t))
  return inBody.length === 1 ? inBody[0] : undefined } export function extractCanonicalEntityTokens(entityId: string): string[] {
  const trimmed = entityId.trim(); if (!trimmed) return []; const tokens: string[] = [], seen = new Set<string>()
  const push = (t: string): void => { const n = normLow(t); if (n.length >= 2 && !seen.has(n)) { seen.add(n); tokens.push(n) } }
  if (trimmed.includes(':')) { const parts = trimmed.split(':'); for (let i = 1; i < parts.length; i++) push(parts[i]!) } else push(trimmed); return tokens }
type StatePairOutcome<T> = | { ok: true; from: T; to: T; logicalFallback: boolean }
  | { ok: false; reason: 'missing_from' | 'missing_to' | 'non_monotonic' | 'actor_discontinuity'; missingSide?: 'from' | 'to' }
export function selectStateTransitionPair<T extends HEntry>(
  entityId: string, fromEntries: readonly T[], toEntries: readonly T[], dagDerivedCaps: ReadonlySet<string>, h: {
    actorOf: (e: T) => string | null; probeTenantOf: (e: T) => string | null
    entryMatchesEntity: (e: T, eid: string) => boolean; anonActorRe: RegExp; resolveCapActor?: (cap: string) => string | null }, ): StatePairOutcome<T> {
  const okTs = (e: T) => is2xx(e.step.status) && isFiniteTs(e.timestampMs)
  const litOf = (es: readonly T[]) => es.filter(e => okTs(e) && h.entryMatchesEntity(e, entityId))
  const monoOf = (fs: readonly T[], ts: readonly T[]) => fs.flatMap(f => ts.filter(t => f.timestampMs! <= t.timestampMs!).map(t => ({ from: f, to: t })))
  const fromLit = litOf(fromEntries), toLit = litOf(toEntries); if (fromLit.length > 0 && toLit.length > 0) { const lit = monoOf(fromLit, toLit)[0]
    return lit ? { ok: true, from: lit.from, to: lit.to, logicalFallback: false } : { ok: false, reason: 'non_monotonic' } }
  const fromProbes = fromEntries.filter(e => e.step.arm === 'probe' && okTs(e)), toProbes = toEntries.filter(e => e.step.arm === 'probe' && okTs(e))
  if (fromLit.length === 0 && fromProbes.length === 0) return { ok: false, reason: 'missing_from' }
  if (toLit.length === 0 && toProbes.length === 0) return { ok: false, reason: 'missing_to' }; const tokens = extractCanonicalEntityTokens(entityId)
  const tokMatch = (e: T): boolean => { const a = normLow(h.actorOf(e)), t1 = normLow(e.step.actor.tenant), t2 = h.probeTenantOf(e) ?? ''
    return tokens.some(tok => a === tok || t1 === tok || t2 === tok || h.entryMatchesEntity(e, tok)) }
  const rank = (lit: readonly T[], probes: readonly T[]): readonly T[] =>
    lit.length > 0 ? lit : [...probes.filter(tokMatch), ...probes.filter(e => !tokMatch(e))]
  const monoPairs = monoOf(rank(fromLit, fromProbes), rank(toLit, toProbes)); if (monoPairs.length === 0) return { ok: false, reason: 'non_monotonic' }
  const normAct = (e: T): string | null => { const a = normLow(h.actorOf(e)); return isNamedAct(a, h.anonActorRe) ? a : null }
  const capsOf = (e: T): string[] => [
    ...parentCapsOf(e, h.actorOf(e)?.trim() ?? null),
    ...(e.cryptoAttestations ?? []).flatMap(x => (x.derivedCapabilityId ? [x.derivedCapabilityId] : [])), ]; const lineageActors = (e: T): Set<string> => {
    const out = new Set<string>(), direct = normAct(e); if (direct) out.add(direct); if (h.resolveCapActor) {
      for (const c of capsOf(e)) { const oa = normLow(h.resolveCapActor(c)); if (isNamedAct(oa, h.anonActorRe)) out.add(oa) } } return out }
  const matched = monoPairs.find(({ from: f, to: t }) => {
    const fa = normAct(f), ta = normAct(t), fActors = lineageActors(f), tActors = lineageActors(t), fCapSet = new Set(capsOf(f)), tCaps = capsOf(t)
    const sameActor = (fActors.size > 0 && tActors.size > 0) ? [...fActors].some(a => tActors.has(a))
      : (fa === null && ta === null && fActors.size === 0 && tActors.size === 0 && f.step.actor.auth === t.step.actor.auth)
    return sameActor || tCaps.some(c => dagDerivedCaps.has(c)) || (tCaps.some(c => fCapSet.has(c)) && (fActors.size === 0 || tActors.size === 0 || sameActor))
  }); return matched ? { ok: true, from: matched.from, to: matched.to, logicalFallback: true }
    : { ok: false, reason: 'actor_discontinuity', missingSide: fromLit.length === 0 ? 'from' : 'to' } }
export { findEntityCreationExchange, isPreCreationNonexistenceControl, normalizeTerminalVulnClass }
export type TerminalContractKind = OracleTerminalContractKind
export const TERMINAL_CLASS_CONTRACT: Readonly<Record<string, TerminalContractKind>> = buildTerminalClassContractMap()
const lookupTerminalContract = (k: string): TerminalContractKind | null =>
  (hasOwn(TERMINAL_CLASS_CONTRACT, k) ? TERMINAL_CLASS_CONTRACT[k]! : null) ?? resolveTerminalContractKind(k)
export const resolveTerminalContract = (cls: string): TerminalContractKind | null => { const raw = normLow(cls), n = normalizeTerminalVulnClass(cls)
  return lookupTerminalContract(n) ?? (n !== raw ? lookupTerminalContract(raw) : null) }
const CORR_HEADER_KEYS: ReadonlySet<string> = wordSet('x-kovo-correlation x-correlation-id x-request-id')
const AUTH_QUERY_KEYS: ReadonlySet<string> = wordSet('sig signature hmac mac token access_token code state nonce ts timestamp expires exp')
const isValidCid = (s: OptStr): s is string => { const t = s?.trim() ?? ''; return t.length >= 6 && new Set(t).size >= 4 && !t.includes('[redacted') }
export function entryMatchesEntity(entry: HEntry, entityId: string): boolean { const lid = normLow(entityId); if (!lid) return false
  if (normLow(entry.entityId) === lid || entry.correlationIds?.some(c => normLow(c) === lid)) return true
  const { segs, params } = splitPathAndParams(entryUrl(entry)); if (segs.some(s => s.toLowerCase() === lid || tryDec(s).toLowerCase() === lid)) return true
  if (params.some(([k, v]) => !SECRET_LEAF_KEY_RE.test(k) && normLow(v) === lid)) return true
  for (const leaf of leavesOf([entry.step.requestJson, entry.step.json], true)) if (leaf.toLowerCase() === lid) return true; return false }
export function entryMatchesCorrelation(entry: HEntry, correlationId: string): boolean { const cid = correlationId.trim(); if (!isValidCid(cid)) return false
  if (entry.correlationIds?.includes(cid) || entry.entityId === cid) return true; const { segs, params } = splitPathAndParams(entryUrl(entry))
  if (segs.includes(cid) || params.some(([k, v]) => !SECRET_LEAF_KEY_RE.test(k) && v.trim() === cid)) return true
  for (const hdrs of [entry.step.requestHeaders, entry.step.responseHeaders]) {
    for (const hk of CORR_HEADER_KEYS) if (headerLookupCIStrict(hdrs, hk) === cid) return true }
  return leavesOf([entry.step.requestJson, entry.step.json], true).has(cid) }
export function entryCarriesRequestToken(entry: HEntry, token: string): boolean { const tok = token.trim(); if (tok.length < 6) return false
  if (entry.correlationIds?.includes(tok) || entry.entityId === tok || entryUrl(entry).includes(tok)) return true
  for (const v of Object.values(entry.step.requestHeaders ?? {})) if (typeof v === 'string' && v.includes(tok)) return true
  return [...leavesOf([entry.step.requestJson])].some(l => l === tok || l.includes(tok)) }
export const cleanExactPath = (p: OptStr): string => stripQHash(p ?? '').replace(/\/+$/, '').toLowerCase()
export function matchesNormalizedDotSegmentPath(cRaw: OptStr, rRaw: OptStr): boolean { const norm = (s: string) => { const st: string[] = []
    for (const seg of cleanExactPath(s).split('/')) { if (!seg || seg === '.') continue; if (seg === '..') st.pop(); else st.push(seg) }
    return '/' + st.join('/') }; const cp = cleanExactPath(cRaw), rp = cleanExactPath(rRaw)
  return Boolean(cp && rp && (rp.includes('/..') || rp.includes('/.') || cp.includes('/..') || cp.includes('/.')) && norm(cp) === norm(rp)) }
export function canonicalNonAuthQuery(p: OptStr): string { const qIdx = (p ?? '').indexOf('?'); if (qIdx < 0) return ''; const pairs: [string, string][] = []
  for (const [k, v] of new URLSearchParams((p ?? '').slice(qIdx + 1).split('#', 1)[0]!).entries()) {
    const lk = normLow(k); if (!AUTH_QUERY_KEYS.has(lk)) pairs.push([lk, v.trim()]) }
  return pairs.sort(([a, av], [b, bv]) => (a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0)).map(([k, v]) => `${k}=${v}`).join('&') }
export function sanitizeEmbeddedProofReceipt(pr: ProofReceipt): ProofReceipt {
  const { requiredRole: _r, resourceTenant: _t, oracleEvents: _e, conservedBalance, ...rest } = pr; const cb = conservedBalance ? {
    ...(conservedBalance.balanceField ? { balanceField: conservedBalance.balanceField } : {}),
    ...(conservedBalance.capField ? { capField: conservedBalance.capField } : {}), } : undefined
  return { ...rest, ...(cb && Object.keys(cb).length > 0 ? { conservedBalance: cb } : {}) } } const V8_VALID_FAMILIES: readonly V8OracleFamily[] = [
  'dual_tenant_abac', 'temporal_revocation', 'economic_conservation',
  'cryptographic_scope_replay', 'parser_cache_differential', 'cross_surface_pivot', ]
const V8_VALID_FAMILY_SET: ReadonlySet<string> = new Set(V8_VALID_FAMILIES), DAG_AB_DENY: ReadonlySet<number> = new Set([401, 403, 404, 409, 412, 422])
const DAG_CAP_RE = /^cap:[A-Za-z0-9._:-]{1,180}$/, DAG_SHA256_RE = /^[0-9a-f]{64}$/
const DAG_ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}|$)/, DAG_MAX_EDGES = 28
const isValidCap = (c: OptStr): c is string => Boolean(c && DAG_CAP_RE.test(c))
export function collectUrlParamTokens(rawUrl: string, out: Set<string>): void { const qIdx = rawUrl.indexOf('?'), hIdx = rawUrl.indexOf('#')
  const query = qIdx >= 0 ? rawUrl.slice(qIdx + 1, hIdx >= 0 && hIdx > qIdx ? hIdx : undefined) : ''; const hash = hIdx >= 0 ? rawUrl.slice(hIdx + 1) : ''
  for (const s of [query, hash.includes('=') ? hash : '']) if (s) for (const v of new URLSearchParams(s).values()) if (v.trim()) out.add(v.trim()) }
export function resolveV8OracleFamilyOrDiagnostic(
  oracleFamily: V8OracleFamily | undefined, normCls: string, explicitInput: StrRec | undefined, legacyInfer?: (input: StrRec) => V8OracleFamily | null,
): { ok: true; family: V8OracleFamily | null; inferred: boolean } | { ok: false; reason: string; rejectedBy: string; missingEvidence: string[] } {
  if (explicitInput) { const conflicts = findConflictingOracleInputKeys(explicitInput); if (conflicts.length > 0) return {
      ok: false, rejectedBy: 'v8_oracle_conflicting_keys', missingEvidence: ['deduplicated_oracle_input_keys'],
      reason: `v8_oracle_failed (conflicting_oracle_input_keys): terminalImpact.oracleInput contains conflicting duplicate values `
        + `for normalized keys (${conflicts.join(', ')}) — supply each field under a single canonical spelling.`, } }
  if (oracleFamily) return { ok: true, family: oracleFamily, inferred: false }; const normalizedCls = normalizeTerminalVulnClass(normCls)
  if (V8_VALID_FAMILY_SET.has(normalizedCls)) return { ok: true, family: normalizedCls as V8OracleFamily, inferred: false }
  if (!explicitInput) return { ok: true, family: null, inferred: false }
  const normIn = normalizeV8OracleInputKeys(explicitInput), inf = inferV8OracleFamilyDetailed(normIn)
  if (inf.kind === 'matched') return { ok: true, family: inf.family, inferred: true }; const validList = V8_VALID_FAMILIES.join(' | ')
  const failMissing = (code: string, msg: string) => ({
    ok: false as const, rejectedBy: 'v8_oracle_family_missing', missingEvidence: ['terminalImpact.oracleFamily'],
    reason: `v8_oracle_failed (${code}): terminalImpact.oracleInput supplied without terminalImpact.oracleFamily ${msg}`, }); if (inf.kind === 'ambiguous') {
    return failMissing('ambiguous_oracle_input', `matched multiple v8 oracle families (${inf.families.join(', ')}) — `
      + `specify terminalImpact.oracleFamily explicitly (${validList}) and supply fields for a single family.`) } const legacy = legacyInfer?.(normIn) ?? null
  if (legacy) return { ok: true, family: legacy, inferred: true }; return failMissing('unmapped_oracle_input',
    `did not match any v8 oracle family schema — specify terminalImpact.oracleFamily explicitly (${validList}) or remove oracleInput.`) }
interface DagHop { hopId: string; exchangeIds: string[]; oobEventIds: string[]; browserTraceIds: string[]; entityId?: string }
interface DagEdge { kind: string; fromHopId: string; toHopId: string; [k: string]: unknown }
interface DagRcpt<H extends DagHop = DagHop, E extends DagEdge = DagEdge> { hops: H[]; causalEdges: E[]
  terminalImpact: { terminalHopId: string; preChainControlExchangeIds: string[]; postChainReadbackExchangeIds: string[]; [k: string]: unknown } }
interface DagEntry extends HEntry { origin?: string; cleanSession?: boolean; replayAttempt?: 'mode_a' | 'ablation_control' | 'primary' }
interface DagOob extends HydratableOobEvent { canaryId?: string; callbackId?: string; correlationIds?: readonly string[] }
interface DagTrace extends HydratableBrowserTrace { sinks?: readonly string[]; correlationIds?: readonly string[] }
interface DagTx<T extends DagEntry = DagEntry> { entries?: readonly T[]; oobEvents?: readonly DagOob[]; browserTraces?: readonly DagTrace[] }
interface DagHelpers<T> { normRouteFam: (p: OptStr, eid?: string) => string; sameCredIdentity: (a: T, b: T, capIdx: CapOriginIndex) => boolean
  probeActorOf: (e: T, capIdx: CapOriginIndex) => string | null; isLoginCap: (cap: string, capIdx: CapOriginIndex) => boolean }
const dagCanReach = (outAdj: ReadonlyMap<string, readonly string[]>, start: string, goal: string): boolean => { if (start === goal) return true
  const seen = new Set([start]), q = [start]
  while (q.length > 0) for (const n of outAdj.get(q.shift()!) ?? []) { if (n === goal) return true; if (!seen.has(n)) { seen.add(n); q.push(n) } }
  return false }; const dagReachesTerminal = (hops: readonly DagHop[], termHopId: string, outAdj: ReadonlyMap<string, readonly string[]>): Set<string> => {
  const rev = new Map<string, string[]>(hops.map(h => [h.hopId, []])); for (const [f, ts] of outAdj) for (const t of ts) rev.get(t)?.push(f)
  const reach = new Set([termHopId]), q = [termHopId]
  while (q.length > 0) for (const p of rev.get(q.shift()!) ?? []) if (!reach.has(p)) { reach.add(p); q.push(p) } return reach }
const isDagExecArm = (e: DagEntry, isTerm = false): boolean => e.step.arm === 'probe' || (!isTerm && e.step.arm === 'setup')
const isHighEntropyUrlTok = (raw: string): boolean => { const t = raw.trim(); if (DAG_CAP_RE.test(t)) return true
  if (t.length < 16 || t.length > 2048 || /\s/.test(t) || /\[redacted/i.test(t) || DAG_ISO_DATE_RE.test(t)) return false
  return new Set(t).size >= 8 && shannonEntropy(t) >= 3.0 }; function tokenAppearedBeforeSrc<T extends DagEntry>(
  tok: string, digest: string, src: T, allEntries: readonly T[], hostTx: DagTx<T>, collectDigests: (e: T, side: 'request' | 'response') => Set<string>,
): boolean { const tl = tok.toLowerCase(), srcTs = src.timestampMs!, hasTok = (xs: readonly OptStr[] | undefined) => (xs ?? []).some(x => normLow(x) === tl)
  const hasDig = (xs: readonly string[] | undefined) => (xs ?? []).some(x => x.toLowerCase() === digest)
  const hasHdrTok = (e: T) => Object.values(e.step.requestHeaders ?? {}).some(v => Array.isArray(v) && v.some(x => typeof x === 'string' && x.includes(tok)))
  const inReq = (e: T) => collectDigests(e, 'request').has(digest) || entryCarriesRequestToken(e, tok) || hasHdrTok(e)
  if (inReq(src) || hasTok([src.entityId, ...(src.correlationIds ?? [])])) return true; for (const o of allEntries) {
    if (o.exchangeId === src.exchangeId || (isFiniteTs(o.timestampMs) && isStrictHostChrono(srcTs, src.seq, o.timestampMs, o.seq))) continue
    if (hasTok([o.entityId, ...(o.correlationIds ?? [])]) || inReq(o) || collectDigests(o, 'response').has(digest)
      || (typeof o.step.body === 'string' && o.step.body.includes(tok))) return true } for (const o of hostTx.oobEvents ?? []) {
    if ((!isFiniteTs(o.receivedAtMs) || o.receivedAtMs <= srcTs)
      && (hasTok([o.token, o.canaryId, o.callbackId, ...(o.correlationIds ?? [])]) || hasDig(o.observedValueDigests))) return true }
  for (const tr of hostTx.browserTraces ?? []) {
    if ((!isFiniteTs(tr.timestampMs) || tr.timestampMs <= srcTs) && (hasTok(tr.correlationIds) || hasDig(tr.observedValueDigests))) return true } return false
} export function partitionNonCausalControlHops<H extends DagHop, E extends DagEdge, R extends DagRcpt<H, E>>(
  receipt: R, hostTx: DagTx, explicitEdgeCount: number,
): { causalReceipt: R; excludedControlHopIds: string[]; explicitEdgeCount: number } { const termHopId = receipt.terminalImpact.terminalHopId
  if (receipt.hops.length <= 1 || !receipt.hops.some(h => h.hopId === termHopId)) {
    return { causalReceipt: receipt, excludedControlHopIds: [], explicitEdgeCount } }
  const entriesById = byId(hostTx.entries, e => e.exchangeId), termHop = receipt.hops.find(h => h.hopId === termHopId)!
  const termTs = mapIds(termHop.exchangeIds, entriesById).filter(e => isDagExecArm(e, true) && isFiniteTs(e.timestampMs)).map(e => e.timestampMs!)
  const termMaxTs = termTs.length > 0 ? Math.max(...termTs) : null
  const postRbSet = new Set(receipt.terminalImpact.postChainReadbackExchangeIds), outHops = new Set(receipt.causalEdges.map(e => e.fromHopId))
  const excluded = new Set<string>(), demoted: string[] = []; for (const hop of receipt.hops) { if (hop.hopId === termHopId || outHops.has(hop.hopId)
      || hop.oobEventIds.length > 0 || hop.browserTraceIds.length > 0 || hop.exchangeIds.length === 0) continue
    const entries = mapIds(hop.exchangeIds, entriesById); if (entries.length !== hop.exchangeIds.length) continue
    const isCtrl = entries.every(e => e.step.arm === 'control' || e.replayAttempt === 'ablation_control')
    const isRb = !isCtrl && entries.every(e => postRbSet.has(e.exchangeId) && stepReadsState(e.step)
      && (e.step.arm === 'control' || e.step.evidenceRole === 'post_chain_readback' || e.evidenceRole === 'post_chain_readback'
        || (isFiniteTs(e.timestampMs) && termMaxTs !== null && e.timestampMs >= termMaxTs))); if (!isCtrl && !isRb) continue; excluded.add(hop.hopId)
    if (isCtrl) for (const e of entries) if (isHttpDeniedOrNotFound(e.step.status)) demoted.push(e.exchangeId) }
  if (excluded.size === 0) return { causalReceipt: receipt, excludedControlHopIds: [], explicitEdgeCount }
  const keep = (e: E) => !excluded.has(e.fromHopId) && !excluded.has(e.toHopId)
  const expKept = receipt.causalEdges.slice(0, explicitEdgeCount).filter(keep), autoKept = receipt.causalEdges.slice(explicitEdgeCount).filter(keep)
  const mergedPre = [...receipt.terminalImpact.preChainControlExchangeIds]; for (const id of demoted) if (!mergedPre.includes(id)) mergedPre.push(id)
  return { causalReceipt: { ...receipt, hops: receipt.hops.filter(h => !excluded.has(h.hopId)), causalEdges: [...expKept, ...autoKept],
      terminalImpact: { ...receipt.terminalImpact, preChainControlExchangeIds: mergedPre }, },
    excludedControlHopIds: [...excluded], explicitEdgeCount: expKept.length, } }
const buildOwnerMap = <H extends DagHop>(hops: readonly H[], pick: (h: H) => readonly string[]): Map<string, string> => {
  const m = new Map<string, string>(); for (const h of hops) for (const id of pick(h)) if (!m.has(id)) m.set(id, h.hopId); return m }
const ownedIds = (hopId: string, ids: readonly string[], owner: ReadonlyMap<string, string>): string[] => ids.filter(id => owner.get(id) === hopId)
export function inferSupplementalHostCausalEdges<H extends DagHop, E extends DagEdge, R extends DagRcpt<H, E>, T extends DagEntry>(
  receipt: R, hostTx: DagTx<T>, helpers: DagHelpers<T> & { collectDigests: (e: T, side: 'request' | 'response') => Set<string> },
): { receipt: R; extraInferredEdges: E[] } { const termHopId = receipt.terminalImpact.terminalHopId
  if (receipt.hops.length < 2 || !receipt.hops.some(h => h.hopId === termHopId)) return { receipt, extraInferredEdges: [] }
  const outAdj = new Map<string, string[]>(receipt.hops.map(h => [h.hopId, []])), existing = new Set<string>(), hasIn = new Set<string>()
  for (const e of receipt.causalEdges) { existing.add(`${e.fromHopId}->${e.toHopId}:${e.kind}`)
    if (outAdj.has(e.fromHopId) && outAdj.has(e.toHopId) && e.fromHopId !== e.toHopId) { outAdj.get(e.fromHopId)!.push(e.toHopId); hasIn.add(e.toHopId) } }
  const needAuxRoot = receipt.hops.some(h => h.exchangeIds.length === 0 && (h.oobEventIds.length > 0 || h.browserTraceIds.length > 0) && !hasIn.has(h.hopId))
  if (dagReachesTerminal(receipt.hops, termHopId, outAdj).size === receipt.hops.length && !needAuxRoot) return { receipt, extraInferredEdges: [] }
  const entriesById = byId(hostTx.entries, e => e.exchangeId), oobById = byId(hostTx.oobEvents, o => o.id), trById = byId(hostTx.browserTraces, t => t.id)
  const ownEx = buildOwnerMap(receipt.hops, h => h.exchangeIds), ownOob = buildOwnerMap(receipt.hops, h => h.oobEventIds)
  const ownTr = buildOwnerMap(receipt.hops, h => h.browserTraceIds), extra: E[] = []
  const exsOf = (h: H) => mapIds(ownedIds(h.hopId, h.exchangeIds, ownEx), entriesById)
  const oobsOf = (h: H) => mapIds(ownedIds(h.hopId, h.oobEventIds, ownOob), oobById)
  const trsOf = (h: H) => mapIds(ownedIds(h.hopId, h.browserTraceIds, ownTr), trById)
  const tryAppend = (edge: DagEdge): boolean => { if (receipt.causalEdges.length + extra.length >= DAG_MAX_EDGES) return false
    const key = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
    if (edge.fromHopId === edge.toHopId || existing.has(key) || !outAdj.has(edge.fromHopId) || !outAdj.has(edge.toHopId)
      || dagCanReach(outAdj, edge.toHopId, edge.fromHopId)) return false
    existing.add(key); outAdj.get(edge.fromHopId)!.push(edge.toHopId); hasIn.add(edge.toHopId); extra.push(edge as E); return true }
  const minTrig = (hop: H, cid: string): number | null => { const ts: number[] = []
    for (const e of exsOf(hop)) if (is2xx(e.step.status) && isFiniteTs(e.timestampMs) && entryMatchesCorrelation(e, cid)) ts.push(e.timestampMs)
    for (const tr of trsOf(hop)) if (isFiniteTs(tr.timestampMs) && tr.correlationIds?.includes(cid)) ts.push(tr.timestampMs)
    return ts.length > 0 ? Math.min(...ts) : null }; const appendPivot = (toHopId: string, cids: readonly OptStr[], maxTs: number, payload: StrRec): void => {
    for (const cid of [...new Set(cids.filter(isValidCid))]) {
      const from = receipt.hops.find(h => h.hopId !== toHopId && !dagCanReach(outAdj, h.hopId, toHopId)
        && (() => { const t = minTrig(h, cid); return t !== null && t <= maxTs })())
      if (from && tryAppend({ kind: 'async_pivot_binding', fromHopId: from.hopId, toHopId, correlationId: cid, ...payload })) break } }
  for (const toHop of receipt.hops) { for (const oob of oobsOf(toHop)) {
      if (oob.delivered && isFiniteTs(oob.receivedAtMs)) { appendPivot(toHop.hopId, [oob.token, oob.canaryId, oob.callbackId, ...(oob.correlationIds ?? [])],
          oob.receivedAtMs, { channel: 'oob_relay', oobEventId: oob.id }) } } for (const tr of trsOf(toHop)) {
      if (isFiniteTs(tr.timestampMs) && ((tr.sinks?.length ?? 0) > 0 || (tr.emittedCapabilities?.length ?? 0) > 0)) {
        appendPivot(toHop.hopId, tr.correlationIds ?? [], tr.timestampMs, { channel: 'browser_trace', browserTraceId: tr.id }) } } }
  const finish = () => extra.length === 0 ? { receipt, extraInferredEdges: [] }
    : { receipt: { ...receipt, causalEdges: [...receipt.causalEdges, ...extra] }, extraInferredEdges: extra }
  if (dagReachesTerminal(receipt.hops, termHopId, outAdj).size === receipt.hops.length) return finish()
  type CapEmit = { hopId: string; sourceId: string; isEx: boolean; ts: number; seq: number | undefined }; const capEmitters = new Map<string, CapEmit[]>()
  const pushCaps = (caps: readonly string[] | undefined, em: CapEmit): void => { for (const cap of caps ?? []) if (isValidCap(cap)) {
      const l = capEmitters.get(cap) ?? []; if (l.length === 0) capEmitters.set(cap, l); l.push(em) } }; for (const h of receipt.hops) {
    for (const e of exsOf(h)) if (isDagExecArm(e, h.hopId === termHopId) && isFiniteTs(e.timestampMs)) {
      pushCaps(emittedAndDerivedCaps(e), { hopId: h.hopId, sourceId: e.exchangeId, isEx: true, ts: e.timestampMs, seq: e.seq }) }
    for (const o of oobsOf(h)) if (o.delivered && isFiniteTs(o.receivedAtMs)) {
      pushCaps(o.emittedCapabilities, { hopId: h.hopId, sourceId: o.id, isEx: false, ts: o.receivedAtMs, seq: undefined }) }
    for (const t of trsOf(h)) if (isFiniteTs(t.timestampMs)) {
      pushCaps(t.emittedCapabilities, { hopId: h.hopId, sourceId: t.id, isEx: false, ts: t.timestampMs, seq: undefined }) } }
  for (const toHop of receipt.hops) for (const e of exsOf(toHop)) {
    if (!isDagExecArm(e, toHop.hopId === termHopId) || !isFiniteTs(e.timestampMs)) continue; const act = actorOfEntry(e)
    const findEm = (cap: string) => (capEmitters.get(cap) ?? []).find(x =>
      x.hopId !== toHop.hopId && isStrictHostChrono(x.ts, x.seq, e.timestampMs!, e.seq) && !dagCanReach(outAdj, x.hopId, toHop.hopId))
    for (const att of e.cryptoAttestations ?? []) {
      if (isValidCap(att.derivedFromCapabilityId) && att.artifactDigest && DAG_SHA256_RE.test(att.artifactDigest.toLowerCase())) {
        const em = findEm(att.derivedFromCapabilityId); if (em) tryAppend({
          kind: 'derived_crypto_binding', fromHopId: em.hopId, toHopId: toHop.hopId, sourceCapabilityId: att.derivedFromCapabilityId,
          ...(isValidCap(att.derivedCapabilityId) ? { derivedCapabilityId: att.derivedCapabilityId } : {}), }) } } const consumed = new Set<string>([
      ...(e.consumedCapabilities ?? []), ...(isValidCap(act) ? [act] : []),
      ...(e.cryptoAttestations ?? []).flatMap(a => isValidCap(a.derivedCapabilityId) ? [a.derivedCapabilityId] : []), ]); for (const cap of consumed) {
      const em = findEm(cap); if (em) tryAppend({
        kind: 'value_binding', fromHopId: em.hopId, toHopId: toHop.hopId, capabilityHandle: cap,
        ...(em.isEx ? { sourceExchangeId: em.sourceId } : {}), targetExchangeId: e.exchangeId, }) } }
  const reachAfterCap = dagReachesTerminal(receipt.hops, termHopId, outAdj), allExs = hostTx.entries ?? []
  for (const fromHop of receipt.hops) { if (reachAfterCap.has(fromHop.hopId)) continue; for (const src of exsOf(fromHop)) {
      if (!isDagExecArm(src, false) || !isFiniteTs(src.timestampMs) || src.step.status == null || src.step.status < 200 || src.step.status >= 400) continue
      const loc = headerLookupCIStrict(src.step.responseHeaders, 'location'); if (!loc || (!loc.includes('?') && !loc.includes('#'))) continue
      const toks = new Set<string>(); collectUrlParamTokens(loc, toks)
      const excl = new Set([actorOfEntry(src), src.step.actor.tenant, src.origin].map(normLow).filter(Boolean))
      const digs = [...toks].filter(t => !excl.has(t.toLowerCase()) && isHighEntropyUrlTok(t)).map(t => ({ t, d: sha256Hex(t) }))
        .filter(({ t, d }) => !tokenAppearedBeforeSrc(t, d, src, allExs, hostTx, helpers.collectDigests)).map(({ d }) => d)
      if (digs.length === 0) continue; for (const toHop of receipt.hops) {
        if (toHop.hopId === fromHop.hopId || dagCanReach(outAdj, fromHop.hopId, toHop.hopId)) continue; for (const dst of exsOf(toHop)) {
          if (!isDagExecArm(dst, toHop.hopId === termHopId) || !isFiniteTs(dst.timestampMs)
            || !isStrictHostChrono(src.timestampMs, src.seq, dst.timestampMs, dst.seq)) continue
          const hit = digs.find(d => helpers.collectDigests(dst, 'request').has(d)); if (hit && tryAppend({
            kind: 'value_binding', fromHopId: fromHop.hopId, toHopId: toHop.hopId,
            valueDigest: hit, sourceExchangeId: src.exchangeId, targetExchangeId: dst.exchangeId, })) break } } } }
  inferFixedPointStateTransitions(receipt, entriesById, exsOf, outAdj, tryAppend, helpers); return finish() }
function inferFixedPointStateTransitions<H extends DagHop, E extends DagEdge, R extends DagRcpt<H, E>, T extends DagEntry>(
  rcpt: R, entriesById: ReadonlyMap<string, T>, exsOf: (h: H) => T[],
  outAdj: ReadonlyMap<string, readonly string[]>, tryAppend: (edge: DagEdge) => boolean, hp: DagHelpers<T>, ): void {
  const termId = rcpt.terminalImpact.terminalHopId, hopExs = new Set(rcpt.hops.flatMap(h => h.exchangeIds))
  const preIds = new Set(rcpt.terminalImpact.preChainControlExchangeIds), capIdx = buildCapOriginIndex(entriesById.values(), ANON_HANDLE_RE)
  const all = [...entriesById.values()], ownedOk = (h: H, isTerm: boolean, mutOnly: boolean): T[] => exsOf(h)
    .filter(e => isDagExecArm(e, isTerm) && is2xx(e.step.status) && isFiniteTs(e.timestampMs) && (!mutOnly || !stepReadsState(e.step)))
  for (let pass = 0; pass < rcpt.hops.length; pass++) {
    const reaches = dagReachesTerminal(rcpt.hops, termId, outAdj), orphans = rcpt.hops.filter(h => !reaches.has(h.hopId))
    if (orphans.length === 0) break; let changed = false; for (const hopA of [...orphans].reverse()) {
      const fromExs = ownedOk(hopA, false, true); if (fromExs.length === 0) continue
      for (const hopB of rcpt.hops.filter(h => h.hopId !== hopA.hopId && reaches.has(h.hopId))) { const toExs = ownedOk(hopB, hopB.hopId === termId, false)
        const pair = fromExs.flatMap(f => toExs.filter(t => isStrictHostChrono(f.timestampMs!, f.seq, t.timestampMs!, t.seq)).map(t => ({ f, t })))[0]
        if (!pair) continue; const pairExIds = new Set([...hopA.exchangeIds, ...hopB.exchangeIds])
        const cands = [...new Set([pair.f.entityId, pair.t.entityId].filter((x): x is string => Boolean(x?.trim())).map(x => x.trim()))]
        const sEid = cands.find(eid => entryMatchesEntity(pair.f, eid) && entryMatchesEntity(pair.t, eid))
        const addEdge = (eid: string, abId: string): boolean => tryAppend({
          kind: 'state_transition_binding', fromHopId: hopA.hopId, toHopId: hopB.hopId, entityId: eid, ablationExchangeIds: [abId], }); if (!sEid) {
          const el = resolveEntityLessReadStateTransition({
            fromEx: pair.f, fromHopEntityId: hopA.entityId, toEx: pair.t, isTerminalTo: hopB.hopId === termId, allEntries: all, pairExIds,
            allHopExIds: hopExs, preCtrlIds: preIds, normRouteFam: hp.normRouteFam, sameCredIdentity: (a, b) => hp.sameCredIdentity(a, b, capIdx),
            probeActorOf: e => hp.probeActorOf(e, capIdx), isLoginCap: c => hp.isLoginCap(c, capIdx), canonicalNonAuthQuery, })
          if (el && addEdge(el.entityId, el.ablationExchangeId)) { changed = true; break } continue }
        const toCap = Boolean(actorOfEntry(pair.t)?.startsWith('cap:') || (pair.t.consumedCapabilities?.length ?? 0) > 0
          || (pair.t.cryptoAttestations?.length ?? 0) > 0), toFam = hp.normRouteFam(entryRoute(pair.t), sEid)
        const isCleanAb = (ab: T): boolean => { const abM = entryMatchesEntity(ab, sEid)
          if (pairExIds.has(ab.exchangeId) || (!preIds.has(ab.exchangeId) && hopExs.has(ab.exchangeId)) || ab.cleanSession !== true
            || (ab.step.arm !== 'control' && ab.replayAttempt !== 'ablation_control') || typeof ab.step.status !== 'number'
            || !DAG_AB_DENY.has(ab.step.status) || !originsAgree(ab, pair.t) || isPreCreationNonexistenceControl(ab, !abM ? ab.entityId : sEid, all, !abM)) {
            return false }
          const abRaw = actorOfEntry(ab), toRaw = actorOfEntry(pair.t), toAuth = Boolean(toRaw && !ANON_HANDLE_RE.test(toRaw))
          if (abRaw?.startsWith('cap:') && abRaw !== toRaw && !hp.isLoginCap(abRaw, capIdx)) return false
          if (!toCap && toAuth && abRaw !== null && !hp.sameCredIdentity(ab, pair.t, capIdx)) return false
          return abM || (Boolean(toFam) && hp.normRouteFam(entryRoute(ab), ab.entityId ?? sEid) === toFam) }
        const ab = all.find(e => preIds.has(e.exchangeId) && isCleanAb(e))
          ?? all.find(e => e.replayAttempt === 'ablation_control' && isCleanAb(e)) ?? all.find(isCleanAb)
        if (ab && addEdge(sEid, ab.exchangeId)) { changed = true; break } } } if (!changed) break } }
export function diagnoseRejectedTerminalControls<T extends DagEntry>(
  cands: readonly string[], entriesById: ReadonlyMap<string, T>, termEx: T | undefined, postMutRb: T | undefined,
  termFam: string, termAct: string | null, termAuthd: boolean, nonTerm: ReadonlySet<string>, termAbIds: ReadonlySet<string>,
  hasTermEdge: boolean, hasForData: boolean, hopCount: number, capIdx: CapOriginIndex, h: Omit<DagHelpers<T>, 'probeActorOf'> & {
    matchesNormalizedCtrlPath: (a: OptStr, b: OptStr) => boolean; matchesBoundTerminalControl: (c: T, ref: T) => boolean
    probeTenantOf: (e: T, capIdx?: CapOriginIndex) => string | null }, ): string[] {
  const seen = new Set<string>(), out: string[] = [], rbFam = postMutRb ? h.normRouteFam(entryRoute(postMutRb), postMutRb.entityId) : ''
  const tTenants = termEx ? hostAuthzDim(termEx, capIdx, undefined, true).responseTenants : new Set<string>()
  const tTarget = tTenants.size === 1 ? [...tTenants][0]! : null, tExact = termEx ? cleanExactPath(entryUrl(termEx)) : ''
  const onRoute = (cp: string, cx: string, cf: string, ref: T | undefined, rf: string): boolean => { if (!ref) return false; const rp = entryUrl(ref)
    return Boolean((rf && cf === rf) || (cx && cx === cleanExactPath(rp)) || h.matchesNormalizedCtrlPath(cp, rp) || matchesNormalizedDotSegmentPath(cp, rp)) }
  for (const id of cands) { if (out.length >= 3 || seen.has(id) || (termEx && id === termEx.exchangeId)) continue; seen.add(id)
    const c = entriesById.get(id); if (!c) continue; const cp = entryUrl(c), cx = cleanExactPath(cp), cf = h.normRouteFam(entryRoute(c), c.entityId)
    const onTerm = onRoute(cp, cx, cf, termEx, termFam), onRb = onRoute(cp, cx, cf, postMutRb, rbFam); if (!onTerm && !onRb) continue
    const rs: string[] = [], st = c.step.status, cRaw = actorOfEntry(c)
    const isCap = Boolean(cRaw?.startsWith('cap:')), anon401 = !cRaw || ANON_HANDLE_RE.test(cRaw) || (isCap && cRaw !== termAct)
    if (nonTerm.has(c.exchangeId)) rs.push('in_non_terminal_hop')
    if (c.step.arm !== 'control' && c.replayAttempt !== 'ablation_control') rs.push(`arm=${c.step.arm} (pass arm:'control')`)
    if (!(isHttpDeniedOrNotFound(st) || (typeof st === 'number' && termAbIds.has(c.exchangeId) && DAG_AB_DENY.has(st)))) {
      rs.push(`status=${st ?? 'null'} (need 401/403/404)`) } const cTenant = h.probeTenantOf(c, capIdx)
    const peer = Boolean(hopCount >= 2 && hasTermEdge && st === 403 && termEx && hasForData
      && !hasAuthorityInTenant({ actor: cRaw, role: resolveEntryIdentity(c).role, roleLabel: c.actorRoleLabel }, tTarget).authorized
      && cTenant && cTenant === h.probeTenantOf(termEx, capIdx) && cx === tExact); if ((isCap && cRaw !== termAct && !h.isLoginCap(cRaw!, capIdx))
      || (termAuthd && !(st === 401 && anon401) && (!termEx || (!h.sameCredIdentity(c, termEx, capIdx) && !peer)))) rs.push('cred_identity_mismatch')
    else if (st === 401 && termAuthd && anon401) rs.push('anon_401_for_authd_terminal')
    const ref = onTerm ? termEx : postMutRb, rp = ref ? entryUrl(ref) : '', originOk = Boolean(ref && originsAgree(c, ref))
    const dot = Boolean(ref && originOk && up(c.step.method) === up(ref.step.method)
      && canonicalNonAuthQuery(cp) === canonicalNonAuthQuery(rp) && matchesNormalizedDotSegmentPath(cp, rp))
    if (ref && !(h.matchesBoundTerminalControl(c, ref) || dot || Boolean(postMutRb && ref !== postMutRb && h.matchesBoundTerminalControl(c, postMutRb)))) {
      const cu = up(c.step.method), ru = up(ref.step.method); rs.push(!originOk ? 'origin_mismatch' : cu !== ru ? `method_mismatch (${cu}!=${ru})`
        : canonicalNonAuthQuery(cp) !== canonicalNonAuthQuery(rp) ? 'query_mismatch'
        : isPreCreationNonexistenceControl(c, ref.entityId ?? c.entityId, entriesById.values()) ? 'pre_creation_nonexistence_404'
        : cx === cleanExactPath(rp) ? 'entity_id_mismatch' : st === 404 ? 'status_404_dynamic_path' : 'sibling_object_unbound') }
    if (rs.length > 0) out.push(`${c.exchangeId}: ${rs.join(', ')}`) } return out }

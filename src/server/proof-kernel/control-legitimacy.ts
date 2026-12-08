/**
 * Proof Kernel — Single Control-Legitimacy Stage (`R3-17`, consolidating `R4-H-7` / `H-14` / `C-4`), driven by each
 * `OracleSpec`'s control contract (`{ role, differsOnlyIn, mustBe }`): every oracle declaring a denied control runs
 * `assertLegitimateControl()` before confirmation.
 */
import type { OracleControlContract, OracleSpec, V8OracleFamilyId } from '../oracle-spec.ts'
import type { WireCredentialProvenance } from '../host-fact-log.ts'
import type { ImpactStep, RoleName } from '../oracle-invariants.ts'
import type { HydratableEntry, HydratableTranscriptIndex } from '../v8-oracle-hydrate.ts'
import { evaluateOriginParity, isPreCreationNonexistenceControl } from '../v8-oracle-families.ts'
import { isHttp2xx as is2xxStatus, isHttpAuthDenied, isHttpDeniedOrNotFound } from '../kernel/fact-graph/predicates.ts'
import { AUTH_BYPASS_PARAM_KEY_RE, AUTH_OR_BYPASS_HEADER_RE, normalizeRequestCarrier, swapsQueryObjectId } from './reflection.ts'

export interface ControlLegitimacyExchange {
  readonly id: string; readonly origin?: string | null; readonly method?: string | null
  readonly route?: string | null; readonly pathAndQuery?: string | null; readonly status?: number | null
  readonly actorHandle?: string | null; readonly actorRole?: string | null; readonly actorAuth?: string | null
  readonly sessionId?: string | null; readonly consumedCapabilityId?: string | null
  readonly consumedCapabilities?: readonly string[] | undefined
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly requestJson?: unknown; readonly body?: string | null; readonly json?: unknown
  readonly timestampMs?: number
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
}

export interface ControlLegitimacyInput {
  readonly spec: OracleSpec; readonly control: ControlLegitimacyExchange
  readonly probe?: ControlLegitimacyExchange | null
  readonly allEntries?: readonly ControlLegitimacyExchange[]
  readonly boundaryClass?: 'auth' | 'access' | 'mfa' | 'other'
  readonly requireAnonymousAblation?: boolean
}

export interface ControlLegitimacyResult {
  readonly ok: boolean; readonly executed: boolean; readonly specId: string
  readonly contractRole: string | null; readonly rejectedBy: string | null; readonly reason: string
}

const TENANT_OR_PRINCIPAL_PARAM_RE = /^(?:(?:tenant|org|account|workspace|user|owner|actor)(?:_?id)?|principal)$/i
const ROLE_PARAM_RE = /^(?:role|roles|scope)$/i
const SIG_OR_SCOPE_PARAM_RE = /^(?:sig|signature|hmac|mac|x-amz-signature|x-goog-signature|scope|aud|audience|exp|expires|token|jwt)$/i
const ROUTE_COLLECTION_SEGMENT_RE = /^(?:tenants|orgs|organizations|users|accounts|workspaces|projects|teams|buckets|repos|customers|clients|members)$/i
const ROUTE_STATIC_ACTION_RE = /^(?:admin|settings|me|public|health|status|list|search|export|import|batch|create|new|login|logout|auth)$/i
const SYNTH_INVALID_CRED_RE = /kovo-synth-invalid-/i
const SEALED_OR_VAULT_MARKER_RE = /\[(?:redacted:cap|persona:[^\]]+:secret)\]/i
const ROLE_RANK_MAP: Readonly<Record<string, number>> = { viewer: 0, member: 1, admin: 2, owner: 3 }
const ROLE_LOCAL_MAP: Readonly<Record<string, RoleName>> = {
  owner: 'owner', admin: 'admin', administrator: 'admin', member: 'member', user: 'member', editor: 'member', viewer: 'viewer', guest: 'viewer',
}

const toLowerSet = (list: readonly string[] | null | undefined): Set<string> => new Set((list ?? []).map(x => x.toLowerCase()))
const capsOf = (ex: ControlLegitimacyExchange): string[] => [
  ...(ex.consumedCapabilityId ? [ex.consumedCapabilityId] : []),
  ...(ex.consumedCapabilities ?? []),
]
const r317 = (detail: string): string => `Control legitimacy rejected (R3-17): ${detail}`
const authRej = (detail: string): string => `Auth bypass rejected: ${detail}`
const wireRej = (detail: string): string => authRej(`wire credential provenance shows probe ${detail} that the control lacked`)
const sabotage = (detail: string): string => `Auth bypass rejected (R4-H-7): ${detail} (self-sabotaged control is not an authentication bypass).`
const wireSabotage = (detail: string): string => sabotage(`wire credential provenance shows control carried ${detail} absent from the probe`)

function normalizedAuthHandle(handle: string | null | undefined): string | null {
  const trimmed = (handle ?? '').trim().toLowerCase()
  return !trimmed || /^(?:anonymous|anon|unauthenticated|none|public)$/.test(trimmed) ? null : trimmed
}

function authRoleRank(role: string | null | undefined): number {
  const lower = (role ?? '').trim().toLowerCase()
  return Object.hasOwn(ROLE_RANK_MAP, lower) ? ROLE_RANK_MAP[lower]! : -1
}

function canonicalHeaderMap(headers: Readonly<Record<string, string>> | null | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!lk || v === null || v === undefined) continue
    const t = typeof v === 'string' ? v.trim() : String(v).trim()
    out[lk] = out[lk] && t ? `${out[lk]}, ${t}` : (out[lk] || t)
  }
  return out
}

const normalizeRoutePath = (value: string | null | undefined): string =>
  (value ?? '').split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase()

function isDynamicPathSegment(seg: string, prevSeg: string): boolean {
  if (/^v\d+$/i.test(seg)) return false
  return /^\d+$/.test(seg)
    || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)
    || /^[0-9a-f]{16,}$/i.test(seg)
    || (/^[a-z0-9]+(?:[-_][a-z0-9]+)+$/i.test(seg) && /\d/.test(seg))
    || /^[a-z]{1,8}\d+$/i.test(seg)
    || (ROUTE_COLLECTION_SEGMENT_RE.test(prevSeg) && !ROUTE_STATIC_ACTION_RE.test(seg))
}

function normalizeRouteTemplate(value: string | null | undefined): string {
  const path = normalizeRoutePath(value)
  if (!path) return ''
  const parts = path.split('/').filter(Boolean)
  return `/${parts.map((seg, i) => (isDynamicPathSegment(seg, i > 0 ? parts[i - 1]! : '') ? ':id' : seg)).join('/')}`
}

function queryTail(pathAndQuery: string | null | undefined): string {
  if (!pathAndQuery) return ''
  const qIdx = pathAndQuery.indexOf('?')
  return qIdx < 0 ? '' : (pathAndQuery.slice(qIdx + 1).split('#')[0] ?? '')
}

function extractRawQueryKeys(pathAndQuery: string | null | undefined): Set<string> {
  const keys = new Set<string>()
  const raw = queryTail(pathAndQuery)
  if (!raw) return keys
  for (const pair of raw.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    const rawKey = (eq >= 0 ? pair.slice(0, eq) : pair).trim().toLowerCase()
    if (rawKey) keys.add(rawKey)
  }
  return keys
}

function extractTopLevelBodyKeys(requestJson: unknown): { hasBody: boolean; keys: Set<string> } {
  if (requestJson === undefined || requestJson === null || requestJson === '') return { hasBody: false, keys: new Set() }
  let parsed: unknown = requestJson
  if (typeof requestJson === 'string') {
    const trimmed = requestJson.trim()
    if (!trimmed) return { hasBody: false, keys: new Set() }
    try { parsed = JSON.parse(trimmed) } catch { return { hasBody: true, keys: new Set() } }
  }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const keys = new Set(Object.keys(parsed as Record<string, unknown>).map(k => k.trim().toLowerCase()))
    return { hasBody: keys.size > 0, keys }
  }
  return { hasBody: true, keys: new Set() }
}

function parseQueryMap(pathAndQuery: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  const raw = queryTail(pathAndQuery)
  if (raw) for (const [k, v] of new URLSearchParams(raw).entries()) out[k.trim().toLowerCase()] = v
  return out
}

function collectBodyEntries(value: unknown, prefix = '', depth = 0, out: Record<string, string> = {}): Record<string, string> {
  if (depth > 4 || value === null || value === undefined) return out
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    if (prefix) out[prefix.toLowerCase()] = String(value)
    return out
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < Math.min(value.length, 16); i += 1) collectBodyEntries(value[i], `${prefix}[${i}]`, depth + 1, out)
  } else if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      collectBodyEntries(v, prefix ? `${prefix}.${k}` : k, depth + 1, out)
    }
  }
  return out
}

interface ExchangeStepShape {
  method: string; route?: string; pathAndQuery?: string; status: number | null
  actor: { handle?: string | null; role?: string | null; auth?: string }
  requestHeaders?: Readonly<Record<string, string>> | null; responseHeaders?: Readonly<Record<string, string>> | null
  requestJson?: unknown; body?: string; json?: unknown
}

function buildExchangeFromStep(
  id: string,
  step: ExchangeStepShape,
  extra?: Partial<ControlLegitimacyExchange>,
): ControlLegitimacyExchange {
  return {
    id,
    method: step.method,
    route: step.route ?? step.pathAndQuery ?? null,
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    status: step.status,
    actorHandle: step.actor.handle ?? null,
    actorRole: step.actor.role ?? null,
    actorAuth: step.actor.auth ?? null,
    requestHeaders: step.requestHeaders ?? null,
    responseHeaders: step.responseHeaders ?? null,
    requestJson: step.requestJson,
    body: step.body ?? null,
    json: step.json,
    wireCredentialProvenance: null,
    ...extra,
  }
}

/** Host transcript entry -> `ControlLegitimacyExchange`. */
export function transcriptEntryToControlExchange(entry: {
  exchangeId: string
  origin?: string | null
  sessionId?: string | null
  consumedCapabilityId?: string | null
  consumedCapabilities?: readonly string[]
  wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
  timestampMs?: number
  step: ExchangeStepShape
}): ControlLegitimacyExchange {
  return buildExchangeFromStep(entry.exchangeId, entry.step, {
    ...(entry.origin ? { origin: entry.origin } : {}),
    sessionId: entry.sessionId ?? null,
    consumedCapabilityId: entry.consumedCapabilityId ?? null,
    consumedCapabilities: entry.consumedCapabilities,
    ...(entry.timestampMs !== undefined ? { timestampMs: entry.timestampMs } : {}),
    wireCredentialProvenance: entry.wireCredentialProvenance ?? null,
  })
}

/** `ImpactStep` (+ optional host wire credential provenance) -> `ControlLegitimacyExchange`. */
export function impactStepToControlExchange(
  step: ExchangeStepShape & { id: string; origin?: string; actor: { handle: string | null; role: string | null; auth: string } },
  wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null,
): ControlLegitimacyExchange {
  return buildExchangeFromStep(step.id, step, {
    ...(step.origin ? { origin: step.origin } : {}),
    wireCredentialProvenance: wireCredentialProvenance ?? null,
  })
}

/** Return the first denied-control contract declared on an `OracleSpec`, if any. */
export function selectDeniedControlContract(spec: OracleSpec): OracleControlContract | null {
  for (const ctl of spec.controls) {
    const c = ctl.contract
    if (c && (c.mustBe === 'denied_401_or_403' || c.mustBe === 'denied_4xx')) return c
  }
  return null
}

/** True when an `OracleSpec` declares a denied negative-control contract. */
export const specDeclaresDeniedControl = (spec: OracleSpec): boolean => selectDeniedControlContract(spec) !== null

/** True when `entry` is a bare unauthenticated request with zero auth headers, cookies, or bypass params on `method + route`. */
export function isBareAnonymousAblationExchange(
  entry: ControlLegitimacyExchange,
  targetMethod: string,
  targetRoute: string,
): boolean {
  if ((entry.method ?? '').toUpperCase() !== targetMethod.toUpperCase()) return false
  if (normalizeRoutePath(entry.route ?? entry.pathAndQuery) !== normalizeRoutePath(targetRoute)) return false
  if (normalizedAuthHandle(entry.actorHandle) !== null) return false
  if (entry.sessionId || capsOf(entry).length > 0) return false
  const wp = entry.wireCredentialProvenance
  if (wp && (wp.authenticated || wp.authMutated || wp.session || wp.sources.length > 0 || wp.headerNames.length > 0
    || wp.callerAuthHeaderNames.length > 0 || wp.vaultHeaderNames.length > 0 || wp.cookieNames.length > 0)) {
    return false
  }
  const h = canonicalHeaderMap(entry.requestHeaders)
  if (h.cookie) return false
  if (Object.entries(h).some(([k, v]) => AUTH_OR_BYPASS_HEADER_RE.test(k) && v.length > 0)) return false
  if (Object.entries(parseQueryMap(entry.pathAndQuery)).some(([k, v]) => AUTH_BYPASS_PARAM_KEY_RE.test(k) && v.trim().length > 0)) return false
  return !Object.entries(collectBodyEntries(entry.requestJson)).some(([k, v]) => {
    const leaf = k.split('.').pop()?.replace(/\[\d+\]$/, '') ?? ''
    return AUTH_BYPASS_PARAM_KEY_RE.test(leaf) && v.trim().length > 0
  })
}

function checkProbeHostCredentialEscalation(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  const ctlHandle = normalizedAuthHandle(control.actorHandle), prbHandle = normalizedAuthHandle(probe.actorHandle)
  if (prbHandle !== null && prbHandle !== ctlHandle) {
    if (ctlHandle === null) {
      return `Normal authenticated persona "${probe.actorHandle}" crossing an unauthenticated 401 is standard login, not an authentication bypass.`
    }
    return authRej(`probe used a different authenticated persona ("${probe.actorHandle}" vs control "${control.actorHandle}"); `
      + 'switching personas is not an authentication bypass.')
  }
  if (authRoleRank(probe.actorRole) > authRoleRank(control.actorRole)) {
    return authRej(`probe carried higher role privileges ("${probe.actorRole}" vs control "${control.actorRole ?? 'none'}"); `
      + 'normal RBAC is not an authentication bypass.')
  }
  const ctlCaps = new Set(capsOf(control))
  if (capsOf(probe).some(cap => !ctlCaps.has(cap))) {
    return authRej('probe carried a host-sealed capability that the control lacked (authenticated session reuse is not an authentication bypass).')
  }
  const ctlHeaders = canonicalHeaderMap(control.requestHeaders), prbHeaders = canonicalHeaderMap(probe.requestHeaders)
  if (Object.entries(prbHeaders).some(([k, v]) => SEALED_OR_VAULT_MARKER_RE.test(v) && ctlHeaders[k] !== v)) {
    return authRej('probe carried a sealed capability or vault credential header that the control lacked.')
  }
  if (prbHeaders.cookie && prbHeaders.cookie !== ctlHeaders.cookie) {
    return authRej('probe carried a session cookie that the control lacked (session-jar authentication is not an authentication bypass).')
  }
  const ctlSessionId = control.sessionId ?? control.wireCredentialProvenance?.session ?? null
  const prbSessionId = probe.sessionId ?? probe.wireCredentialProvenance?.session ?? null
  if (prbSessionId && prbSessionId !== ctlSessionId) {
    return authRej('probe used an authenticated session jar that the control lacked.')
  }
  const ctlWire = control.wireCredentialProvenance, prbWire = probe.wireCredentialProvenance
  if (prbWire) {
    const ctlSources = new Set(ctlWire?.sources ?? [])
    const ctlVaultHeaders = toLowerSet(ctlWire?.vaultHeaderNames)
    const ctlVaultCookies = toLowerSet(ctlWire?.vaultCookieNames)
    const ctlJarCookies = toLowerSet(ctlWire?.jarCookieNames)
    const ctlWireCookies = toLowerSet(ctlWire?.cookieNames)
    const prbWireHandle = normalizedAuthHandle(prbWire.personaHandle)
    const ctlWireHandle = normalizedAuthHandle(ctlWire?.personaHandle ?? control.actorHandle)
    if (prbWire.sources.includes('persona_vault') || prbWire.vaultHeaderNames.length > 0
      || prbWire.vaultCookieNames.length > 0 || prbWireHandle !== null) {
      if (!ctlSources.has('persona_vault') || (prbWireHandle !== null && prbWireHandle !== ctlWireHandle)
        || prbWire.vaultHeaderNames.some(h => !ctlVaultHeaders.has(h.toLowerCase()))
        || prbWire.vaultCookieNames.some(c => !ctlVaultCookies.has(c.toLowerCase()))) {
        return `${wireRej('carried host persona-vault credentials')} (normal authentication is not an authentication bypass).`
      }
    }
    if (prbWire.sources.includes('session_jar') || prbWire.jarCookieNames.length > 0 || prbWire.session) {
      if ((prbWire.session && prbWire.session !== ctlSessionId)
        || prbWire.jarCookieNames.some(c => !ctlJarCookies.has(c.toLowerCase()))
        || (prbWire.sources.includes('session_jar') && !ctlSources.has('session_jar'))) {
        return `${wireRej('carried session-jar credentials')} (session-jar authentication is not an authentication bypass).`
      }
    }
    if (prbWire.sources.includes('ephemeral_observed') && !ctlSources.has('ephemeral_observed')) {
      return `${wireRej('replayed host-observed ephemeral credentials')}.`
    }
    if (prbWire.cookieNames.some(c => !ctlWireCookies.has(c.toLowerCase()))) {
      return `${wireRej('transmitted cookie(s) on the wire')}.`
    }
  }
  return checkPriorIssuedLoginToken(control, probe, ctlHeaders, prbHeaders, allEntries)
}

function checkPriorIssuedLoginToken(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
  prbHeaders: Record<string, string>,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  if (allEntries.length === 0) return null
  const candidateTokens = new Set<string>()
  const addCandidate = (raw: string | undefined) => {
    if (!raw) return
    const stripped = raw.replace(/^(?:Bearer|Token|Basic|ApiKey)\s+/i, '').trim()
    if (stripped.length >= 12) candidateTokens.add(stripped)
  }
  for (const [k, v] of Object.entries(prbHeaders)) {
    if (k !== 'cookie' && AUTH_OR_BYPASS_HEADER_RE.test(k) && v !== ctlHeaders[k]) addCandidate(v)
  }
  const ctlQuery = parseQueryMap(control.pathAndQuery)
  for (const [k, v] of Object.entries(parseQueryMap(probe.pathAndQuery))) if (v !== ctlQuery[k]) addCandidate(v)
  const ctlBody = collectBodyEntries(control.requestJson)
  for (const [k, v] of Object.entries(collectBodyEntries(probe.requestJson))) if (v !== ctlBody[k]) addCandidate(v)
  if (candidateTokens.size === 0) return null
  for (const prior of allEntries) {
    if (prior.id === probe.id || prior.id === control.id || !is2xxStatus(prior.status)) continue
    const priorBody = typeof prior.body === 'string' ? prior.body : prior.json !== undefined ? JSON.stringify(prior.json) : ''
    const priorRespHeaders = Object.values(prior.responseHeaders ?? {}).join('\n')
    for (const rawToken of candidateTokens) {
      if (priorBody.includes(rawToken) || priorRespHeaders.includes(rawToken)) {
        return 'Auth bypass rejected: probe used a credential issued by a prior 2xx login/token exchange in the host transcript '
          + '(normal authentication, not a bypass).'
      }
    }
  }
  return null
}

function isAllowedExtraControlKey(key: string, allowed: ReadonlySet<string>): boolean {
  return (allowed.has('signature_or_scope') && SIG_OR_SCOPE_PARAM_RE.test(key))
    || (allowed.has('persona_or_tenant') && TENANT_OR_PRINCIPAL_PARAM_RE.test(key))
    || (allowed.has('role_privilege') && ROLE_PARAM_RE.test(key))
}

function hasSharedSealedCapability(control: ControlLegitimacyExchange, probe: ControlLegitimacyExchange): boolean {
  const ctlCaps = new Set(capsOf(control))
  return ctlCaps.size > 0 && capsOf(probe).some(cap => ctlCaps.has(cap))
}

function checkControlContractParity(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange | null | undefined,
  contract: OracleControlContract,
): string | null {
  const normCarrier = (ex: ControlLegitimacyExchange) => normalizeRequestCarrier({
    pathAndQuery: ex.pathAndQuery ?? ex.route ?? null,
    requestJson: ex.requestJson,
    requestHeaders: ex.requestHeaders ?? null,
  }, { strictJson: true })
  const ctlCarrier = normCarrier(control)
  const prbCarrier = probe ? normCarrier(probe) : null
  if (ctlCarrier.malformedEscape && !(prbCarrier?.malformedEscape)) {
    return r317(`control carries malformed request encoding/JSON (${ctlCarrier.malformedReason ?? 'malformed_carrier'}) `
      + 'absent from the probe (self-sabotaged control).')
  }
  const isDeniedStatus = typeof control.status === 'number' && control.status >= 400 && control.status < 500
  if (!probe || !isDeniedStatus) return null

  const allowed = new Set<string>(contract.differsOnlyIn)
  const differsStr = contract.differsOnlyIn.join(', ')
  const isCapCrossSurfaceRevocation = contract.role === 'denied_revoked'
    && isHttpAuthDenied(control.status)
    && hasSharedSealedCapability(control, probe)

  const ctlMethod = (control.method ?? '').trim().toUpperCase()
  const prbMethod = (probe.method ?? '').trim().toUpperCase()
  const isLegitDeniedReadForMutatingProbe = contract.role === 'denied_unauthorized'
    && (isHttpDeniedOrNotFound(control.status) || control.status === 405)
    && (ctlMethod === 'GET' || ctlMethod === 'HEAD')
    && (prbMethod === 'POST' || prbMethod === 'PUT' || prbMethod === 'PATCH' || prbMethod === 'DELETE')
  if (ctlMethod && prbMethod && ctlMethod !== prbMethod && !isLegitDeniedReadForMutatingProbe && !isCapCrossSurfaceRevocation) {
    return r317(`denied control method "${ctlMethod}" differs from probe method "${prbMethod}", which is outside contract.differsOnlyIn (${differsStr}).`)
  }

  const ctlRouteRaw = control.route ?? control.pathAndQuery, prbRouteRaw = probe.route ?? probe.pathAndQuery
  if (ctlRouteRaw && prbRouteRaw && !isCapCrossSurfaceRevocation) {
    const normR = contract.role === 'denied_unauthenticated' ? normalizeRoutePath : normalizeRouteTemplate
    const ctlRoute = normR(ctlRouteRaw), prbRoute = normR(prbRouteRaw)
    const isSameCollectionBatch = isLegitDeniedReadForMutatingProbe && ctlRoute.endsWith('/:id') && ctlRoute.length > 5
      && prbRoute.startsWith(`${ctlRoute.slice(0, -4)}/`) && /^\/(?:batch|bulk)$/.test(prbRoute.slice(ctlRoute.length - 4))
    const routeMatches = ctlRoute === prbRoute || isSameCollectionBatch
      || (isLegitDeniedReadForMutatingProbe && ctlRoute.length > 1 && prbRoute.startsWith(`${ctlRoute}/`))
    if (ctlRoute && prbRoute && !routeMatches) {
      return r317(`denied control route "${ctlRoute}" does not match probe route "${prbRoute}" (outside contract.differsOnlyIn: ${differsStr}).`)
    }
    // RT-authz #3 (+R3-05 review: `?id=A` denied, `?id=B` served): one principal denied on an object, served a sibling: not crossed.
    const ctlPath = normalizeRoutePath(control.pathAndQuery ?? control.route), prbPath = normalizeRoutePath(probe.pathAndQuery ?? probe.route)
    const who = normalizedAuthHandle(control.actorHandle), swap = swapsQueryObjectId(control.pathAndQuery, probe.pathAndQuery)
    if (who && who === normalizedAuthHandle(probe.actorHandle) && ctlRoute === prbRoute && (ctlPath !== prbPath || swap)) {
      return r317(`same principal denied on "${control.pathAndQuery ?? ctlPath}" was served sibling object "${probe.pathAndQuery ?? prbPath}" (not crossed)`)
    }
  }

  const prbQueryKeys = extractRawQueryKeys(probe.pathAndQuery ?? probe.route)
  const extraQueryKeys = [...extractRawQueryKeys(control.pathAndQuery ?? control.route)].filter(
    k => !prbQueryKeys.has(k) && !isAllowedExtraControlKey(k, allowed),
  )
  if (extraQueryKeys.length > 0) {
    return r317(`denied control adds extraneous query parameter(s) [${extraQueryKeys.join(', ')}] `
      + `absent from the probe (outside contract.differsOnlyIn: ${differsStr}).`)
  }

  if (!allowed.has('request_payload') && !allowed.has('signature_or_scope')) {
    const ctlBody = extractTopLevelBodyKeys(control.requestJson), prbBody = extractTopLevelBodyKeys(probe.requestJson)
    if (ctlBody.hasBody && !prbBody.hasBody) {
      return r317(`denied control carries a request body absent from the probe (outside contract.differsOnlyIn: ${differsStr}).`)
    }
    if (ctlBody.keys.size > 0) {
      const extraBodyKeys = [...ctlBody.keys].filter(k => !prbBody.keys.has(k) && !isAllowedExtraControlKey(k, allowed))
      if (extraBodyKeys.length > 0) {
        return r317(`denied control adds extraneous request body field(s) [${extraBodyKeys.join(', ')}] `
          + `absent from the probe (outside contract.differsOnlyIn: ${differsStr}).`)
      }
    }
  }
  return null
}

function checkControlSelfSabotage(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange | null | undefined,
  contract: OracleControlContract,
  boundaryClass?: 'auth' | 'access' | 'mfa' | 'other',
): string | null {
  const ctlHeaders = canonicalHeaderMap(control.requestHeaders), prbHeaders = canonicalHeaderMap(probe?.requestHeaders)
  const ctlWire = control.wireCredentialProvenance, prbWire = probe?.wireCredentialProvenance
  if (Object.values(ctlHeaders).some(v => SYNTH_INVALID_CRED_RE.test(v)) || (Boolean(ctlWire?.authMutated) && contract.role !== 'denied_tampered')) {
    return sabotage('synthetic invalid credentials are allowed strictly on the probe arm and never as a negative control')
  }
  const parityErr = checkControlContractParity(control, probe, contract)
  if (parityErr) return parityErr
  if (!(contract.role === 'denied_unauthenticated' || boundaryClass === 'auth' || boundaryClass === 'mfa') || !probe) return null

  for (const [k, v] of Object.entries(ctlHeaders)) {
    if (!v) continue
    if (k === 'cookie') {
      if (!(prbHeaders.cookie ?? '').trim()) return sabotage('control carried a cookie absent from the probe')
      continue
    }
    if (AUTH_OR_BYPASS_HEADER_RE.test(k) && !(prbHeaders[k] ?? '').trim()) {
      return sabotage('control carried an extra auth header absent from the probe')
    }
  }
  if (ctlWire) {
    const prbCallerHeaders = toLowerSet(prbWire?.callerAuthHeaderNames)
    const prbAllHeaderKeys = new Set(Object.keys(prbHeaders).filter(k => (prbHeaders[k] ?? '').length > 0))
    if (ctlWire.callerAuthHeaderNames.some(h => {
      const lh = h.toLowerCase()
      return lh !== 'cookie' && !prbCallerHeaders.has(lh) && !prbAllHeaderKeys.has(lh)
    })) return wireSabotage('an extra caller auth header')
    const prbVaultHeaders = toLowerSet(prbWire?.vaultHeaderNames)
    if (ctlWire.vaultHeaderNames.some(h => !prbVaultHeaders.has(h.toLowerCase()))) return wireSabotage('a vault auth header')
    const prbWireCookies = toLowerSet(prbWire?.cookieNames)
    if (ctlWire.cookieNames.some(c => !prbWireCookies.has(c.toLowerCase())) && !(prbHeaders.cookie ?? '').trim()) {
      return wireSabotage('a cookie')
    }
  }
  if (normalizedAuthHandle(control.actorHandle) !== null && normalizedAuthHandle(probe.actorHandle) === null) {
    return sabotage('control carried an authenticated persona that the anonymous probe lacked')
  }
  if ((control.sessionId ?? ctlWire?.session ?? null) && !(probe.sessionId ?? prbWire?.session ?? null)) {
    return sabotage('control carried a session jar that the probe lacked')
  }
  return null
}

function checkAnonymousAblation(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  const probeHeaders = canonicalHeaderMap(probe.requestHeaders), wp = probe.wireCredentialProvenance
  const probeHasHostBaseAuth = Boolean(
    normalizedAuthHandle(probe.actorHandle) !== null || probeHeaders.cookie || probe.sessionId || wp?.session
    || wp?.sources.some(s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed')
    || (wp?.vaultHeaderNames.length ?? 0) > 0 || (wp?.vaultCookieNames.length ?? 0) > 0 || (wp?.jarCookieNames.length ?? 0) > 0,
  )
  if (probeHasHostBaseAuth) return null
  const method = (probe.method ?? '').toUpperCase(), route = normalizeRoutePath(probe.route ?? probe.pathAndQuery)
  if (!method || !route) return null
  if (allEntries.some(e => evaluateOriginParity(e, probe).ok && isBareAnonymousAblationExchange(e, method, route) && is2xxStatus(e.status))) {
    return 'Auth bypass rejected (R4-H-7): a bare anonymous ablation request on the same route succeeded with 2xx '
      + '(endpoint is permit-all/public, not an authentication bypass).'
  }
  const hasDeniedAblation = (evaluateOriginParity(control, probe).ok && isBareAnonymousAblationExchange(control, method, route))
    || allEntries.some(e => evaluateOriginParity(e, probe).ok && isBareAnonymousAblationExchange(e, method, route) && isHttpAuthDenied(e.status))
  if (!hasDeniedAblation) {
    return 'Auth bypass rejected (R4-H-7): missing denied (401/403) bare anonymous ablation arm '
      + '(the probe minus its bypass element must be denied without credentials).'
  }
  return null
}

/** Single spec-driven control-legitimacy stage (`R3-17`). */
export function assertLegitimateControl(input: ControlLegitimacyInput): ControlLegitimacyResult {
  const contract = selectDeniedControlContract(input.spec)
  const make = (ok: boolean, rejectedBy: string | null, reason: string): ControlLegitimacyResult => ({
    ok, executed: true, specId: input.spec.id, contractRole: contract?.role ?? null, rejectedBy, reason,
  })
  if (!contract) return make(true, null, 'Spec does not declare a denied-control contract.')

  if (input.probe) {
    const parity = evaluateOriginParity(input.control, input.probe)
    if (!parity.ok) return make(false, parity.rejectedBy, parity.reason)
  }

  if (input.control.status === 404 && input.allEntries?.length) {
    const toEntry = (ex: ControlLegitimacyExchange): HydratableEntry => ({
      exchangeId: ex.id,
      ...(typeof ex.timestampMs === 'number' ? { timestampMs: ex.timestampMs } : {}),
      ...(ex.origin ? { origin: ex.origin } : {}),
      step: {
        arm: '', method: ex.method ?? 'GET', status: ex.status ?? null, actor: {},
        ...(ex.route ? { route: ex.route } : {}),
        ...(ex.pathAndQuery ? { pathAndQuery: ex.pathAndQuery } : {}),
        ...(ex.body != null ? { body: ex.body } : {}),
        ...(ex.json !== undefined ? { json: ex.json } : {}),
        responseHeaders: (ex.responseHeaders ?? null) as Record<string, string> | null,
      },
    })
    if (isPreCreationNonexistenceControl(toEntry(input.control), undefined, input.allEntries.map(toEntry))) {
      return make(false, 'pre_creation_nonexistence_404',
        `Control legitimacy rejected (R4-H-5): 404 control "${input.control.id}" is not provably after the in-chain creation `
        + 'of its entity and proves nonexistence, not authorization denial.')
    }
  }

  const sabotageErr = checkControlSelfSabotage(input.control, input.probe, contract, input.boundaryClass)
  if (sabotageErr) return make(false, 'self_sabotaged_control', sabotageErr)

  const controlIsDenied = typeof input.control.status !== 'number' || (input.control.status >= 400 && input.control.status < 500)
  if (contract.role === 'denied_unauthenticated' && input.probe && input.boundaryClass !== 'access' && controlIsDenied) {
    const escalationErr = checkProbeHostCredentialEscalation(input.control, input.probe, input.allEntries ?? [])
    if (escalationErr) return make(false, 'probe_host_credential_escalation', escalationErr)
    if (input.requireAnonymousAblation && input.allEntries) {
      const ablationErr = checkAnonymousAblation(input.control, input.probe, input.allEntries)
      if (ablationErr) return make(false, 'missing_anonymous_ablation', ablationErr)
    }
  }
  return make(true, null, 'Control satisfies spec control-legitimacy contract.')
}

function hydratableEntryToImpactStep(e: HydratableEntry): ImpactStep {
  const rawAuth = e.step.actor.auth, rawArm = e.step.arm
  const rl = (e.step.actor.role ?? '').trim().toLowerCase()
  const auth = rawAuth === 'cookie' || rawAuth === 'bearer' || rawAuth === 'header' ? rawAuth : 'unknown'
  const arm: ImpactStep['arm'] = rawArm === 'control' || rawArm === 'probe' || rawArm === 'setup' || rawArm === 'cleanup' ? rawArm : 'probe'
  return {
    id: e.exchangeId, ...(e.origin ? { origin: e.origin } : {}), arm,
    method: e.step.method, ...(e.step.route !== undefined ? { route: e.step.route } : {}),
    ...(e.step.pathAndQuery !== undefined ? { pathAndQuery: e.step.pathAndQuery } : {}), status: e.step.status,
    actor: {
      handle: e.step.actor.handle ?? null,
      role: Object.hasOwn(ROLE_LOCAL_MAP, rl) ? ROLE_LOCAL_MAP[rl]! : null,
      tenant: e.step.actor.tenant ?? null, auth, sameSite: null,
    },
    ...(e.step.json !== undefined ? { json: e.step.json } : {}),
    ...(e.step.body !== undefined ? { body: e.step.body } : {}),
    ...(e.step.requestJson !== undefined ? { requestJson: e.step.requestJson } : {}),
    requestHeaders: e.step.requestHeaders ?? null, responseHeaders: e.step.responseHeaders ?? null,
  }
}

/** Extract denied control(s), primary probe, and full transcript steps for a hydrated v8 family input (`R3-17`). */
export function extractV8KernelStageContext(
  family: V8OracleFamilyId,
  hydrated: Record<string, unknown>,
  idx: HydratableTranscriptIndex,
): {
  controls: ControlLegitimacyExchange[]
  probe: ControlLegitimacyExchange | null
  probeStep: ImpactStep | null
  allSteps: ImpactStep[]
  allExchanges: ControlLegitimacyExchange[]
} {
  const entryFromObj = (val: unknown): HydratableEntry | undefined => {
    if (!val || typeof val !== 'object' || Array.isArray(val)) return undefined
    const id = (val as { id?: unknown }).id
    return typeof id === 'string' ? idx.entriesById.get(id) : undefined
  }
  const entryFromField = (field: string): HydratableEntry | undefined => entryFromObj(hydrated[field])

  const controlEntries: HydratableEntry[] = []
  let probeEntry: HydratableEntry | undefined
  if (family === 'dual_tenant_abac') {
    for (const f of ['sourceControlDenied', 'baselineDeniedControl', 'singleForeignControlDenied']) {
      const e = entryFromField(f); if (e) controlEntries.push(e)
    }
    probeEntry = entryFromField('bledAccess') ?? entryFromField('transferRecord')
      ?? entryFromField('batchRequest') ?? entryFromField('postTransferReadback')
  } else if (family === 'temporal_revocation') {
    const c = entryFromField('primaryDeniedCheck'); if (c) controlEntries.push(c)
    probeEntry = entryFromField('secondarySuccess')
  } else if (family === 'cryptographic_scope_replay') {
    const c = entryFromField('tamperedSignatureControl'); if (c) controlEntries.push(c)
    probeEntry = entryFromField('replayedAcceptance')
  } else if (family === 'cross_surface_pivot') {
    const ti = hydrated.terminalImpact
    if (ti && typeof ti === 'object' && !Array.isArray(ti)) probeEntry = entryFromObj((ti as Record<string, unknown>).postImpactReadback)
    const hops = Array.isArray(hydrated.hops) ? hydrated.hops : []
    if (!probeEntry && hops.length > 0) {
      const last = hops[hops.length - 1]
      if (last && typeof last === 'object') probeEntry = entryFromObj((last as Record<string, unknown>).record)
    }
    const seen = new Set<string>()
    const pre = entryFromField('preChainControlDenied')
    if (pre) { seen.add(pre.exchangeId); controlEntries.push(pre) }
    for (const e of idx.entriesById.values()) {
      if (e.step.arm === 'control' && !seen.has(e.exchangeId)) { seen.add(e.exchangeId); controlEntries.push(e) }
    }
  }

  const allEntries = [...idx.entriesById.values()]
  return {
    controls: controlEntries.map(transcriptEntryToControlExchange),
    probe: probeEntry ? transcriptEntryToControlExchange(probeEntry) : null,
    probeStep: probeEntry ? hydratableEntryToImpactStep(probeEntry) : null,
    allSteps: allEntries.map(hydratableEntryToImpactStep),
    allExchanges: allEntries.map(transcriptEntryToControlExchange),
  }
}

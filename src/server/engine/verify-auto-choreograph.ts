/**
 * V10 Accelerator #1 — Host-Driven 1-Call Auto-Choreography inside `verify_chain`.
 *
 * Invoked ONLY on a first-pass recoverable structural reject from the direct-oracle
 * `intra_tenant_rbac_bfla` or `tenancy_canary` path in `option7-tools.ts`. Never bypasses or
 * weakens any confirmation-kernel invariant: it executes at most one bounded pass (<= 5 real
 * host-brokered HTTP exchanges via `ctx.deps.transport`, scope-checked and recorded in
 * `broker_exchanges` / `ctx.exchanges`) to supply missing differential controls/readbacks in
 * strict kernel sequence order, then re-runs the exact same kernel verifier once.
 */
import { decodeProtocolRequest, decodeProtocolResponse, type ProtocolTransport } from '../protocol/index.ts'
import { classifyMissingFactSlot, type MissingFactSlot } from '../verify/adjudicator/transcript-adjudicator.ts'
import type { LiveTenancyOracleId, VerifyChainOracleHints } from '../verify/inline/live-tenancy-verifier.ts'
import type { CrownJewelAsset, SecurityInvariant } from './asset-triage.ts'
import { personaAllowsOrigin } from './broker-policy.ts'
import type { BrokerExchangeRecord, CompiledReplayDraft } from './causal-autocompiler.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { Option7EngineDeps, Option7VerifyRequest, Option7VerifyVerdict } from './option7-coordinator.ts'
import type { GridPrincipal } from './proxy-grid.ts'

export const MAX_AUTO_CHOREOGRAPH_EXCHANGES = 5

export type AutoChoreographRejectKind =
  | 'rbac_missing_privileged_control' | 'rbac_missing_readback' | 'rbac_missing_anon'
  | 'tenancy_victim_unbound' | 'tenancy_missing_baseline' | 'tenancy_missing_anon' | 'tenancy_missing_after_readback'

export interface AutoChoreographToolContext {
  readonly deps: Option7EngineDeps
  readonly exchanges: readonly BrokerExchangeRecord[]
  readonly allowedOrigins: readonly string[]
  invalidateOriginGets(origin: string): void
  recordExchange(input: {
    origin: string; method: string; path: string; status: number; query?: Record<string, string>
    headers?: Record<string, string>; body?: string; principalId?: string; hostExchangeId?: string
  }): string
  resolveHostExchangeId(exchangeId: string): string
  markExchangeVerified(exchangeId: string): void
}

export interface AutoChoreographDirectOracleInput {
  readonly ctx: AutoChoreographToolContext; readonly asset: CrownJewelAsset; readonly invariant: SecurityInvariant
  readonly oracle: LiveTenancyOracleId; readonly termEx: BrokerExchangeRecord; readonly draft: CompiledReplayDraft
  readonly oracleHints: VerifyChainOracleHints; readonly firstVerdict: Option7VerifyVerdict
  readonly buildDraft: (ex: BrokerExchangeRecord, forced: boolean) => CompiledReplayDraft
  readonly isRunStop: (err: unknown) => boolean
}

export interface AutoChoreographDirectOracleResult {
  readonly choreographed: boolean; readonly steps: readonly string[]; readonly exchangesSent: number
  readonly verdict: Option7VerifyVerdict; readonly termEx: BrokerExchangeRecord; readonly draft: CompiledReplayDraft
}

interface SentStep {
  readonly exchangeId: string; readonly hostExchangeId: string; readonly status: number; readonly record: BrokerExchangeRecord
}

const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0, readonly: 0, viewer: 0, member: 1, user: 1, editor: 2, manager: 2, billing: 2, admin: 3, owner: 4, superadmin: 5,
})
const ROLE_ORDER: readonly string[] = ['superadmin', 'owner', 'admin', 'billing', 'manager', 'editor', 'member', 'user', 'viewer', 'readonly', 'guest']
const PUBLIC_TENANTS: ReadonlySet<string> = new Set(['', 'anon', 'anonymous', 'public', 'unauthenticated', 'unresolved', 'unknown', 'none', 'null'])
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const FORBIDDEN_REPLAY_HEADERS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization', 'cookie', 'content-length'])
const PRIVILEGED_ENUM_ROLES: ReadonlySet<string> = new Set(['owner', 'admin', 'superadmin', 'manager', 'editor', 'billing'])
const SELF_PROFILE_PATH_RE = /(?:^|\/)(?:me|self|profile|account|session|membership|settings|viewer)(?:\/|$)/i
const PRIV_SIBLING_ROUTE_RE = /(?:admin|owner|audit|billing|settings|secrets?|keys?|logs?|roles?|invites?)/i
const ACTION_LEAF_SEGMENTS: ReadonlySet<string> = new Set([
  'rotate', 'update', 'create', 'delete', 'remove', 'invite', 'revoke', 'enable', 'disable', 'reset',
  'set', 'change', 'assign', 'promote', 'approve', 'cancel', 'archive', 'suspend', 'activate', 'trigger', 'sync', 'import', 'export',
])
const SKIP_MARKER_KEYS: ReadonlySet<string> = new Set([
  'id', 'orgid', 'tenantid', 'userid', 'projectid', 'workspaceid', 'teamid', 'action', 'type', 'method', 'op', 'operationname', 'query',
])
const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/
const HOST_MARKER_GLOBAL_RE = /\b(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}\b/g
const DELETE_EFFECT_RE = /(?:delete|destroy|purge|remove)/i
const OWNER_REMOVE_OR_DELETE_RE = /(?:delete|destroy|purge|remove|owner|member|collaborat|invite|membership)/i
const FREETEXT_MARKER_KEY_RE = /(?:marker|label|note|description|title|name|config|domain|email|url|webhook|setting|value|secret|token|key)/i
const EFFECT_MARKER_KEY_RE = /(?:plan|billing|invoice|subscription|sso|saml|oidc|idp|role|member|invite)/i
const TOKEN_BOUNDARY_RE = /[^a-z0-9]+/

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isAnon = (id: string | null | undefined): boolean => { const v = norm(id); return v === '' || v === 'anon' || v === 'anonymous' }
const isNamedTenant = (t: string | null | undefined): boolean => { const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v) }
const basePathOf = (raw: string): string => ((raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')
const isOkStatus = (step: SentStep | null): step is SentStep => step !== null && step.status >= 200 && step.status < 300

function parentPathOf(rawPath: string): string | null {
  const segs = basePathOf(rawPath).split('/').filter(Boolean)
  return segs.length > 1 ? `/${segs.slice(0, -1).join('/')}` : null
}

function principalRoleRank(p: GridPrincipal): number {
  const direct = norm(p.role)
  if (direct && Object.prototype.hasOwnProperty.call(ROLE_RANK, direct)) return ROLE_RANK[direct]!
  const tokens = new Set([...direct.split(TOKEN_BOUNDARY_RE), ...norm(p.id).split(TOKEN_BOUNDARY_RE)])
  for (const r of ROLE_ORDER) if (tokens.has(r)) return ROLE_RANK[r]!
  return p.privilegeTier === 'high' ? 3 : p.privilegeTier === 'mid' ? 2 : p.privilegeTier === 'low' ? 1 : -1
}

interface ReadbackStepSpec {
  readonly method: string
  readonly path: string
  readonly headers: Record<string, string>
  readonly body?: string
  readonly query?: Record<string, string>
}

interface ResolvedReadbackPlan {
  readonly primary: ReadbackStepSpec
  readonly alt: ReadbackStepSpec | null
  readonly knownGet: boolean
}

function classifyRecoverableReject(oracle: LiveTenancyOracleId, reason: string): AutoChoreographRejectKind | null {
  const slot: MissingFactSlot | null = classifyMissingFactSlot(oracle, undefined, reason)
  if (!slot) return null
  if (oracle === 'intra_tenant_rbac_bfla') {
    if (slot === 'privileged_control') return 'rbac_missing_privileged_control'
    if (slot === 'before_after_readback') return 'rbac_missing_readback'
    if (slot === 'anon_denied_control') return 'rbac_missing_anon'
    return null
  }
  if (slot === 'attacker_baseline') return 'tenancy_missing_baseline'
  if (slot === 'victim_anchor') return 'tenancy_victim_unbound'
  if (slot === 'anon_denied_control') return 'tenancy_missing_anon'
  if (slot === 'after_readback') return 'tenancy_missing_after_readback'
  return null
}

function findSameTenantHigherRole(ctx: AutoChoreographToolContext, probePersona: string, origin: string): GridPrincipal | null {
  const probe = ctx.deps.principals.find(p => norm(p.id) === norm(probePersona))
  if (!probe || !isNamedTenant(probe.tenantId)) return null
  const probeTenant = norm(probe.tenantId), probeRank = principalRoleRank(probe)
  return ctx.deps.principals
    .filter(p => !isAnon(p.id) && norm(p.id) !== norm(probe.id) && p.authState !== 'revoked'
      && norm(p.tenantId) === probeTenant && principalRoleRank(p) > probeRank && personaAllowsOrigin(p.originAllowlist, origin))
    .sort((a, b) => principalRoleRank(b) - principalRoleRank(a))[0] ?? null
}

function findCrossTenantVictim(ctx: AutoChoreographToolContext, probePersona: string, origin: string, ownerExchangeId?: string): GridPrincipal | null {
  const probeTenant = norm(ctx.deps.principals.find(p => norm(p.id) === norm(probePersona))?.tenantId)
  if (ownerExchangeId) {
    const ownerEx = ctx.exchanges.find(ex => ex.exchangeId === ownerExchangeId || ctx.resolveHostExchangeId(ex.exchangeId) === ownerExchangeId)
    const p = ownerEx?.personaId ? ctx.deps.principals.find(x => norm(x.id) === norm(ownerEx.personaId)) : undefined
    if (p && !isAnon(p.id) && p.authState !== 'revoked' && isNamedTenant(p.tenantId) && norm(p.tenantId) !== probeTenant && personaAllowsOrigin(p.originAllowlist, origin)) return p
  }
  return ctx.deps.principals
    .filter(p => !isAnon(p.id) && norm(p.id) !== norm(probePersona) && p.authState !== 'revoked'
      && isNamedTenant(p.tenantId) && (!probeTenant || norm(p.tenantId) !== probeTenant) && personaAllowsOrigin(p.originAllowlist, origin))
    .sort((a, b) => principalRoleRank(b) - principalRoleRank(a))[0] ?? null
}

function exchangeToReadbackSpec(ex: BrokerExchangeRecord): ReadbackStepSpec {
  const m = ex.method.toUpperCase()
  const body = serializeBody(ex.body)
  const headers = sanitizeHeaders(ex.headers, m === 'GET', body !== undefined && body.trim().startsWith('{'))
  return {
    method: m,
    path: ex.path,
    headers,
    ...(body !== undefined ? { body } : {}),
    ...(ex.query ? { query: { ...ex.query } } : {}),
  }
}

function isOkReadExchange(ex: BrokerExchangeRecord, originLc: string): boolean {
  if (norm(ex.origin) !== originLc || ex.status < 200 || ex.status >= 300) return false
  const body = serializeBody(ex.body)
  const decReq = decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}), ...(ex.headers ? { headers: ex.headers } : {}), ...(body !== undefined ? { body } : {}) })
  if (!decReq.isReadOperation) return false
  const decRes = decodeProtocolResponse(decReq, { status: ex.status, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}), ...(ex.responseBody !== undefined ? { body: ex.responseBody } : {}), ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}) })
  return decRes.outcome === 'ok'
}

function resolveReadbackPaths(
  ctx: AutoChoreographToolContext,
  asset: CrownJewelAsset,
  termEx: BrokerExchangeRecord,
  transport: ProtocolTransport,
): ResolvedReadbackPlan | null {
  const originLc = norm(termEx.origin), exact = basePathOf(termEx.path), parent = parentPathOf(exact)
  const leaf = exact.split('/').filter(Boolean).at(-1)?.toLowerCase() ?? ''
  const getHdrs = sanitizeHeaders(termEx.headers, true, false)
  const mkGet = (p: string): ReadbackStepSpec => ({ method: 'GET', path: p, headers: getHdrs })
  const isOkGet = (ex: BrokerExchangeRecord): boolean => norm(ex.origin) === originLc && ex.method.toUpperCase() === 'GET' && ex.status >= 200 && ex.status < 300
  const exactGet = [...ctx.exchanges].reverse().find(ex => isOkGet(ex) && basePathOf(ex.path) === exact)
  if (exactGet) return { primary: mkGet(exactGet.path), alt: parent ? mkGet(parent) : null, knownGet: true }
  const parentGet = parent ? [...ctx.exchanges].reverse().find(ex => isOkGet(ex) && basePathOf(ex.path) === parent) : undefined
  if (parentGet) return { primary: mkGet(parentGet.path), alt: mkGet(exact), knownGet: true }

  // Protocol-aware readback resolution across GraphQL, tRPC, Next.js Server Actions, JSON-RPC, and form/REST.
  if (transport !== 'rest') {
    const sameTransportRead = [...ctx.exchanges].reverse().find(ex => {
      if (!isOkReadExchange(ex, originLc)) return false
      const dec = decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, ...(ex.headers ? { headers: ex.headers } : {}), ...(ex.body !== undefined ? { body: serializeBody(ex.body) } : {}) })
      return dec.transport === transport
    })
    if (sameTransportRead) {
      return { primary: exchangeToReadbackSpec(sameTransportRead), alt: mkGet(exact), knownGet: true }
    }
    const anyPriorRead = [...ctx.exchanges].reverse().find(ex => isOkReadExchange(ex, originLc))
    if (anyPriorRead) {
      return { primary: exchangeToReadbackSpec(anyPriorRead), alt: mkGet(exact), knownGet: true }
    }
    if (transport === 'next-action') {
      return { primary: mkGet(exact), alt: parent ? mkGet(parent) : null, knownGet: false }
    }
    if (transport === 'trpc') {
      const trpcRoute = [...asset.routes, ...ctx.deps.routes].find(r => norm(r.origin) === originLc && r.method.toUpperCase() === 'GET' && r.pathTemplate.toLowerCase().includes('/trpc/'))
      if (trpcRoute) return { primary: mkGet(trpcRoute.pathTemplate), alt: parent ? mkGet(parent) : null, knownGet: true }
    }
    // GraphQL / tRPC / JSON-RPC mutations without a recorded or discovered read operation cannot blindly GET the mutation endpoint.
    return null
  }

  const routes = [...asset.routes, ...ctx.deps.routes], exactTpl = normalizePathTemplate(exact), parentTpl = parent ? normalizePathTemplate(parent) : null
  const hasExact = routes.some(r => norm(r.origin) === originLc && r.method.toUpperCase() === 'GET' && r.pathTemplate === exactTpl)
  const hasParent = parentTpl !== null && routes.some(r => norm(r.origin) === originLc && r.method.toUpperCase() === 'GET' && r.pathTemplate === parentTpl)
  if (ACTION_LEAF_SEGMENTS.has(leaf) && parent) return { primary: mkGet(parent), alt: mkGet(exact), knownGet: hasParent }
  if (hasExact) return { primary: mkGet(exact), alt: parent ? mkGet(parent) : null, knownGet: true }
  if (hasParent && parent) return { primary: mkGet(parent), alt: mkGet(exact), knownGet: true }
  return { primary: mkGet(exact), alt: parent ? mkGet(parent) : null, knownGet: false }
}

function resolveBaselineCollectionSpec(
  ctx: AutoChoreographToolContext,
  termEx: BrokerExchangeRecord,
  transport: ProtocolTransport,
  isReadOp: boolean,
  getHeaders: Record<string, string>,
): ReadbackStepSpec | null {
  const originLc = norm(termEx.origin)
  if (transport === 'rest') {
    const parentPath = isReadOp ? parentPathOf(termEx.path) : null
    return parentPath ? { method: 'GET', path: parentPath, headers: getHeaders } : null
  }
  const sameTransportOtherRead = [...ctx.exchanges].reverse().find(ex => {
    if (ex.exchangeId === termEx.exchangeId || !isOkReadExchange(ex, originLc)) return false
    const dec = decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, ...(ex.headers ? { headers: ex.headers } : {}), ...(ex.body !== undefined ? { body: serializeBody(ex.body) } : {}) })
    return dec.transport === transport
  })
  if (sameTransportOtherRead) return exchangeToReadbackSpec(sameTransportOtherRead)
  if (isReadOp) {
    const parent = parentPathOf(termEx.path)
    if (parent && transport === 'trpc') return { method: 'GET', path: parent, headers: getHeaders }
    return exchangeToReadbackSpec(termEx)
  }
  return null
}

function sanitizeHeaders(raw: Readonly<Record<string, string>> | undefined, isGet: boolean, hasJsonBody: boolean): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw ?? {})) {
    const kl = k.trim().toLowerCase()
    if (!kl || FORBIDDEN_REPLAY_HEADERS.has(kl) || (isGet && (kl === 'content-type' || kl === 'range'))) continue
    out[k] = v
  }
  if (!isGet && hasJsonBody && !Object.keys(out).some(k => k.toLowerCase() === 'content-type')) out['content-type'] = 'application/json'
  return out
}

function parseJsonRecord(raw: string | undefined): Record<string, unknown> | null {
  if (!raw || !raw.trim().startsWith('{')) return null
  try {
    const p = JSON.parse(raw) as unknown
    return p && typeof p === 'object' && !Array.isArray(p) ? p as Record<string, unknown> : null
  } catch { return null }
}

function isEnumRoleBody(raw: string | undefined): boolean {
  const walk = (n: unknown, d = 0): boolean => {
    if (d > 4 || !n || typeof n !== 'object') return false
    if (Array.isArray(n)) return n.some(x => walk(x, d + 1))
    return Object.entries(n as Record<string, unknown>).some(([k, v]) =>
      (/role/i.test(k) && typeof v === 'string' && PRIVILEGED_ENUM_ROLES.has(norm(v))) || (v && typeof v === 'object' && walk(v, d + 1)))
  }
  return walk(parseJsonRecord(raw))
}

function isRoleMutationSurface(path: string, raw: string | undefined): boolean {
  if (/role|permission|promote|membership/i.test(path)) return true
  const rec = parseJsonRecord(raw)
  return Boolean(rec && Object.keys(rec).some(k => /role/i.test(k)))
}

function buildEnumRoleBody(raw: string | undefined, roleVal: string): string {
  const rec = parseJsonRecord(raw)
  if (!rec) return JSON.stringify({ role: roleVal })
  const clone = structuredClone(rec) as Record<string, unknown>
  let replaced = false
  const walk = (n: Record<string, unknown>, d = 0): void => {
    if (d > 4) return
    for (const [k, v] of Object.entries(n)) {
      if (/role/i.test(k) && typeof v === 'string') { n[k] = roleVal; replaced = true }
      else if (v && typeof v === 'object' && !Array.isArray(v)) walk(v as Record<string, unknown>, d + 1)
    }
  }
  walk(clone)
  if (!replaced) clone.role = roleVal
  return JSON.stringify(clone)
}

function buildBenignPatchBody(path: string, raw: string | undefined): string {
  const benign = { displayName: 'kovo_qa_readback', display_name: 'kovo_qa_readback' }
  const rec = parseJsonRecord(raw)
  if ((rec && 'membership' in rec) || /membership/i.test(path)) return JSON.stringify({ membership: benign, ...benign })
  return JSON.stringify(benign)
}

function findPrivilegedSiblingGetPath(
  ctx: AutoChoreographToolContext, asset: CrownJewelAsset, termEx: BrokerExchangeRecord, probePersona: string, probeOpKey: string,
): string | null {
  const originLc = norm(termEx.origin)
  const deniedBefore = [...ctx.exchanges].reverse().find(ex =>
    norm(ex.origin) === originLc && norm(ex.personaId) === norm(probePersona) && ex.method.toUpperCase() === 'GET'
    && (ex.status === 401 || ex.status === 403)
    && decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path }).operationKey !== probeOpKey)
  if (deniedBefore) return deniedBefore.path
  const routes = [...asset.routes, ...ctx.deps.routes]
  const sib = routes.find(r => norm(r.origin) === originLc && r.method.toUpperCase() === 'GET'
    && !r.pathTemplate.includes(':') && !r.pathTemplate.includes('{') && !r.pathTemplate.includes('*')
    && PRIV_SIBLING_ROUTE_RE.test(r.pathTemplate)
    && decodeProtocolRequest({ origin: r.origin, method: 'GET', path: r.pathTemplate }).operationKey !== probeOpKey)
  return sib?.pathTemplate ?? null
}

const serializeBody = (body: unknown): string | undefined =>
  body === undefined || body === null ? undefined : (typeof body === 'string' ? body : JSON.stringify(body))

const stripMarkersFromText = (raw: string | undefined): string | undefined =>
  raw === undefined ? undefined : raw.replace(HOST_MARKER_GLOBAL_RE, 'kovo-ctrl-baseline')

function stripMarkersFromQuery(q: Readonly<Record<string, string>> | undefined): Record<string, string> | undefined {
  if (!q) return undefined
  return Object.fromEntries(Object.entries(q).map(([k, v]) => [k, v.replace(HOST_MARKER_GLOBAL_RE, 'kovo-ctrl-baseline')]))
}

function bindFreshMarkerToBody(rawBody: string | undefined, freshMarker: string, path: string): string | undefined {
  if (rawBody !== undefined) {
    HOST_MARKER_GLOBAL_RE.lastIndex = 0
    if (HOST_MARKER_GLOBAL_RE.test(rawBody)) {
      HOST_MARKER_GLOBAL_RE.lastIndex = 0
      return rawBody.replace(HOST_MARKER_GLOBAL_RE, freshMarker)
    }
  }
  if (rawBody === undefined || !rawBody.trim().startsWith('{')) return rawBody
  let parsed: unknown
  try { parsed = JSON.parse(rawBody) } catch { return rawBody }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return rawBody
  const rec = { ...(parsed as Record<string, unknown>) }
  const strKeys = Object.keys(rec).filter(k => typeof rec[k] === 'string' && !SKIP_MARKER_KEYS.has(k.toLowerCase()))
  const chosen = strKeys.find(k => FREETEXT_MARKER_KEY_RE.test(k)) ?? strKeys.find(k => EFFECT_MARKER_KEY_RE.test(k)) ?? strKeys[0]
  if (chosen) {
    rec[chosen] = String(rec[chosen] ?? '').includes('@') ? `${freshMarker}@example.com` : freshMarker
  } else {
    const p = path.toLowerCase()
    rec[p.includes('billing') || p.includes('plan') ? 'plan' : p.includes('sso') ? 'ssoConfig' : p.includes('key') || p.includes('token') ? 'label' : 'marker'] = freshMarker
  }
  return JSON.stringify(rec)
}

async function mintFreshRbacMarker(ctx: AutoChoreographToolContext, principalId: string, isRunStop: (err: unknown) => boolean): Promise<string | null> {
  const mint = ctx.deps.oracleHandlers?.mintCanary
  if (!mint) return null
  try {
    const res = await mint({ purpose: 'attacker_mutation', label: 'auto-choreograph-rbac', principalId } as Parameters<typeof mint>[0])
    return typeof res?.token === 'string' && HOST_MARKER_RE.test(res.token) ? res.token : null
  } catch (err) {
    if (isRunStop(err)) throw err
    return null
  }
}

/**
 * Execute at most one bounded auto-choreography pass (<= 5 real host-brokered HTTP exchanges)
 * on a direct-oracle `verify_chain` recoverable structural reject, then re-run the exact same
 * confirmation-kernel verifier once on the enriched host transcript.
 */
export async function autoChoreographDirectOracleVerify(input: AutoChoreographDirectOracleInput): Promise<AutoChoreographDirectOracleResult> {
  const { ctx, asset, invariant, oracle, termEx, draft, oracleHints, firstVerdict, buildDraft, isRunStop } = input
  const noOp: AutoChoreographDirectOracleResult = { choreographed: false, steps: [], exchangesSent: 0, verdict: firstVerdict, termEx, draft }
  const kind = classifyRecoverableReject(oracle, firstVerdict.reason)
  const originLc = norm(termEx.origin), probePersona = (termEx.personaId ?? '').trim()
  if (!kind || isAnon(probePersona) || (ctx.allowedOrigins.length > 0 && !ctx.allowedOrigins.includes(originLc))) return noOp

  const steps: string[] = []
  let sentCount = 0
  const sendStep = async (
    label: string,
    req: { readonly principalId: string; readonly method: string; readonly path: string; readonly query?: Record<string, string>; readonly headers: Record<string, string>; readonly body?: string },
  ): Promise<SentStep | null> => {
    if (sentCount >= MAX_AUTO_CHOREOGRAPH_EXCHANGES) return null
    try {
      sentCount += 1
      const response = await ctx.deps.transport({
        origin: termEx.origin, method: req.method, path: req.path, headers: req.headers,
        ...(req.query ? { query: req.query } : {}), ...(req.body !== undefined ? { body: req.body } : {}), principalId: req.principalId,
      })
      const exchangeId = ctx.recordExchange({
        origin: originLc, method: req.method, path: req.path, status: response.status, headers: { ...req.headers },
        ...(req.query ? { query: req.query } : {}), ...(req.body !== undefined ? { body: req.body } : {}),
        principalId: req.principalId, ...(response.exchangeId ? { hostExchangeId: response.exchangeId } : {}),
      })
      if (MUTATING_METHODS.has(req.method) && response.status >= 200 && response.status < 300) ctx.invalidateOriginGets(originLc)
      const record = ctx.exchanges.find(ex => ex.exchangeId === exchangeId)!
      steps.push(`${label}:${req.principalId}:${req.method}:${response.status}`)
      return { exchangeId, hostExchangeId: ctx.resolveHostExchangeId(exchangeId), status: response.status, record }
    } catch (err) {
      if (isRunStop(err)) throw err
      steps.push(`${label}_error:${(err instanceof Error ? err.message : String(err)).slice(0, 60)}`)
      return null
    }
  }

  const rawBody = serializeBody(termEx.body), baselineBody = stripMarkersFromText(rawBody), baselineQuery = stripMarkersFromQuery(termEx.query)
  const method = termEx.method.toUpperCase()
  const decoded = decodeProtocolRequest({ origin: termEx.origin, method, path: termEx.path, ...(termEx.query ? { query: termEx.query } : {}), ...(termEx.headers ? { headers: termEx.headers } : {}), ...(rawBody !== undefined ? { body: rawBody } : {}) })
  const isReadOp = decoded.isReadOperation, transport = decoded.transport
  const isDeleteEffect = !isReadOp && (method === 'DELETE' || DELETE_EFFECT_RE.test(termEx.path))
  const hasBeforeAfterReadback = !isReadOp
    && ctx.exchanges.some(ex => ex.seq < termEx.seq && isOkReadExchange(ex, originLc))
    && ctx.exchanges.some(ex => ex.seq > termEx.seq && norm(ex.origin) === originLc && decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, ...(ex.headers ? { headers: ex.headers } : {}), ...(ex.body !== undefined ? { body: serializeBody(ex.body) } : {}) }).isReadOperation)
  const hasExistingAnonDenial = ctx.exchanges.some(ex => {
    if (!isAnon(ex.personaId) || norm(ex.origin) !== originLc) return false
    const exDec = decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, ...(ex.headers ? { headers: ex.headers } : {}), ...(ex.body !== undefined ? { body: serializeBody(ex.body) } : {}) })
    if (exDec.operationKey !== decoded.operationKey) return false
    if (ex.status === 401 || ex.status === 403 || ex.status === 404) return true
    const exRes = decodeProtocolResponse(exDec, { status: ex.status, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}), ...(ex.responseBody !== undefined ? { body: ex.responseBody } : {}), ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}) })
    return exRes.outcome === 'denied' || exRes.outcome === 'not_found'
  })
  const needsBeforeAnonOrder = isDeleteEffect || (!isReadOp && OWNER_REMOVE_OR_DELETE_RE.test(`${termEx.path} ${rawBody ?? ''}`))
  const effectiveKind: AutoChoreographRejectKind = kind === 'rbac_missing_anon' && !isReadOp && !hasBeforeAfterReadback && (hasExistingAnonDenial || needsBeforeAnonOrder)
    ? 'rbac_missing_readback' : kind
  const reqHeaders = sanitizeHeaders(termEx.headers, method === 'GET', rawBody !== undefined && rawBody.trim().startsWith('{'))
  const getHeaders = sanitizeHeaders(termEx.headers, true, false)
  const sendBaseline = (label: string, principalId: string) =>
    sendStep(label, { principalId, method, path: termEx.path, ...(baselineQuery ? { query: baselineQuery } : {}), headers: reqHeaders, ...(baselineBody !== undefined ? { body: baselineBody } : {}) })
  const sendProbe = (bodyOverride?: string) =>
    sendStep('probe_replay', { principalId: probePersona, method, path: termEx.path, ...(termEx.query ? { query: termEx.query } : {}), headers: reqHeaders, ...(bodyOverride !== undefined ? { body: bodyOverride } : rawBody !== undefined ? { body: rawBody } : {}) })

  let nextTermEx = termEx, nextOwnerHostId = oracleHints.ownerExchangeId, nextControlHostId = oracleHints.controlExchangeId, abortedEarly = false

  if (effectiveKind === 'rbac_missing_privileged_control' || effectiveKind === 'rbac_missing_readback') {
    const priv = findSameTenantHigherRole(ctx, probePersona, termEx.origin)
    if (effectiveKind === 'rbac_missing_privileged_control' && !priv) return noOp
    const hasEnumRole = isEnumRoleBody(rawBody), isRoleOp = isRoleMutationSurface(termEx.path, rawBody)
    const rbPaths = isReadOp ? null : resolveReadbackPaths(ctx, asset, termEx, transport)
    const sibUnlockPath = !isReadOp && isRoleOp ? findPrivilegedSiblingGetPath(ctx, asset, termEx, probePersona, decoded.operationKey) : null
    if (!isReadOp && !rbPaths && !sibUnlockPath) return noOp
    if (effectiveKind === 'rbac_missing_privileged_control' && priv) {
      const privInitBody = hasEnumRole && !SELF_PROFILE_PATH_RE.test(termEx.path) ? buildEnumRoleBody(rawBody, 'member') : baselineBody
      let privRes = await sendStep('priv_control', { principalId: priv.id, method, path: termEx.path, ...(baselineQuery ? { query: baselineQuery } : {}), headers: reqHeaders, ...(privInitBody !== undefined ? { body: privInitBody } : {}) })
      if (privRes && (privRes.status === 400 || privRes.status === 422) && isRoleOp && sentCount + 4 <= MAX_AUTO_CHOREOGRAPH_EXCHANGES) {
        privRes = await sendStep('priv_control_enum', { principalId: priv.id, method, path: termEx.path, ...(baselineQuery ? { query: baselineQuery } : {}), headers: reqHeaders, body: buildEnumRoleBody(rawBody, 'owner') })
      }
      if (!isOkStatus(privRes)) abortedEarly = true
      else nextOwnerHostId = privRes.hostExchangeId
    }
    if (!abortedEarly && isReadOp) {
      const probeRes = await sendProbe()
      if (!isOkStatus(probeRes)) abortedEarly = true
      else {
        nextTermEx = probeRes.record
        const anonRes = await sendBaseline('anon_control', 'anon')
        if (anonRes) nextControlHostId = anonRes.hostExchangeId
      }
    } else if (!abortedEarly) {
      const useSelfActor = hasEnumRole || (isRoleOp && SELF_PROFILE_PATH_RE.test(termEx.path))
      const rbActor = useSelfActor ? probePersona : (priv?.id ?? probePersona)
      let rbReq: ReadbackStepSpec | null = null
      let beforeRes: SentStep | null = null
      let isUnlockFlow = false
      const canBenignPatch = method === 'PATCH' && (hasEnumRole || isRoleOp) && !/\/(?:role|promote)\b/i.test(basePathOf(termEx.path))
      const skipUnknownGet = Boolean(rbPaths && !rbPaths.knownGet && (canBenignPatch || sibUnlockPath))
      // When Turn 1 already promoted `probePersona` on a self-profile enum PATCH and `priv_control` already exists, reset to `member` before `before_readback`.
      if (hasEnumRole && SELF_PROFILE_PATH_RE.test(termEx.path) && effectiveKind === 'rbac_missing_readback' && sentCount === 0) {
        await sendStep('reset_role', { principalId: probePersona, method, path: termEx.path, headers: reqHeaders, body: buildEnumRoleBody(rawBody, 'member') })
      }
      if (rbPaths && !skipUnknownGet) {
        beforeRes = await sendStep('before_readback', { principalId: rbActor, ...rbPaths.primary })
        if (isOkStatus(beforeRes)) rbReq = rbPaths.primary
        else if (rbPaths.alt && (rbPaths.alt.path !== rbPaths.primary.path || rbPaths.alt.method !== rbPaths.primary.method) && sentCount + 4 <= MAX_AUTO_CHOREOGRAPH_EXCHANGES) {
          beforeRes = await sendStep('before_readback_parent', { principalId: rbActor, ...rbPaths.alt })
          if (isOkStatus(beforeRes)) rbReq = rbPaths.alt
        }
      }
      if (!rbReq && canBenignPatch && sentCount + 3 <= MAX_AUTO_CHOREOGRAPH_EXCHANGES) {
        const benignBody = buildBenignPatchBody(termEx.path, rawBody)
        const patchHdrs = sanitizeHeaders(termEx.headers, false, true)
        beforeRes = await sendStep('before_readback_patch', { principalId: probePersona, method: 'PATCH', path: termEx.path, headers: patchHdrs, body: benignBody })
        if (isOkStatus(beforeRes)) rbReq = { method: 'PATCH', path: termEx.path, headers: patchHdrs, body: benignBody }
      }
      if (!rbReq && sibUnlockPath && sentCount + 3 <= MAX_AUTO_CHOREOGRAPH_EXCHANGES) {
        beforeRes = await sendStep('before_unlock', { principalId: probePersona, method: 'GET', path: sibUnlockPath, headers: getHeaders })
        if (beforeRes && (beforeRes.status === 401 || beforeRes.status === 403)) {
          rbReq = { method: 'GET', path: sibUnlockPath, headers: getHeaders }
          isUnlockFlow = true
        }
      }
      if (!rbReq || !beforeRes) abortedEarly = true
      else {
        const freshMarker = isDeleteEffect || hasEnumRole || isUnlockFlow ? null : await mintFreshRbacMarker(ctx, probePersona, isRunStop)
        let probeBody = freshMarker ? bindFreshMarkerToBody(rawBody, freshMarker, termEx.path) : rawBody
        const anonBeforeProbe = isDeleteEffect || (!isReadOp && !hasEnumRole && !isUnlockFlow && OWNER_REMOVE_OR_DELETE_RE.test(`${termEx.path} ${probeBody ?? ''}`))
        if (anonBeforeProbe) { const anonRes = await sendBaseline('anon_control', 'anon'); if (anonRes) nextControlHostId = anonRes.hostExchangeId }
        let probeRes = await sendProbe(probeBody)
        if (probeRes && (probeRes.status === 400 || probeRes.status === 422) && isRoleOp && !hasEnumRole && sentCount + 2 <= MAX_AUTO_CHOREOGRAPH_EXCHANGES) {
          probeBody = buildEnumRoleBody(rawBody, 'owner')
          probeRes = await sendProbe(probeBody)
        }
        if (!isOkStatus(probeRes)) abortedEarly = true
        else {
          nextTermEx = probeRes.record
          const afterActor = isUnlockFlow || rbReq.method === 'PATCH' ? probePersona : rbActor
          await sendStep(isUnlockFlow ? 'after_unlock' : 'after_readback', { principalId: afterActor, ...rbReq })
          if (!anonBeforeProbe) { const anonRes = await sendBaseline('anon_control', 'anon'); if (anonRes) nextControlHostId = anonRes.hostExchangeId }
        }
      }
    }
  } else if (effectiveKind === 'rbac_missing_anon' || effectiveKind === 'tenancy_missing_anon') {
    const anonRes = await sendBaseline('anon_control', 'anon')
    if (anonRes) nextControlHostId = anonRes.hostExchangeId
  } else if (effectiveKind === 'tenancy_missing_baseline') {
    const victim = findCrossTenantVictim(ctx, probePersona, termEx.origin, oracleHints.ownerExchangeId)
    const baselineSpec = resolveBaselineCollectionSpec(ctx, termEx, transport, isReadOp, getHeaders)
    if (!victim || !baselineSpec) return noOp
    // Strict kernel chronological order: anchor.seq < baseline.seq < probe.seq < anon.seq.
    const victimRes = await sendStep('victim_baseline_anchor', { principalId: victim.id, ...baselineSpec })
    if (!isOkStatus(victimRes)) abortedEarly = true
    else {
      nextOwnerHostId = victimRes.hostExchangeId
      const attBaseRes = await sendStep('attacker_baseline_get', { principalId: probePersona, ...baselineSpec })
      if (!isOkStatus(attBaseRes)) abortedEarly = true
      else {
        const probeRes = await sendProbe()
        if (!isOkStatus(probeRes)) abortedEarly = true
        else {
          nextTermEx = probeRes.record
          const anonRes = await sendBaseline('anon_control', 'anon')
          if (anonRes) nextControlHostId = anonRes.hostExchangeId
        }
      }
    }
  } else if (effectiveKind === 'tenancy_victim_unbound') {
    const victim = findCrossTenantVictim(ctx, probePersona, termEx.origin, oracleHints.ownerExchangeId)
    if (!victim) return noOp
    const rbPlan = isReadOp
      ? { primary: exchangeToReadbackSpec(termEx), alt: parentPathOf(termEx.path) ? { method: 'GET', path: parentPathOf(termEx.path)!, headers: getHeaders } : null, knownGet: true }
      : resolveReadbackPaths(ctx, asset, termEx, transport)
    if (!rbPlan) return noOp
    let victimRes = isReadOp
      ? await sendBaseline('victim_readback', victim.id)
      : await sendStep('victim_readback', { principalId: victim.id, ...rbPlan.primary })
    let activeRbSpec = rbPlan.primary
    if (!isOkStatus(victimRes) && rbPlan.alt && (rbPlan.alt.path !== rbPlan.primary.path || rbPlan.alt.method !== rbPlan.primary.method)) {
      victimRes = await sendStep('victim_readback_parent', { principalId: victim.id, ...rbPlan.alt })
      if (isOkStatus(victimRes)) activeRbSpec = rbPlan.alt
    }
    if (!isOkStatus(victimRes)) abortedEarly = true
    else {
      nextOwnerHostId = victimRes.hostExchangeId
      const probeRes = await sendProbe()
      if (!isOkStatus(probeRes)) abortedEarly = true
      else {
        nextTermEx = probeRes.record
        if (!isReadOp) await sendStep('after_readback', { principalId: victim.id, ...activeRbSpec })
        const anonRes = await sendBaseline('anon_control', 'anon')
        if (anonRes) nextControlHostId = anonRes.hostExchangeId
      }
    }
  } else if (effectiveKind === 'tenancy_missing_after_readback') {
    const victim = findCrossTenantVictim(ctx, probePersona, termEx.origin, oracleHints.ownerExchangeId)
    if (!victim) return noOp
    const ownerEx = oracleHints.ownerExchangeId ? ctx.exchanges.find(ex => ex.exchangeId === oracleHints.ownerExchangeId || ctx.resolveHostExchangeId(ex.exchangeId) === oracleHints.ownerExchangeId) : undefined
    const rbSpec = ownerEx && isOkReadExchange(ownerEx, originLc) ? exchangeToReadbackSpec(ownerEx) : resolveReadbackPaths(ctx, asset, termEx, transport)?.primary
    if (!rbSpec) return noOp
    await sendStep('after_readback', { principalId: victim.id, ...rbSpec })
  }

  if (sentCount === 0) return noOp
  const nextDraft = nextTermEx.exchangeId === termEx.exchangeId ? draft : buildDraft(nextTermEx, true)
  if (nextTermEx.exchangeId !== termEx.exchangeId) ctx.markExchangeVerified(nextTermEx.exchangeId)
  const nextHints: VerifyChainOracleHints = {
    ...oracleHints,
    ...(nextOwnerHostId ? { ownerExchangeId: nextOwnerHostId } : {}),
    ...(nextControlHostId ? { controlExchangeId: nextControlHostId } : {}),
    terminalExchangeId: ctx.resolveHostExchangeId(nextTermEx.exchangeId),
  }
  const secondVerdict = abortedEarly
    ? firstVerdict
    : await ctx.deps.verifier({ draft: nextDraft, asset, invariant, replay: ctx.deps.transport, oracleHints: nextHints } as Option7VerifyRequest & { readonly oracleHints?: VerifyChainOracleHints })
  try {
    ctx.deps.onEvent?.('v9.option7.verify_auto_choreograph', `v9 verify_chain auto-choreography (${oracle}/${kind}) ${secondVerdict.verified ? 'confirmed' : 'rejected'} after ${sentCount} exchange(s)`, {
      assetId: asset.assetId, oracleId: oracle, rejectKind: kind, autoChoreographed: true, choreographedSteps: steps,
      choreographedExchanges: sentCount, verified: secondVerdict.verified, abortedEarly, terminalExchangeId: nextHints.terminalExchangeId,
    })
  } catch { /* telemetry never aborts tool */ }
  return { choreographed: true, steps, exchangesSent: sentCount, verdict: secondVerdict, termEx: nextTermEx, draft: nextDraft }
}

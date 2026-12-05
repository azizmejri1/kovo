/**
 * V10-P3 / V11 `$0`-LLM Matrix Sweep Direct Confirmation & `--no-llm` Runner (layer `v9`).
 * Submits deterministic matrix-sweep anomalies & obligations through `matrix-tenancy-corroborator.ts` -> `createKernel()`.
 */
import { randomBytes } from 'node:crypto'
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import { bindServerActionsToPolicyLeads, type MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { IntraTenantRolePremise, TenancyCanaryExchange } from '../kernel/index.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/operation-ir.ts'
import { evaluateMatrixTenancyCorroboration, type MatrixTenancyCorroborationOutcome } from '../verify/inline/matrix-tenancy-corroborator.ts'
import { extractBaselineObjectIds, mintHostTenancyCanary } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import { analyzeRepoAuthXRay, type AuthXRayReport } from './auth-xray.ts'
import { HostQuarantinedError, HostTimeoutBreaker, sendThroughHostBreaker } from './host-timeout-breaker.ts'
import type { ExecutableLeadInput } from './lead-market.ts'
import { buildMatrixSweepTopology, executeMatrixSweep, formatMatrixSweepSummary, personasFromGridPrincipals, rankOfRole, type MatrixSweepAnomaly, type MatrixSweepHttpRequest, type MatrixSweepHttpResponse, type MatrixSweepIdSlot, type MatrixSweepPersona, type MatrixSweepResult, type MatrixSweepTelemetry, type MatrixSweepTransport } from './matrix-sweep.ts'
import { withSuffixGraphqlOperations, buildGraphqlBaselineSeedSpecs, buildNextActionHeaders, collectBaselineSeedCandidates, enrichGraphqlSelectionWithKeys, extractGraphqlRootAndSelection, extractNestedCollectionTemplates, harvestSeedRedirectIds, isTrpcPath, materializeMultiParamPath, normalizeSecondaryFkField, parseNextActionRouteHint, seedDeniedPrefixOf, substituteVictimIdInRequest } from './matrix-sweep-protocol-slots.ts'
import { buildGraphqlReadQuery, confirmBaselineCrossTenantRead, confirmCapabilityUnlockTarget, confirmOrgDeleteTarget, confirmSecondaryFkWriteTarget, effectKindForOp, extractInputSchemaMetaFromFile, extractRouteHintsFromObligationFile, isOrgDeleteLead, isOrgDeleteName, isOrgDeleteSlot, isSafeWrapKey, openFloorProofPlan, resetElevatedActorRole, resolveSlotSchemaMeta, runPreSweepSecondaryFkConfirm, type FloorProofPlan, unwrapRbacAnomalyBody, writeCanaryBody, writeReadbackCandidates, type RbacConfirmTarget } from './matrix-sweep-confirm-helpers.ts'
export { extractRouteHintsFromObligationFile }
import { buildWorkspaceAuditMatrix } from './multirepo-layout.ts'
import { attachDiscoveredServerActions, attachServerActionShapes, extractNextChunkUrlsFromHtml, extractServerActionParamShapesFromRepo, extractServerActionRefsFromJs, getDiscoveredServerActions, getServerActionShapes, hydrateServerActionBody, inferActionChildResource, inferPagePathFromChunkUrl, isMutatingActionName, MAX_NEXT_CHUNK_FETCHES, mergeServerActions, resolveNextActionPagePath, synthesizeBlackBoxActionShape, type ServerActionParamShape } from './next-action-hydrate.ts'
import { getRunCanaryRegistry, type RunCanaryRegistry } from './entity-factory.ts'
import { parsePersonaIdentity, type PersonaObjectEntry, type PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import { buildStaticRouteMatrix } from './static-route-matrix.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import { createProposerSandbox, type HelperFaultEvent, type LlmTakeoverTicket, type ProposerSandboxRunner as SweepSandbox } from './proposer-sandbox.ts'

export interface MatrixSweepConfirmDeps {
  readonly anomalies?: readonly MatrixSweepAnomaly[]; readonly leadsProduced?: readonly ExecutableLeadInput[]
  readonly transport: MatrixSweepTransport; readonly principals: readonly GridPrincipal[]; readonly allowedOrigins: readonly string[]; readonly routes: readonly GridRoute[]
  readonly wireCatalog?: WireTemplateCatalog | null; readonly personaLedger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly repoDir?: string | null; readonly hostBreaker?: HostTimeoutBreaker | null; readonly signal?: AbortSignal; readonly shouldStop?: () => string | null; readonly now?: () => number
  readonly onConfirmed?: (outcome: MatrixTenancyCorroborationOutcome) => { readonly findingId: string; readonly created: boolean } | void
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void; readonly preConfirmedOpKeys?: ReadonlySet<string>
  readonly onHelperFault?: (event: HelperFaultEvent) => void; readonly onTakeoverLead?: (ticket: LlmTakeoverTicket) => void // C2 non-collapse fault sinks
  readonly canaryRunId?: string // C11: run whose `RunCanaryRegistry` (shared with `RunEntityFactory`) scopes every floor proof plan; absent => detached
}
export interface MatrixSweepConfirmResult {
  readonly confirmed: readonly MatrixTenancyCorroborationOutcome[]; readonly findingIds: readonly string[]; readonly remainingLeads: readonly ExecutableLeadInput[]
  readonly attempted: number; readonly rejected: number; readonly rejectedReasons: readonly string[]; readonly elapsedMs: number; readonly helperFaults?: readonly HelperFaultEvent[]
}
interface ActorProfile { readonly id: string; readonly tenant: string; readonly role: string; readonly rank: number; readonly anonymous: boolean }
interface RecordedExchange extends TenancyCanaryExchange { readonly actorRole: string | null }
interface SeededVictimObject { readonly canary: string; readonly victimId: string; readonly entityType: string; readonly objKeys: readonly string[]; readonly setupEx: RecordedExchange; readonly origin: string; readonly plan: FloorProofPlan }

const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i, MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PROFILE_PATH_RE = /(?:^|\/)(?:me|self|profile|account|session|membership|settings|viewer)(?:\/|$)/i, CREATE_SEG_RE = /(?:^|[._/-])(?:create|new|add)$/i
const GQL_CONNECTION_RETRY_RE = /(?:cannot query field ["']?id["']?|connection|edges)/i, SEED_SESSION_FALLBACK_PATHS: readonly string[] = ['/api/auth/session', '/api/v1/me', '/api/me']
const SEED_PARAM_SEG_RE = /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const PER_REQ_TIMEOUT_MS = 5_000, MAX_CONSECUTIVE_SEED_DENIALS_PER_PREFIX = 2 // per-request + tarpit-prefix guards only; stage wall time = caller deadline / shouldStop
const mintReadbackMarker = (): string => `kovo_rb_${randomBytes(12).toString('hex')}`
const normStr = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim().toLowerCase() : ''), normTenant = (v: string | null | undefined): string => normStr(v).replace(/_/g, '-'), normKey = (v: string): string => v.trim().toLowerCase().replace(/[_-]/g, '')
const tryParseJson = (raw: string | undefined): unknown => { const t = raw?.trim(); if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined; try { return JSON.parse(t) } catch { return undefined } }
/** C8-S6: actors come from the shared N-tenant x M-role PrincipalTopologyGraph (primary frame; no tenant-label preference). */
export function resolveMatrixSweepActors(principals: readonly GridPrincipal[]) {
  const personas = personasFromGridPrincipals(principals), topology = buildMatrixSweepTopology(personas)
  const toActor = (p: MatrixSweepPersona): ActorProfile => ({ id: p.persona, tenant: p.tenant, role: p.role, rank: p.anonymous ? -1 : rankOfRole(p.role), anonymous: p.anonymous })
  const byId = new Map<string, ActorProfile>(personas.map(p => [p.persona, toActor(p)])), frame = topology.primary
  const actorOf = (p: MatrixSweepPersona | null | undefined): ActorProfile | null => (p ? byId.get(p.persona) ?? null : null)
  const anon = actorOf(topology.anon) ?? { id: 'anon', tenant: 'public', role: 'anon', rank: -1, anonymous: true }
  return { byId, victimOwner: actorOf(frame?.victimOwner), intraActor: actorOf(frame?.intraActor), crossAttacker: actorOf(frame?.crossAttacker), anon, // `pairs`: every (victim, attacker) tenant pair, [0] = primary
    pairs: topology.pairs().flatMap(p => { const victim = actorOf(p.victim), attacker = actorOf(p.attacker); return victim && attacker ? [{ victim, attacker }] : [] }) }
}

export interface SeedAuthenticatedBaselinesInput {
  readonly transport: MatrixSweepTransport; readonly routes: readonly GridRoute[]; readonly principals: readonly GridPrincipal[]
  readonly allowedOrigins: readonly string[]; readonly wireCatalog?: WireTemplateCatalog | null; readonly personaLedger?: PersonaObjectLedger | null
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly maxRoutes?: number; readonly maxDurationMs?: number; readonly hostBreaker?: HostTimeoutBreaker | null
  readonly signal?: AbortSignal; readonly shouldStop?: () => string | null; readonly now?: () => number
}
export interface SeedAuthenticatedBaselinesResult {
  readonly victimOwnerId: string | null; readonly attempted: number; readonly succeeded: number
  readonly discoveredServerActions?: readonly RuntimeServerAction[]
}

/** Shared bounded authenticated baseline seeder (used by BOTH `--no-llm` and live agentic `Option7Engine.runMatrixSweep()`). */
export async function seedAuthenticatedBaselines(rawInput: SeedAuthenticatedBaselinesInput): Promise<SeedAuthenticatedBaselinesResult> {
  const input = withSuffixGraphqlOperations(rawInput), { victimOwner } = resolveMatrixSweepActors(input.principals)
  if (!victimOwner || (!input.wireCatalog && !input.personaLedger)) return { victimOwnerId: victimOwner?.id ?? null, attempted: 0, succeeded: 0 }
  const now = input.now ?? (() => Date.now()), startedAt = now()
  const maxRoutes = input.maxRoutes !== undefined ? Math.max(1, Math.floor(input.maxRoutes)) : Number.POSITIVE_INFINITY, maxDurationMs = input.maxDurationMs !== undefined ? Math.max(500, Math.floor(input.maxDurationMs)) : Number.POSITIVE_INFINITY
  const allowed = new Set<string>((input.allowedOrigins.length > 0 ? input.allowedOrigins : input.routes.map(r => r.origin)).map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))
  if (allowed.size === 0) return { victimOwnerId: victimOwner.id, attempted: 0, succeeded: 0 }
  const alreadySeeded = new Set<string>(), seededGqlOps = new Set<string>()
  for (const ex of input.wireCatalog?.list() ?? []) {
    if (normTenant(parsePersonaIdentity(ex.personaLabel).tenant) !== victimOwner.tenant) continue
    const o = ex.origin.trim().toLowerCase()
    if (ex.method.toUpperCase() === 'GET') { alreadySeeded.add(`${o} ${ex.path.split('?')[0] ?? ex.path}`); alreadySeeded.add(`${o} ${ex.pathTemplate}`) }
    else if (ex.redactedBodySkeleton?.kind === 'graphql' && ex.redactedBodySkeleton.graphqlQuery) seededGqlOps.add(`${o} ${decodeProtocolRequest({ origin: o, method: ex.method, path: ex.path, headers: { 'content-type': 'application/json' }, body: { query: ex.redactedBodySkeleton.graphqlQuery } }).operationKey}`)
  }
  const victimLedgerKinds = new Set<string>((input.personaLedger?.list() ?? []).filter(e => normTenant(e.tenant) === victimOwner.tenant).map(e => e.entityKind.trim().toLowerCase().replace(/s$/, '')))
  const { candidates, seen } = collectBaselineSeedCandidates(input.routes, allowed, alreadySeeded, victimLedgerKinds, Boolean(input.personaLedger))
  const nestedTemplates = input.personaLedger ? extractNestedCollectionTemplates(input.routes, allowed) : []
  const pass2Reserve = input.personaLedger ? (maxRoutes > 6 ? Math.min(Math.max(6, Math.min(nestedTemplates.length + SEED_SESSION_FALLBACK_PATHS.length + allowed.size, 12)), maxRoutes - 2) : Math.floor(maxRoutes / 2)) : 0
  const pass1Limit = Math.max(1, maxRoutes - pass2Reserve), consecutiveDeniedByPrefix = new Map<string, number>()

  let attempted = 0, succeeded = 0
  const canContinue = (limit = maxRoutes): boolean => attempted < limit && !input.signal?.aborted && (input.shouldStop?.() ?? null) === null && (now() - startedAt) < maxDurationMs
  const runSeedReq = async (
    origin: string, method: string, path: string, body?: string, opts?: { readonly limit?: number; readonly accept?: string },
  ): Promise<{ ok: boolean; status?: number; headers?: Readonly<Record<string, string>>; bodyText?: string; finalUrl?: string }> => {
    if (!canContinue(opts?.limit ?? maxRoutes) || input.hostBreaker?.check(origin).quarantined) return { ok: false }
    const deniedPrefix = method.toUpperCase() === 'GET' ? seedDeniedPrefixOf(origin, path) : null
    if (deniedPrefix && (consecutiveDeniedByPrefix.get(deniedPrefix) ?? 0) >= MAX_CONSECUTIVE_SEED_DENIALS_PER_PREFIX) return { ok: false }
    attempted += 1
    const headers: Record<string, string> = { accept: opts?.accept ?? 'application/json', ...(body !== undefined ? { 'content-type': 'application/json' } : {}) }
    try {
      const send = () => input.transport({ origin, method, path, headers, ...(body !== undefined ? { body } : {}), principalId: victimOwner.id })
      const res = input.hostBreaker ? await sendThroughHostBreaker(input.hostBreaker, origin, { aborted: () => Boolean(input.signal?.aborted), emitQuarantined: () => undefined }, send) : await send()
      if (deniedPrefix) consecutiveDeniedByPrefix.set(deniedPrefix, res.status === 401 || res.status === 403 ? (consecutiveDeniedByPrefix.get(deniedPrefix) ?? 0) + 1 : 0)
      const harvested = harvestSeedRedirectIds(input.personaLedger, origin, victimOwner.id, res)
      const resMeta = { status: res.status, ...(res.headers ? { headers: res.headers } : {}), ...(res.bodyText !== undefined ? { bodyText: res.bodyText } : {}), ...(res.finalUrl ? { finalUrl: res.finalUrl } : {}) }
      if (res.status >= 300 && res.status < 400) return harvested > 0 ? (succeeded += 1, { ok: true, ...resMeta }) : { ok: false, ...resMeta }
      if (res.status < 200 || res.status >= 300) return { ok: false, ...resMeta }
      const decoded = decodeProtocolResponse(decodeProtocolRequest({ origin, method, path, headers, ...(body !== undefined ? { body } : {}) }), { status: res.status, ...(res.headers ? { headers: res.headers } : {}), ...(res.bodyText !== undefined ? { body: res.bodyText } : {}) })
      if (decoded.outcome !== 'ok') return harvested > 0 ? (succeeded += 1, { ok: true, ...resMeta }) : { ok: false, ...resMeta }
      succeeded += 1
      const seedRespJson = tryParseJson(res.bodyText) ?? extractNextActionFlightData(res.headers, res.bodyText, origin)
      input.personaLedger?.ingestLiveResponse({ origin, method, path, status: res.status, ownerPersona: victimOwner.id, ...(seedRespJson !== undefined ? { responseJson: seedRespJson } : res.bodyText !== undefined ? { bodyText: res.bodyText } : {}) })
      input.wireCatalog?.record({ origin, method, path, requestHeaders: headers, ...(body !== undefined ? { requestBody: body } : {}), responseStatus: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}), ...(res.bodyText !== undefined ? { responseBody: res.bodyText } : {}), personaLabel: victimOwner.id })
      return { ok: true, ...resMeta }
    } catch { return { ok: false } }
  }
  for (const cand of candidates.filter(c => c.prio <= 2)) { if (!canContinue(pass1Limit)) break; await runSeedReq(cand.origin, 'GET', cand.path, undefined, { limit: pass1Limit }) }
  for (const spec of buildGraphqlBaselineSeedSpecs(input.sdlOperations ?? [], input.routes, allowed)) {
    if (!canContinue(pass1Limit)) break
    if (seededGqlOps.has(`${spec.origin} ${spec.operationKey}`)) continue
    const first = await runSeedReq(spec.origin, 'POST', spec.path, spec.body, { limit: pass1Limit })
    if (!first.ok && spec.connectionRetryBody && first.bodyText && GQL_CONNECTION_RETRY_RE.test(first.bodyText)) await runSeedReq(spec.origin, 'POST', spec.path, spec.connectionRetryBody, { limit: pass1Limit })
  }
  const nextHtmlPages: Array<{ origin: string; pagePath: string; html: string }> = []
  const recordHtmlPage = (origin: string, pagePath: string, bodyText?: string): void => { if (bodyText?.includes('/_next/static/chunks/')) nextHtmlPages.push({ origin, pagePath, html: bodyText }) }
  const sameOriginRedirectPath = (origin: string, hdrs?: Readonly<Record<string, string>>): string | null => {
    const loc = hdrs ? Object.entries(hdrs).find(([k]) => k.toLowerCase() === 'location')?.[1]?.trim() : undefined
    if (!loc || /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|logout|auth\/|api\/auth)/i.test(loc)) return null
    if (loc.startsWith('/')) return loc.split('#')[0] ?? loc
    try { const u = new URL(loc); return u.origin.toLowerCase() === origin ? `${u.pathname}${u.search}` : null } catch { return null }
  }
  if (canContinue() && input.personaLedger) {
    for (const origin of allowed) {
      if (!canContinue()) break; const rootKey = `${origin} /`; if (seen.has(rootKey)) continue; seen.add(rootKey)
      const rootRes = await runSeedReq(origin, 'GET', '/', undefined, { accept: 'text/html,application/json' })
      let landedPath = '/'
      if (rootRes.finalUrl) { try { const u = new URL(rootRes.finalUrl); if (u.origin.toLowerCase() === origin && u.pathname) landedPath = u.pathname } catch { /* ignore */ } }
      recordHtmlPage(origin, landedPath, rootRes.bodyText)
      if (rootRes.status && rootRes.status >= 300 && rootRes.status < 400 && canContinue()) {
        const redir = sameOriginRedirectPath(origin, rootRes.headers), redirClean = redir?.split('?')[0] ?? ''
        if (redir && !seen.has(`${origin} ${redirClean}`)) { seen.add(`${origin} ${redirClean}`); recordHtmlPage(origin, redirClean || '/', (await runSeedReq(origin, 'GET', redir, undefined, { accept: 'text/html,application/json' })).bodyText) }
      }
    }
    let victimEntries = input.personaLedger.list().filter(e => normTenant(e.tenant) === victimOwner.tenant)
    if (nestedTemplates.length > 0 && !nestedTemplates.some(n => materializeMultiParamPath(n.template, null, victimEntries))) {
      for (const origin of new Set(nestedTemplates.map(n => n.origin))) for (const p of SEED_SESSION_FALLBACK_PATHS) {
        if (!canContinue()) break; const key = `${origin} ${p}`; if (!seen.has(key) && !alreadySeeded.has(key)) { seen.add(key); await runSeedReq(origin, 'GET', p) }
      }
      victimEntries = input.personaLedger.list().filter(e => normTenant(e.tenant) === victimOwner.tenant)
    }
    if (victimEntries.length > 0) for (const nested of nestedTemplates) {
      if (!canContinue()) break; const mat = materializeMultiParamPath(nested.template, null, victimEntries); if (!mat) continue
      const key = `${nested.origin} ${mat}`; if (!seen.has(key) && !alreadySeeded.has(key)) { seen.add(key); await runSeedReq(nested.origin, 'GET', mat) }
    }
  }
  const discoveredServerActions: RuntimeServerAction[] = []
  if (nextHtmlPages.length > 0 && canContinue()) {
    let chunksFetched = 0; const seenChunks = new Set<string>()
    for (const page of nextHtmlPages) for (const chunkPath of extractNextChunkUrlsFromHtml(page.html, page.origin)) {
      if (chunksFetched >= MAX_NEXT_CHUNK_FETCHES || !canContinue() || input.hostBreaker?.check(page.origin).quarantined) break
      const ck = `${page.origin} ${chunkPath}`; if (seenChunks.has(ck)) continue; seenChunks.add(ck); chunksFetched += 1; attempted += 1
      try {
        const send = () => input.transport({ origin: page.origin, method: 'GET', path: chunkPath, headers: { accept: 'application/javascript,text/javascript,*/*' }, principalId: victimOwner.id })
        const res = input.hostBreaker ? await sendThroughHostBreaker(input.hostBreaker, page.origin, { aborted: () => Boolean(input.signal?.aborted), emitQuarantined: () => undefined }, send) : await send()
        if (res.status >= 200 && res.status < 300 && res.bodyText) {
          const inferredPage = inferPagePathFromChunkUrl(chunkPath) ?? page.pagePath
          for (const ref of extractServerActionRefsFromJs(res.bodyText)) discoveredServerActions.push({ origin: page.origin, actionId: ref.actionId, exportName: ref.actionName, pagePath: inferredPage })
        }
      } catch { /* advisory */ }
    }
  }
  const mergedDiscovered = mergeServerActions(discoveredServerActions)
  if (mergedDiscovered.length > 0) attachDiscoveredServerActions(input.routes, mergedDiscovered)
  for (const cand of candidates.filter(c => c.prio >= 3)) { if (!canContinue()) break; await runSeedReq(cand.origin, 'GET', cand.path) }
  return { victimOwnerId: victimOwner.id, attempted, succeeded, ...(mergedDiscovered.length > 0 ? { discoveredServerActions: mergedDiscovered } : {}) }
}

function extractCanaryObject(node: unknown, canary: string, depth = 0): { id: string; obj: Record<string, unknown> } | null {
  if (depth > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) { for (const item of node) { const hit = extractCanaryObject(item, canary, depth + 1); if (hit) return hit } return null }
  const rec = node as Record<string, unknown>
  for (const v of Object.values(rec)) if (v && typeof v === 'object') { const hit = extractCanaryObject(v, canary, depth + 1); if (hit) return hit }
  if (!Object.values(rec).some(v => (typeof v === 'string' && v.includes(canary)) || (typeof v === 'number' && String(v).includes(canary)))) return null
  for (const [k, v] of Object.entries(rec)) if (ID_KEY_RE.test(normKey(k)) && (typeof v === 'string' || typeof v === 'number')) { const id = String(v).trim(); if (id.length > 0 && id.length <= 128) return { id, obj: rec } }
  return null
}
function hasFieldKey(node: unknown, field: string, depth = 0): { found: boolean; value?: unknown } {
  if (depth > 6 || !node || typeof node !== 'object') return { found: false }
  if (Array.isArray(node)) { for (const item of node) { const hit = hasFieldKey(item, field, depth + 1); if (hit.found) return hit } return { found: false } }
  const target = field.toLowerCase()
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) { if (k.toLowerCase() === target) return { found: true, value: v }; const hit = hasFieldKey(v, field, depth + 1); if (hit.found) return hit }
  return { found: false }
}
function inferEntityTypeFromPath(path: string, opKey?: string, idSlot?: MatrixSweepIdSlot): string | null {
  const clean = path.split('?')[0] ?? ''
  if (isTrpcPath(clean)) { const p = clean.replace(/^\/(?:api\/)?trpc\//i, '').split('.')[0]?.toLowerCase() ?? ''; return p ? p.replace(/s$/, '') : null }
  if (opKey?.includes('#gql:')) { const f = opKey.split('#gql:')[1]?.split(':')[1]?.split(',')[0] ?? ''; const ent = f.replace(/^(?:get|findOne|findBy|find|fetch|load|read)/, '').replace(/(?:ById|ByUuid|BySlug|One)$/, '').toLowerCase(); return ent && !/^(?:node|record|entity|object|item)$/.test(ent) ? ent.replace(/s$/, '') : null }
  const segs = clean.split('/').filter(Boolean)
  const nounIdx = idSlot?.location === 'path' && idSlot.pathSegmentIndex !== undefined && idSlot.pathSegmentIndex > 0 ? idSlot.pathSegmentIndex - 1 : segs.length - 2
  const noun = nounIdx >= 0 ? (segs[nounIdx]?.toLowerCase() ?? '') : ''
  return noun && !/^(?:api|v\d+|trpc|graphql)$/i.test(noun) ? noun.replace(/s$/, '') : null
}
class SweepRecorder {
  readonly transcript: RecordedExchange[] = []; readonly canaryRegistry: RunCanaryRegistry
  private seq = 0; private readonly deps: MatrixSweepConfirmDeps; private readonly actors: ReadonlyMap<string, ActorProfile>; private readonly breaker: HostTimeoutBreaker
  constructor(deps: MatrixSweepConfirmDeps, actors: ReadonlyMap<string, ActorProfile>) {
    this.deps = deps; this.actors = actors; this.canaryRegistry = getRunCanaryRegistry(deps.canaryRunId ?? ''); this.breaker = deps.hostBreaker ?? new HostTimeoutBreaker({ requestTimeoutMs: PER_REQ_TIMEOUT_MS, maxConsecutiveTimeouts: 2 }, {})
  }
  async send(req: MatrixSweepHttpRequest): Promise<{ res: MatrixSweepHttpResponse; ex: RecordedExchange } | null> {
    if (this.deps.signal?.aborted || (this.deps.shouldStop?.() ?? null) !== null || this.breaker.check(req.origin).quarantined) return null
    try {
      const res = await sendThroughHostBreaker(this.breaker, req.origin, { aborted: () => Boolean(this.deps.signal?.aborted), emitQuarantined: () => undefined }, () => this.deps.transport(req))
      const seq = ++this.seq, actor = req.principalId ? this.actors.get(req.principalId) : undefined, isAnon = !actor || actor.anonymous
      const reqJson = tryParseJson(req.body), respJson = tryParseJson(res.bodyText) ?? extractNextActionFlightData(res.headers, res.bodyText, req.origin)
      const ex: RecordedExchange = {
        exchangeId: res.exchangeId, seq, origin: req.origin, method: req.method.toUpperCase(), path: req.path, ...(req.query ? { query: req.query } : {}), requestHeaders: req.headers,
        ...(reqJson !== undefined ? { requestBody: reqJson } : req.body !== undefined ? { requestBody: req.body } : {}), status: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}),
        ...(res.bodyText !== undefined ? { responseBody: res.bodyText } : {}), ...(respJson !== undefined ? { responseJson: respJson } : {}),
        actorPersona: isAnon ? 'anon' : actor.id, actorTenant: isAnon ? 'public' : actor.tenant, actorRole: isAnon ? 'anon' : actor.role,
      }
      this.transcript.push(ex)
      if (res.status >= 200 && res.status < 300) {
        const personaLabel = ex.actorPersona ?? 'anon'
        this.deps.personaLedger?.ingestLiveResponse({ origin: req.origin, method: req.method, path: req.path, status: res.status, ownerPersona: personaLabel, ...(respJson !== undefined ? { responseJson: respJson } : res.bodyText !== undefined ? { bodyText: res.bodyText } : {}) })
        this.deps.wireCatalog?.record({ origin: req.origin, method: req.method, path: req.path, requestHeaders: req.headers, ...(req.body !== undefined ? { requestBody: req.body } : {}), responseStatus: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}), ...(res.bodyText !== undefined ? { responseBody: res.bodyText } : {}), personaLabel })
      }
      return { res, ex }
    } catch (err) { return err instanceof HostQuarantinedError ? null : null }
  }
}

const GQL_CREATE_FIELD_RE = /^(?:create|add|insert|new)(?:One)?([A-Z][A-Za-z0-9]*)$/, MAX_GQL_SEED_MUTATIONS = 6 // per-seed GraphQL create fan-out bound
interface SeedCandidate { readonly kind: 'trpc' | 'rest' | 'graphql'; readonly path: string; readonly entityType: string; readonly bodies: readonly ((canary: string) => string)[] }
/** Seed ONE victim object over tRPC (raw + superjson), REST `POST`, or a GraphQL create mutation; bind its host canary to the exact create exchange. */
async function seedVictimCanaryObject(rec: SweepRecorder, deps: MatrixSweepConfirmDeps, origin: string, victimOwner: ActorProfile, preferredEntityType?: string | null): Promise<SeededVictimObject | null> {
  const entries = deps.personaLedger?.list().filter(e => normTenant(e.tenant) === victimOwner.tenant) ?? []
  const originL = origin.toLowerCase(), isT = (r: GridRoute) => isTrpcPath(r.pathTemplate) || r.pathTemplate.startsWith('trpc:')
  const trpcCreates = deps.routes.filter(r => r.origin.toLowerCase() === originL && isT(r) && CREATE_SEG_RE.test(r.pathTemplate))
  const restCreates = deps.routes.filter(r => r.origin.toLowerCase() === originL && r.method.toUpperCase() === 'POST' && !r.pathTemplate.includes(':') && !r.pathTemplate.includes('graphql') && !isT(r) && !r.pathTemplate.startsWith('action:'))
  const fkByNorm = new Map<string, string>()
  for (const e of entries) { const ent = normKey(e.entityKind); if (e.fieldName === 'id' && ent) { fkByNorm.set(`${ent}id`, e.resourceId); fkByNorm.set(`${ent.replace(/s$/, '')}id`, e.resourceId) } else if (e.fieldName && e.fieldName !== 'id') fkByNorm.set(normKey(e.fieldName), e.resourceId) }
  const trpcPath = (r: GridRoute): string => (isTrpcPath(r.pathTemplate) ? r.pathTemplate : `/trpc/${r.pathTemplate.slice(5)}`)
  const routeEntity = (r: GridRoute): string => isT(r) ? (trpcPath(r).replace(/^\/(?:api\/)?trpc\//i, '').split('.')[0] ?? 'item') : (r.pathTemplate.split('/').filter(Boolean).pop()?.replace(/s$/, '') ?? 'item')
  const prefNorm = preferredEntityType ? normKey(preferredEntityType) : '', ledgerKeys = entries.map(e => e.fieldName)
  const payloadFor = (entityType: string, isTrpc: boolean, canary: string): Record<string, unknown> => {
    const payload: Record<string, unknown> = isTrpc ? { title: canary } : { title: canary, name: canary }
    const matchingObl = deps.obligations?.find(o => normKey(o.model) === normKey(entityType) && o.secondaryFkFields.length > 0)
    for (const fk of matchingObl?.secondaryFkFields ?? []) {
      const val = fkByNorm.get(normKey(fk)) ?? fkByNorm.get(`${normKey(fk)}id`)
      if (val) payload[normalizeSecondaryFkField(fk, { language: matchingObl?.language, isTrpc, existingKeys: ledgerKeys })] = val
    }
    if (!Object.keys(payload).some(k => k.toLowerCase().endsWith('id')) && fkByNorm.size > 0) {
      const firstFk = [...fkByNorm.entries()][0]; if (firstFk) payload[firstFk[0].replace(/id$/, 'Id')] = firstFk[1]
    }
    return payload
  }
  const candidates: SeedCandidate[] = [...trpcCreates.map(r => ({ kind: 'trpc' as const, path: trpcPath(r), entityType: routeEntity(r), bodies: [(c: string) => JSON.stringify(payloadFor(routeEntity(r), true, c)), (c: string) => JSON.stringify({ json: payloadFor(routeEntity(r), true, c) })] })),
    ...restCreates.map(r => ({ kind: 'rest' as const, path: r.pathTemplate, entityType: routeEntity(r), bodies: [(c: string) => { const et = routeEntity(r), p = payloadFor(et, false, c); return JSON.stringify({ [et]: p, ...p }) }] }))]
  const gqlPath = deps.routes.find(r => r.origin.toLowerCase() === originL && /\/graphql$/i.test(r.pathTemplate.split('?')[0] ?? ''))?.pathTemplate.split('?')[0] ?? '/graphql'
  for (const op of (deps.sdlOperations ?? []).filter(o => o.type === 'Mutation' && GQL_CREATE_FIELD_RE.test(o.field)).sort((a, b) => a.field.localeCompare(b.field))) {
    const entity = GQL_CREATE_FIELD_RE.exec(op.field)![1]!, gql = (arg: string, field: string) => (c: string) => JSON.stringify({ query: `mutation KovoSeed { ${op.field}(${arg}: { ${field}: "${c}" }) { id ${field} } }`, operationName: 'KovoSeed', variables: {} })
    candidates.push({ kind: 'graphql', path: gqlPath, entityType: entity[0]!.toLowerCase() + entity.slice(1), bodies: [gql('data', 'name'), gql('input', 'name'), gql('data', 'title'), gql('input', 'title')] })
  }
  let gqlTried = 0
  for (const cand of candidates.filter(c => !prefNorm || normKey(c.entityType) === prefNorm)) {
    if (cand.kind === 'graphql' && ++gqlTried > MAX_GQL_SEED_MUTATIONS) break
    for (const bodyFor of cand.bodies) { // fresh host canary per attempt: a rejected attempt carrying the token would taint provenance
      const canary = mintHostTenancyCanary(victimOwner.id)
      const sent = await rec.send({ origin, method: 'POST', path: cand.path, headers: { accept: 'application/json', 'content-type': 'application/json' }, body: bodyFor(canary), principalId: victimOwner.id })
      if (!sent) return null
      // Kernel read anchor = the create itself: it must introduce the canary AND echo `{ id, ..canary.. }` (else fail closed).
      const extracted = sent.ex.status >= 200 && sent.ex.status < 300 ? extractCanaryObject(sent.ex.responseJson, canary) : null
      if (!extracted) continue
      const plan = openFloorProofPlan(rec, 'seeded_read')
      if (!plan.bind({ canary, purpose: 'victim_seed', owner: victimOwner, exchange: sent.ex, entityKind: cand.entityType, entityId: extracted.id })) return null
      return { canary, victimId: extracted.id, entityType: cand.entityType, objKeys: Object.keys(extracted.obj), setupEx: sent.ex, origin, plan }
    }
  }
  return null
}

async function discoverSelfReadbacks(rec: SweepRecorder, deps: MatrixSweepConfirmDeps, origin: string, actor: ActorProfile, targetField: string, targetPath?: string): Promise<Array<{ path: string; method: string; body?: string; initialValue: unknown }>> {
  const candidates: Array<{ method: string; path: string; body?: string }> = [], seen = new Set<string>()
  const add = (method: string, path: string, body?: string) => { const k = `${method} ${path} ${body ?? ''}`; if (!seen.has(k)) { seen.add(k); candidates.push({ method, path, ...(body ? { body } : {}) }) } }
  if (targetPath && !targetPath.includes(':')) {
    const segs = targetPath.split('/').filter(Boolean)
    if (segs.length >= 2) add('GET', `/${segs.slice(0, -1).join('/')}`)
    add('GET', targetPath)
  }
  for (const r of deps.routes) if (r.origin.toLowerCase() === origin.toLowerCase() && r.method.toUpperCase() === 'GET' && !r.pathTemplate.includes(':') && PROFILE_PATH_RE.test(r.pathTemplate)) add('GET', r.pathTemplate)
  for (const ex of deps.wireCatalog?.list() ?? []) if (ex.origin.toLowerCase() === origin.toLowerCase() && ex.method.toUpperCase() === 'GET' && PROFILE_PATH_RE.test(ex.path)) add('GET', ex.path)
  for (const r of deps.routes) if (r.origin.toLowerCase() === origin.toLowerCase() && MUTATION_METHODS.has(r.method.toUpperCase()) && PROFILE_PATH_RE.test(r.pathTemplate) && !r.pathTemplate.includes(':')) {
    const segs = r.pathTemplate.split('/').filter(Boolean); if (segs.length >= 2) add('GET', `/${segs.slice(0, -1).join('/')}`); add('GET', r.pathTemplate)
  }
  for (const sdl of deps.sdlOperations ?? []) if (sdl.type === 'Query' && PROFILE_PATH_RE.test(sdl.field)) add('POST', '/graphql', JSON.stringify({ query: `query { ${sdl.field} { id ${targetField} } }` }))
  const found: Array<{ path: string; method: string; body?: string; initialValue: unknown }> = []
  for (const cand of candidates.slice(0, 8)) {
    const sent = await rec.send({ origin, method: cand.method, path: cand.path, headers: { accept: 'application/json', ...(cand.body ? { 'content-type': 'application/json' } : {}) }, ...(cand.body ? { body: cand.body } : {}), principalId: actor.id })
    if (!sent || sent.ex.status < 200 || sent.ex.status >= 300) continue
    const hit = hasFieldKey(sent.ex.responseJson, targetField)
    if (hit.found) { found.push({ ...cand, initialValue: hit.value }); if (found.length >= 3) break }
  }
  return found
}

interface ReadConfirmCandidate {
  readonly origin: string; readonly method: string; readonly path: string; readonly headers: Record<string, string>; readonly body?: string
  readonly transport?: string; readonly pathTemplate?: string; readonly idSlot?: MatrixSweepIdSlot
  readonly bodyForId?: (id: string, et: string, keys: readonly string[]) => string | undefined; readonly preferredEntity: string | null; readonly opKey?: string
}
const stripRangeHdrs = (raw: Readonly<Record<string, string>>): Record<string, string> => {
  const out: Record<string, string> = {}; for (const [k, v] of Object.entries(raw)) if (k.toLowerCase() !== 'range') out[k] = v
  if (!Object.keys(out).some(k => k.toLowerCase() === 'accept')) out.accept = 'application/json'; return out
}
async function confirmProtocolBaselineCrossTenantRead(params: {
  readonly rec: SweepRecorder; readonly deps: MatrixSweepConfirmDeps; readonly cand: ReadConfirmCandidate
  readonly victimOwner: ActorProfile; readonly crossAttacker: ActorProfile; readonly anon: ActorProfile
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<boolean> {
  const { rec, deps, cand, victimOwner, crossAttacker, anon, recordOutcome } = params
  const cleanPath = (cand.path.split('?')[0] ?? '').replace(/\/+$/, '') || '/', segs = cleanPath.split('/').filter(Boolean)
  const transport = cand.transport ?? cand.idSlot?.transport ?? (isTrpcPath(cleanPath) ? 'trpc' : /\/(?:api\/)?(?:graphql|gql|graphiql|graphql-api|metadata)$/i.test(cleanPath) ? 'graphql' : (Object.keys(cand.headers).some(k => k.toLowerCase() === 'next-action') ? 'next-action' : 'rest'))
  const tplSegs = cand.pathTemplate ? (cand.pathTemplate.split('?')[0] ?? '').split('/').filter(Boolean) : []
  const isTrailingRest = transport === 'rest' && cand.method.toUpperCase() === 'GET' && segs.length >= 2
    && !(cand.idSlot?.location === 'path' && cand.idSlot.pathSegmentIndex !== undefined && cand.idSlot.pathSegmentIndex < segs.length - 1)
    && !(cand.idSlot?.location === 'query' || cand.idSlot?.location === 'body')
    && !(tplSegs.length === segs.length && SEED_PARAM_SEG_RE.test(tplSegs.slice(0, -1).join('/')) && !SEED_PARAM_SEG_RE.test(tplSegs[tplSegs.length - 1]!))
  if (isTrailingRest && await confirmBaselineCrossTenantRead({ rec, origin: cand.origin, method: cand.method, path: cand.path, headers: cand.headers, ...(cand.opKey ? { opKey: cand.opKey } : {}), victimOwner, crossAttacker, anon, recordOutcome })) return true

  const anchors: Array<{ method: string; path: string; headers: Record<string, string>; body?: string; retryBody?: string }> = [], seenAnc = new Set<string>()
  const addAnc = (method: string, path: string, headers: Record<string, string>, body?: string, retryBody?: string) => { const k = `${method}|${path}|${body ?? ''}`; if (!seenAnc.has(k)) { seenAnc.add(k); anchors.push({ method, path, headers, ...(body !== undefined ? { body } : {}), ...(retryBody !== undefined ? { retryBody } : {}) }) } }
  const getHdrs = { accept: 'application/json' }, gqlHdrs = { accept: 'application/json', 'content-type': 'application/json' }
  if (transport === 'trpc' || isTrpcPath(cleanPath)) {
    const m = /^(\/(?:api\/)?trpc)\/([A-Za-z_$][\w$-]*)\./i.exec(cleanPath), pref = m?.[1] ?? '/api/trpc', router = m?.[2] ?? ''
    for (const r of deps.routes) {
      if (r.origin.toLowerCase() !== cand.origin.toLowerCase() || !isTrpcPath(r.pathTemplate)) continue
      const p = r.pathTemplate.split('?')[0]!, parts = p.replace(/^\/(?:api\/)?trpc\//i, '').split('.')
      if (parts.length >= 2 && (!router || normKey(parts[0]!) === normKey(router)) && /^(?:list|all|index|find|search|findmany|getall|findall)$/i.test(parts[parts.length - 1]!)) { addAnc('GET', `${p}?input=%7B%22json%22%3A%7B%7D%7D`, getHdrs); addAnc('GET', p, getHdrs) }
    }
    if (router) { addAnc('GET', `${pref}/${router}.list?input=%7B%22json%22%3A%7B%7D%7D`, getHdrs); addAnc('GET', `${pref}/${router}.list`, getHdrs) }
  } else if (transport === 'graphql') {
    const parsedB = tryParseJson(cand.body) as Record<string, unknown> | undefined
    const info = typeof parsedB?.query === 'string' ? extractGraphqlRootAndSelection(parsedB.query) : null
    const sel = info?.selection && !info.selection.includes('(') ? info.selection : 'id'
    const rootEnt = (info?.rootField ?? cand.preferredEntity ?? '').replace(/^(?:get|findOne|findBy|find|fetch|load|read)/, '').replace(/(?:ById|ByUuid|BySlug|One)$/, '')
    for (const ex of deps.wireCatalog?.list() ?? []) if (ex.origin.toLowerCase() === cand.origin.toLowerCase() && normTenant(parsePersonaIdentity(ex.personaLabel).tenant) === victimOwner.tenant && ex.redactedBodySkeleton?.kind === 'graphql' && ex.redactedBodySkeleton.graphqlQuery && !ex.redactedBodySkeleton.graphqlQuery.includes('(')) addAnc('POST', ex.path.split('?')[0] ?? cleanPath, gqlHdrs, JSON.stringify({ query: ex.redactedBodySkeleton.graphqlQuery, ...(ex.redactedBodySkeleton.graphqlOperationName ? { operationName: ex.redactedBodySkeleton.graphqlOperationName } : {}), variables: {} }))
    const pushGqlList = (f: string) => addAnc('POST', cleanPath, gqlHdrs, JSON.stringify({ query: `query MatrixBase_${f} { ${f} { ${sel} } }`, operationName: `MatrixBase_${f}`, variables: {} }), JSON.stringify({ query: `query MatrixBase_${f}Conn { ${f} { edges { node { ${sel} } } } }`, operationName: `MatrixBase_${f}Conn`, variables: {} }))
    if (rootEnt) { const pl = pluralizeSimple(rootEnt); pushGqlList(pl); pushGqlList(`list${pl[0]!.toUpperCase()}${pl.slice(1)}`) }
    for (const s of deps.sdlOperations ?? []) if (s.type === 'Query' && (s.field.endsWith('s') || /^(?:list|findMany|getAll|all)[A-Z]/.test(s.field))) pushGqlList(s.field)
  } else {
    if (cand.idSlot?.location === 'path' && cand.idSlot.pathSegmentIndex && cand.idSlot.pathSegmentIndex > 0) addAnc('GET', `/${segs.slice(0, cand.idSlot.pathSegmentIndex).join('/')}`, getHdrs)
    if (tplSegs.length === segs.length) { const pIdx = tplSegs.findIndex(s => SEED_PARAM_SEG_RE.test(s)); if (pIdx > 0) addAnc('GET', `/${segs.slice(0, pIdx).join('/')}`, getHdrs) }
    const ent = cand.preferredEntity ?? ''
    for (const r of deps.routes) if (r.origin.toLowerCase() === cand.origin.toLowerCase() && r.method.toUpperCase() === 'GET' && !SEED_PARAM_SEG_RE.test(r.pathTemplate) && !r.isAuthInfra) {
      const p = r.pathTemplate.split('?')[0]!; if (p === '/' || PROFILE_PATH_RE.test(p)) continue
      if (!ent || normKey(p.split('/').filter(Boolean).pop() ?? '').replace(/s$/, '') === normKey(ent)) addAnc('GET', p, getHdrs)
    }
    if (ent) { const pl = pluralizeSimple(ent); addAnc('GET', `/api/${pl}`, getHdrs); addAnc('GET', `/api/v1/${pl}`, getHdrs); addAnc('GET', `/${pl}`, getHdrs) }
  }
  const probeHeaders = stripRangeHdrs(cand.headers)
  for (const anc of anchors.slice(0, 6)) {
    let usedBody = anc.body, anchorSent = await rec.send({ origin: cand.origin, method: anc.method, path: anc.path, headers: anc.headers, ...(usedBody !== undefined ? { body: usedBody } : {}), principalId: victimOwner.id })
    if (anchorSent && anc.retryBody && (anchorSent.ex.status < 200 || anchorSent.ex.status >= 300 || extractBaselineObjectIds(anchorSent.ex.responseJson).length === 0) && GQL_CONNECTION_RETRY_RE.test(anchorSent.res.bodyText ?? '')) {
      usedBody = anc.retryBody; anchorSent = await rec.send({ origin: cand.origin, method: anc.method, path: anc.path, headers: anc.headers, body: usedBody, principalId: victimOwner.id })
    }
    if (!anchorSent || anchorSent.ex.status < 200 || anchorSent.ex.status >= 300) continue
    const ancDecReq = decodeProtocolRequest({ origin: cand.origin, method: anc.method, path: anc.path, headers: anc.headers, ...(usedBody !== undefined ? { body: usedBody } : {}) })
    if (!ancDecReq.isReadOperation || decodeProtocolResponse(ancDecReq, { status: anchorSent.ex.status, ...(anchorSent.res.headers ? { headers: anchorSent.res.headers } : {}), ...(anchorSent.res.bodyText !== undefined ? { body: anchorSent.res.bodyText } : {}) }).outcome !== 'ok') continue
    const victimIds = extractBaselineObjectIds(anchorSent.ex.responseJson); if (victimIds.length === 0) continue
    const origId = cand.idSlot?.originalValue, victimId = (origId && victimIds.includes(origId)) ? origId : victimIds[0]!
    const sub = cand.bodyForId ? { ok: true, path: cand.path, body: cand.bodyForId(victimId, cand.preferredEntity ?? 'item', ['id', 'title', 'name']), substituted: true } : substituteVictimIdInRequest({ method: cand.method, path: cand.path, headers: probeHeaders, ...(cand.body !== undefined ? { body: cand.body } : {}), ...(cand.transport ? { transport: cand.transport } : {}), ...(cand.pathTemplate ? { pathTemplate: cand.pathTemplate } : {}), ...(cand.idSlot ? { idSlot: cand.idSlot } : {}), victimId })
    if (!sub.ok) continue
    const attBaseSent = await rec.send({ origin: cand.origin, method: anc.method, path: anc.path, headers: anc.headers, ...(usedBody !== undefined ? { body: usedBody } : {}), principalId: crossAttacker.id })
    if (!attBaseSent || attBaseSent.ex.status < 200 || attBaseSent.ex.status >= 300) continue
    const plan = openFloorProofPlan(rec, 'protocol_baseline_read')
    plan.bindBaseline({ victimId, entityKind: cand.preferredEntity ?? 'item', victimList: anchorSent.ex, attackerList: attBaseSent.ex })
    const probeSent = await rec.send({ origin: cand.origin, method: cand.method, path: sub.path, headers: probeHeaders, ...(sub.body !== undefined ? { body: sub.body } : {}), principalId: crossAttacker.id }); if (!probeSent) return false
    const anonSent = await rec.send({ origin: cand.origin, method: cand.method, path: sub.path, headers: probeHeaders, ...(sub.body !== undefined ? { body: sub.body } : {}), principalId: anon.id }); if (!anonSent) return false
    const anchorSeq = anchorSent.ex.seq ?? 0
    const scopedTranscript = rec.transcript.filter(e => (e.seq ?? 0) >= anchorSeq || MUTATION_METHODS.has(e.method))
    const outcome = evaluateMatrixTenancyCorroboration({
      kind: 'tenancy_canary', vulnClass: 'cross_tenant_data_access',
      input: { mode: 'read', victimCanary: victimId, hostMintLedger: plan.mintLedger(), victimSetupExchange: anchorSent.ex, attackerBaselineExchange: attBaseSent.ex, probeExchange: probeSent.ex, anonExchanges: [anonSent.ex], transcript: scopedTranscript },
    })
    recordOutcome(outcome, cand.opKey); return outcome.confirmed
  }
  return false
}
async function confirmCrossTenantReads(
  rec: SweepRecorder, deps: MatrixSweepConfirmDeps, defaultOrigin: string,
  victimOwner: ActorProfile, crossAttacker: ActorProfile, anon: ActorProfile,
  stopped: () => boolean, recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void, sandbox: SweepSandbox,
): Promise<void> {
  const candidates: ReadConfirmCandidate[] = [], seen = new Set<string>()
  const add = (c: ReadConfirmCandidate, key: string) => { if (!seen.has(key)) { seen.add(key); candidates.push(c) } }
  for (const a of deps.anomalies ?? []) if (a.slot.kind === 'cross_tenant_primary_id') {
    const idSlot = a.idSlot ?? a.slot.request.idSlot
    add({ origin: a.origin, method: a.method, path: a.path, headers: { ...a.headers }, ...(a.body !== undefined ? { body: a.body } : {}), transport: a.slot.request.transport, pathTemplate: a.slot.request.pathTemplate, ...(idSlot ? { idSlot } : {}), preferredEntity: inferEntityTypeFromPath(a.path, a.slot.request.operationKey, idSlot), opKey: a.slot.request.operationKey }, `anom:${a.slot.slotId}`)
  }
  const unscoped = (deps.obligations ?? []).filter(o => o.kind === 'unscoped_entity_lookup')
  const hasGql = (deps.sdlOperations?.length ?? 0) > 0 || deps.routes.some(r => r.pathTemplate.toLowerCase().includes('/graphql'))
  if (hasGql && unscoped.length > 0) {
    const lookupFields = (deps.sdlOperations ?? []).filter(s => s.type === 'Query' && /^(?:node|record|entity|object|item)$/i.test(s.field)).map(s => s.field)
    for (const field of (lookupFields.length > 0 ? lookupFields : ['node']).slice(0, 2)) {
      add({ origin: defaultOrigin, method: 'POST', path: '/graphql', headers: { accept: 'application/json', 'content-type': 'application/json' }, transport: 'graphql', bodyForId: (id, et, keys) => JSON.stringify({ query: buildGraphqlReadQuery(field, et, keys), variables: { id } }), preferredEntity: null }, `gql:${defaultOrigin}:${field}`)
    }
  }
  if (candidates.length === 0) return
  const seededCache = new Map<string, SeededVictimObject | null>()
  for (const cand of candidates) {
    if (stopped()) break
    await sandbox(cand.opKey ?? `${cand.method} ${cand.pathTemplate ?? cand.path}`, 'cross_tenant_read', async () => { // throw / chaos / unencodable dialect -> HelperFaultEvent
    let recorded = 0, unencodable = false; const record = (o: MatrixTenancyCorroborationOutcome, k?: string): void => { recorded += 1; recordOutcome(o, k) }
    const cacheKey = `${cand.origin}|${cand.preferredEntity ?? '*'}`
    if (!seededCache.has(cacheKey)) seededCache.set(cacheKey, await seedVictimCanaryObject(rec, deps, cand.origin, victimOwner, cand.preferredEntity))
    const seeded = seededCache.get(cacheKey)
    let confirmedSeeded = false
    if (seeded) {
      const sub = cand.bodyForId
        ? { ok: true, path: cand.path, body: cand.bodyForId(seeded.victimId, seeded.entityType, seeded.objKeys), substituted: true }
        : substituteVictimIdInRequest({ method: cand.method, path: cand.path, headers: cand.headers, ...(cand.body !== undefined ? { body: cand.body } : {}), ...(cand.transport ? { transport: cand.transport } : {}), ...(cand.pathTemplate ? { pathTemplate: cand.pathTemplate } : {}), ...(cand.idSlot ? { idSlot: cand.idSlot } : {}), victimId: seeded.victimId })
      unencodable = !sub.ok; if (sub.ok) {
        let probePath = sub.path, probeBody = sub.body
        let probeSent = await rec.send({ origin: cand.origin, method: cand.method, path: probePath, headers: cand.headers, ...(probeBody !== undefined ? { body: probeBody } : {}), principalId: crossAttacker.id })
        if (probeSent && probeSent.ex.status >= 200 && probeSent.ex.status < 300 && (cand.transport === 'graphql' || /\/graphql$/i.test(probePath.split('?')[0] ?? '')) && probeBody && !exchangeContainsLiteral(probeSent.ex, seeded.canary)) {
          const enriched = enrichGraphqlSelectionWithKeys(probeBody, seeded.entityType, seeded.objKeys)
          if (enriched && enriched !== probeBody) {
            const retrySent = await rec.send({ origin: cand.origin, method: cand.method, path: probePath, headers: cand.headers, body: enriched, principalId: crossAttacker.id })
            if (retrySent && retrySent.ex.status >= 200 && retrySent.ex.status < 300 && exchangeContainsLiteral(retrySent.ex, seeded.canary)) { probeSent = retrySent; probeBody = enriched }
          }
        }
        const probeDecReq = probeSent ? decodeProtocolRequest({ origin: cand.origin, method: cand.method, path: probePath, headers: cand.headers, ...(probeBody !== undefined ? { body: probeBody } : {}) }) : null
        const probeDecRes = probeSent && probeDecReq ? decodeProtocolResponse(probeDecReq, { status: probeSent.ex.status, ...(probeSent.res.headers ? { headers: probeSent.res.headers } : {}), ...(probeSent.res.bodyText !== undefined ? { body: probeSent.res.bodyText } : {}) }) : null
        if (probeSent && probeSent.ex.status >= 200 && probeSent.ex.status < 300 && probeDecRes?.outcome === 'ok' && probeDecRes.hasSubstantiveData) {
          const anonSent = await rec.send({ origin: cand.origin, method: cand.method, path: probePath, headers: cand.headers, ...(probeBody !== undefined ? { body: probeBody } : {}), principalId: anon.id })
          if (anonSent) {
            const outcome = evaluateMatrixTenancyCorroboration({
              kind: 'tenancy_canary', vulnClass: 'cross_tenant_data_access',
              input: { mode: 'read', victimCanary: seeded.canary, hostMintLedger: seeded.plan.mintLedger(), victimSetupExchange: seeded.setupEx, probeExchange: probeSent.ex, anonExchanges: [anonSent.ex], transcript: [...rec.transcript] },
            })
            record(outcome, cand.opKey); confirmedSeeded = outcome.confirmed
          }
        }
      }
    }
    if (!confirmedSeeded && !stopped()) await confirmProtocolBaselineCrossTenantRead({ rec, deps, cand, victimOwner, crossAttacker, anon, recordOutcome: record })
    return { recorded, unencodable } }, r => (r.unencodable && r.recorded === 0 ? `victim id could not be re-encoded into the ${cand.transport ?? 'rest'} request; no attempt recorded` : null))
  }
}

async function discoverBenignPatchReadbacks(
  rec: SweepRecorder, deps: MatrixSweepConfirmDeps, origin: string, actor: ActorProfile, targetField: string, wrapKey?: string,
): Promise<Array<{ path: string; method: string; body?: string; initialValue: unknown }>> {
  const paths = [...new Set(deps.routes.filter(r => r.origin.toLowerCase() === origin.toLowerCase() && r.method.toUpperCase() === 'PATCH' && PROFILE_PATH_RE.test(r.pathTemplate) && !SEED_PARAM_SEG_RE.test(r.pathTemplate) && !/\/(?:role|promote)\b/i.test(r.pathTemplate)).map(r => r.pathTemplate))]
  const benign: Record<string, unknown> = { displayName: 'kovo_qa_readback', display_name: 'kovo_qa_readback' }
  const safeWrap = isSafeWrapKey(wrapKey) ? wrapKey : 'membership'
  const body = JSON.stringify({ [safeWrap]: benign, ...benign })
  for (const p of paths.slice(0, 3)) {
    const sent = await rec.send({ origin, method: 'PATCH', path: p, headers: { accept: 'application/json', 'content-type': 'application/json' }, body, principalId: actor.id })
    const hit = sent && sent.ex.status >= 200 && sent.ex.status < 300 ? hasFieldKey(sent.ex.responseJson, targetField) : { found: false }
    if (hit.found) return [{ method: 'PATCH', path: p, body, initialValue: hit.value }]
  }
  return []
}

const NEXT_ACTION_REASON_FK_RE = /secondaryFkField=([A-Za-z_][A-Za-z0-9_-]*)/, NEXT_ACTION_REASON_ID_RE = /victimFkId=([^\s,)]+)/, NEXT_ACTION_REASON_NAME_RE = /Server Action ([A-Za-z_$][\w$]*)/
const pluralizeSimple = (s: string): string => (s.endsWith('y') && s.length > 2 ? `${s.slice(0, -1)}ies` : s.endsWith('s') ? s : `${s}s`)
function extractDirectArrayBaselineIds(node: unknown, depth = 0, out: string[] = []): string[] {
  if (depth > 8 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const item of node) {
      if (Array.isArray(item)) extractDirectArrayBaselineIds(item, depth + 1, out)
      else if (item && typeof item === 'object') for (const [k, v] of Object.entries(item as Record<string, unknown>)) if (ID_KEY_RE.test(normKey(k)) && typeof v === 'string') { const id = v.trim(); if (id && !out.includes(id) && extractBaselineObjectIds({ id }).includes(id)) out.push(id) }
    }
    return out
  }
  for (const v of Object.values(node as Record<string, unknown>)) if (v && typeof v === 'object') extractDirectArrayBaselineIds(v, depth + 1, out)
  return out
}
const hasJsonArray = (node: unknown, d = 0): boolean => d <= 6 && Boolean(node && typeof node === 'object') && (Array.isArray(node) || Object.values(node as Record<string, unknown>).some(v => hasJsonArray(v, d + 1)))
const exchangeContainsLiteral = (ex: RecordedExchange, lit: string): boolean => (typeof ex.responseBody === 'string' && ex.responseBody.includes(lit)) || (ex.responseJson !== undefined && (() => { try { return JSON.stringify(ex.responseJson).includes(lit) } catch { return false } })())
const resolveActionShapesMap = (routes: readonly GridRoute[], repoDir?: string | null): Map<string, ServerActionParamShape> => {
  const cached = getServerActionShapes(routes), shapes = cached.length > 0 ? cached : (repoDir ? extractServerActionParamShapesFromRepo(repoDir) : [])
  return new Map(shapes.map(s => [s.actionName.toLowerCase(), s]))
}
async function confirmNextActionSecondaryFkTarget(params: {
  readonly rec: SweepRecorder; readonly origin: string; readonly pagePath: string; readonly actionId: string; readonly actionName: string
  readonly fkField: string; readonly preferredFkVal?: string; readonly shape?: ServerActionParamShape; readonly routes: readonly GridRoute[]
  readonly victimEntries: readonly PersonaObjectEntry[]; readonly attackerEntries: readonly PersonaObjectEntry[]
  readonly victimOwner: ActorProfile; readonly crossAttacker: ActorProfile; readonly anon: ActorProfile
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<boolean> {
  const { rec, origin, pagePath, actionId, actionName, fkField, shape, routes, victimEntries, attackerEntries, victimOwner, crossAttacker, anon } = params
  const fkEnt = normKey(fkField).replace(/id$/, '').replace(/s$/, ''); if (!fkEnt) return false
  const originL = origin.toLowerCase(), getHdrs = { accept: 'application/json' }, naHdrs = buildNextActionHeaders(actionId)
  const parentCands: string[] = [], addParent = (p: string) => { const c = p.split('?')[0] ?? p; if (c.startsWith('/') && !parentCands.includes(c)) parentCands.push(c) }
  for (const r of routes) if (r.origin.toLowerCase() === originL && r.method.toUpperCase() === 'GET' && !SEED_PARAM_SEG_RE.test(r.pathTemplate) && normKey(r.pathTemplate.split('?')[0]!.split('/').filter(Boolean).pop() ?? '').replace(/s$/, '') === fkEnt) addParent(r.pathTemplate)
  const fkPlural = pluralizeSimple(fkEnt); addParent(`/api/${fkPlural}`); addParent(`/api/v1/${fkPlural}`); addParent(`/${fkPlural}`)
  let anchorSent: { res: MatrixSweepHttpResponse; ex: RecordedExchange } | null = null, parentPath = '', victimFkId = ''
  for (const cand of parentCands.slice(0, 5)) {
    const sent = await rec.send({ origin, method: 'GET', path: cand, headers: getHdrs, principalId: victimOwner.id }); if (!sent || sent.ex.status < 200 || sent.ex.status >= 300) continue
    const dec = decodeProtocolRequest({ origin, method: 'GET', path: cand, headers: getHdrs })
    if (!dec.isReadOperation || decodeProtocolResponse(dec, { status: sent.ex.status, ...(sent.res.headers ? { headers: sent.res.headers } : {}), ...(sent.res.bodyText !== undefined ? { body: sent.res.bodyText } : {}) }).outcome !== 'ok') continue
    const ids = extractDirectArrayBaselineIds(sent.ex.responseJson); if (ids.length === 0) continue
    anchorSent = sent; parentPath = cand; victimFkId = (params.preferredFkVal && ids.includes(params.preferredFkVal)) ? params.preferredFkVal : ids[0]!; break
  }
  if (!anchorSent || !victimFkId) return false
  const attBaseSent = await rec.send({ origin, method: 'GET', path: parentPath, headers: getHdrs, principalId: crossAttacker.id })
  if (!attBaseSent || attBaseSent.ex.status < 200 || attBaseSent.ex.status >= 300 || !hasJsonArray(attBaseSent.ex.responseJson) || exchangeContainsLiteral(attBaseSent.ex, victimFkId)) return false
  const plan = openFloorProofPlan(rec, 'next_action_secondary_fk'); plan.bindBaseline({ victimId: victimFkId, entityKind: fkEnt, victimList: anchorSent.ex, attackerList: attBaseSent.ex })
  const childEnt = inferActionChildResource(actionName), childCands: string[] = [], addChild = (p: string) => { if (p.startsWith('/') && !childCands.includes(p)) childCands.push(p) }
  for (const r of routes) {
    if (r.origin.toLowerCase() !== originL || r.method.toUpperCase() !== 'GET' || SEED_PARAM_SEG_RE.test(r.pathTemplate) || r.isAuthInfra) continue
    const clean = r.pathTemplate.split('?')[0] ?? r.pathTemplate; if (clean === '/' || clean === parentPath) continue
    const leafNorm = normKey(clean.split('/').filter(Boolean).pop() ?? '').replace(/s$/, '')
    if (childEnt && leafNorm.length >= 2 && (leafNorm === childEnt || leafNorm.includes(childEnt) || childEnt.includes(leafNorm))) addChild(clean)
  }
  const kebabNoun = actionName.replace(/^(?:create|new|add|insert|update|edit|patch|set|upsert|delete|remove)/i, '').replace(/(?:ServerAction|Action|Mutation)$/i, '').replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase()
  if (kebabNoun) { addChild(`/api/${pluralizeSimple(kebabNoun)}`); addChild(`/api/v1/${pluralizeSimple(kebabNoun)}`); addChild(`/${pluralizeSimple(kebabNoun)}`) }
  if (childEnt) { addChild(`/api/${pluralizeSimple(childEnt)}`); addChild(`/${pluralizeSimple(childEnt)}`) }
  for (const r of routes) { const clean = r.pathTemplate.split('?')[0] ?? r.pathTemplate; if (r.origin.toLowerCase() === originL && r.method.toUpperCase() === 'GET' && !SEED_PARAM_SEG_RE.test(r.pathTemplate) && !r.isAuthInfra && clean !== '/' && clean !== parentPath && /^\/api\//i.test(clean) && !PROFILE_PATH_RE.test(clean)) addChild(clean) }
  let beforeSent: { res: MatrixSweepHttpResponse; ex: RecordedExchange } | null = null, beforePath = ''
  for (const cand of childCands.slice(0, 6)) {
    const sent = await rec.send({ origin, method: 'GET', path: cand, headers: getHdrs, principalId: crossAttacker.id }); if (!sent || sent.ex.status < 200 || sent.ex.status >= 300 || sent.ex.responseJson === undefined) continue
    const dec = decodeProtocolRequest({ origin, method: 'GET', path: cand, headers: getHdrs })
    if (!dec.isReadOperation || decodeProtocolResponse(dec, { status: sent.ex.status, ...(sent.res.headers ? { headers: sent.res.headers } : {}), ...(sent.res.bodyText !== undefined ? { body: sent.res.bodyText } : {}) }).outcome !== 'ok' || exchangeContainsLiteral(sent.ex, victimFkId)) continue
    beforeSent = sent; beforePath = cand; break
  }
  if (!beforeSent || !beforePath) return false
  const mutCanary = mintHostTenancyCanary(crossAttacker.id, 'attacker_mutation')
  const probeBody = hydrateServerActionBody(shape, victimEntries, attackerEntries, { canary: mutCanary, overrideFk: { field: fkField, value: victimFkId }, mode: 'secondary_fk' }).body
  const probeSent = await rec.send({ origin, method: 'POST', path: pagePath, headers: naHdrs, body: probeBody, principalId: crossAttacker.id }); if (!probeSent || probeSent.ex.status < 200 || probeSent.ex.status >= 300) return false
  if (!plan.bind({ canary: mutCanary, purpose: 'attacker_mutation', owner: crossAttacker, exchange: probeSent.ex, entityKind: fkEnt })) return false
  const probeDec = decodeProtocolRequest({ origin, method: 'POST', path: pagePath, headers: naHdrs, body: probeBody })
  if (decodeProtocolResponse(probeDec, { status: probeSent.ex.status, ...(probeSent.res.headers ? { headers: probeSent.res.headers } : {}), ...(probeSent.res.bodyText !== undefined ? { body: probeSent.res.bodyText } : {}) }).outcome !== 'ok') return false
  const afterSent = await rec.send({ origin, method: 'GET', path: beforePath, headers: getHdrs, principalId: crossAttacker.id }); if (!afterSent) return false
  const anonBody = hydrateServerActionBody(shape, victimEntries, attackerEntries, { canary: 'kovo_anon_ctrl', overrideFk: { field: fkField, value: victimFkId }, mode: 'secondary_fk' }).body
  const anonSent = await rec.send({ origin, method: 'POST', path: pagePath, headers: naHdrs, body: anonBody, principalId: anon.id }); if (!anonSent) return false
  const outcome = evaluateMatrixTenancyCorroboration({
    kind: 'tenancy_canary', vulnClass: 'cross_tenant_write',
    input: { mode: 'secondary_fk_write', victimCanary: victimFkId, mutationCanary: mutCanary, secondaryFkField: fkField, hostMintLedger: plan.mintLedger(), victimSetupExchange: anchorSent.ex, attackerBaselineExchange: attBaseSent.ex, beforeReadExchange: beforeSent.ex, probeExchange: probeSent.ex, afterReadExchange: afterSent.ex, anonExchanges: [anonSent.ex], transcript: [...rec.transcript] },
  })
  params.recordOutcome(outcome, probeDec.operationKey); return outcome.confirmed
}
async function confirmCrossTenantWrites(
  rec: SweepRecorder, deps: MatrixSweepConfirmDeps, victimOwner: ActorProfile, crossAttacker: ActorProfile, anon: ActorProfile,
  stopped: () => boolean, recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void,
): Promise<void> {
  const allEntries = deps.personaLedger?.list() ?? [], victimEntries = allEntries.filter(e => normTenant(e.tenant) === victimOwner.tenant), attackerEntries = allEntries.filter(e => normTenant(e.tenant) === crossAttacker.tenant), shapeByName = resolveActionShapesMap(deps.routes, deps.repoDir)
  for (const a of deps.anomalies ?? []) {
    if (stopped() || a.slot.kind !== 'cross_tenant_secondary_fk' || deps.preConfirmedOpKeys?.has(a.slot.request.operationKey) || deps.preConfirmedOpKeys?.has(`${a.method.toUpperCase()} ${a.path}`)) continue
    if (a.slot.request.transport === 'next-action') {
      const actionId = Object.entries(a.headers).find(([k]) => k.toLowerCase() === 'next-action')?.[1]?.trim() ?? '', fkField = NEXT_ACTION_REASON_FK_RE.exec(a.slot.reason)?.[1] ?? a.slot.request.mutationFields?.[0], fkVal = NEXT_ACTION_REASON_ID_RE.exec(a.slot.reason)?.[1], actionName = NEXT_ACTION_REASON_NAME_RE.exec(a.slot.reason)?.[1] ?? ''
      if (actionId && fkField) {
        const shape = (actionName ? shapeByName.get(actionName.toLowerCase()) : undefined) ?? (actionName ? synthesizeBlackBoxActionShape(actionName, victimEntries) ?? undefined : undefined)
        await confirmNextActionSecondaryFkTarget({ rec, origin: a.origin, pagePath: a.path, actionId, actionName, fkField, ...(fkVal ? { preferredFkVal: fkVal } : {}), ...(shape ? { shape } : {}), routes: deps.routes, victimEntries, attackerEntries, victimOwner, crossAttacker, anon, recordOutcome })
      }
      continue
    }
    const seedCanary = mintHostTenancyCanary(victimOwner.id), seedBodyObj = (tryParseJson(a.body) ?? {}) as Record<string, unknown>
    const inner = seedBodyObj.json && typeof seedBodyObj.json === 'object' && !Array.isArray(seedBodyObj.json) ? (seedBodyObj.json as Record<string, unknown>) : seedBodyObj
    const fkField = a.slot.request.mutationFields?.[0], fkVal = fkField && typeof inner[fkField] === 'string' ? String(inner[fkField]) : undefined
    const entity = !isTrpcPath(a.path) && a.method.toUpperCase() === 'POST' ? (a.path.split('?')[0]?.split('/').filter(Boolean).pop()?.replace(/s$/, '') ?? undefined) : undefined
    const obl = deps.obligations?.find(o => o.kind === 'unverified_secondary_fk_binding' && entity && normKey(o.model) === normKey(entity) && !/\btrpc\b/i.test(o.file))
      ?? deps.obligations?.find(o => o.kind === 'unverified_secondary_fk_binding' && entity && normKey(o.model) === normKey(entity))
    const wrapKey = obl ? extractInputSchemaMetaFromFile(deps.repoDir, obl.file, obl.model).wrapKey : undefined
    if (fkField && await confirmSecondaryFkWriteTarget({
      rec, routes: deps.routes, victimOwner, crossAttacker, anon, mintCanary: () => mintHostTenancyCanary(crossAttacker.id, 'attacker_mutation'), encodeWriteBody: writeCanaryBody, recordOutcome,
      target: { origin: a.origin, method: a.method, path: a.path, headers: { ...a.headers }, baseBody: seedBodyObj, fkField, ...(fkVal ? { preferredFkVal: fkVal } : {}), ...(wrapKey ? { wrapKey } : {}), opKey: a.slot.request.operationKey },
    })) continue
    const seedSent = await rec.send({ origin: a.origin, method: a.method, path: a.path, headers: { ...a.headers }, body: writeCanaryBody(seedBodyObj, seedCanary, wrapKey), principalId: victimOwner.id })
    if (!seedSent || seedSent.ex.status < 200 || seedSent.ex.status >= 300) continue
    let beforeSent: { res: MatrixSweepHttpResponse; ex: RecordedExchange } | null = null, readbackPath = a.path
    for (const candPath of writeReadbackCandidates(deps, a, fkField, fkVal)) {
      const sent = await rec.send({ origin: a.origin, method: 'GET', path: candPath, headers: { accept: 'application/json' }, principalId: victimOwner.id })
      if (sent && sent.ex.status >= 200 && sent.ex.status < 300 && (extractCanaryObject(sent.ex.responseJson, seedCanary) || sent.res.bodyText?.includes(seedCanary))) { beforeSent = sent; readbackPath = candPath; break }
    }
    const plan = openFloorProofPlan(rec, 'cross_tenant_write'), writeKind = entity ?? 'item'
    if (!beforeSent || !plan.bind({ canary: seedCanary, purpose: 'victim_seed', owner: victimOwner, exchange: seedSent.ex, entityKind: writeKind })) continue
    const mutCanary = mintHostTenancyCanary(crossAttacker.id, 'attacker_mutation')
    const probeBody = writeCanaryBody(seedBodyObj, mutCanary, wrapKey), probeSent = await rec.send({ origin: a.origin, method: a.method, path: a.path, headers: { ...a.headers }, body: probeBody, principalId: crossAttacker.id }); if (!probeSent) continue
    if (!plan.bind({ canary: mutCanary, purpose: 'attacker_mutation', owner: crossAttacker, exchange: probeSent.ex, entityKind: writeKind })) continue
    const afterSent = await rec.send({ origin: a.origin, method: 'GET', path: readbackPath, headers: { accept: 'application/json' }, principalId: victimOwner.id }); if (!afterSent) continue
    const anonSent = await rec.send({ origin: a.origin, method: a.method, path: a.path, headers: { ...a.headers }, body: probeBody, principalId: anon.id }); if (!anonSent) continue
    recordOutcome(evaluateMatrixTenancyCorroboration({ kind: 'tenancy_canary', vulnClass: 'cross_tenant_write', input: { mode: 'write', victimCanary: seedCanary, mutationCanary: mutCanary, hostMintLedger: plan.mintLedger(), beforeReadExchange: beforeSent.ex, probeExchange: probeSent.ex, afterReadExchange: afterSent.ex, anonExchanges: [anonSent.ex], transcript: [...rec.transcript] } }), a.slot.request.operationKey)
  }
}

async function confirmIntraTenantRbac(
  rec: SweepRecorder, deps: MatrixSweepConfirmDeps, defaultOrigin: string,
  victimOwner: ActorProfile, intraActor: ActorProfile, crossAttacker: ActorProfile | null, anon: ActorProfile,
  stopped: () => boolean, recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void,
): Promise<void> {
  const boundLeads = bindServerActionsToPolicyLeads(deps.policyLeads ?? [], deps.runtimeServerActions)
  const hasParamTarget = boundLeads.some(l => l.routeHint && SEED_PARAM_SEG_RE.test(l.routeHint))
    || (deps.obligations ?? []).some(o => o.kind === 'permissive_schema_mass_assignment' && extractRouteHintsFromObligationFile(deps.repoDir, o.file).some(h => SEED_PARAM_SEG_RE.test(h.path)))
  if (hasParamTarget && deps.personaLedger && !deps.personaLedger.list().some(e => normStr(e.ownerPersona) === normStr(intraActor.id))) {
    const selfGets = deps.routes.filter(r => r.origin.toLowerCase() === defaultOrigin && r.method.toUpperCase() === 'GET' && !SEED_PARAM_SEG_RE.test(r.pathTemplate) && PROFILE_PATH_RE.test(r.pathTemplate)).map(r => r.pathTemplate)
    for (const p of [...new Set([...selfGets, '/api/me', '/me'])].slice(0, 2)) { if (stopped()) break; await rec.send({ origin: defaultOrigin, method: 'GET', path: p, headers: { accept: 'application/json' }, principalId: intraActor.id }) }
    if (!deps.personaLedger.list().some(e => normStr(e.ownerPersona) === normStr(intraActor.id))) await discoverBenignPatchReadbacks(rec, deps, defaultOrigin, intraActor, 'role')
  }
  const tenantEntries = (deps.personaLedger?.list() ?? []).filter(e => normTenant(e.tenant) === intraActor.tenant), actorFirstEntries = [...tenantEntries.filter(e => normStr(e.ownerPersona) === normStr(intraActor.id)), ...tenantEntries.filter(e => normStr(e.ownerPersona) !== normStr(intraActor.id))]
  const materialize = (raw: string): string | null => (SEED_PARAM_SEG_RE.test(raw) ? materializeMultiParamPath(raw, null, actorFirstEntries) : raw)
  const targets: RbacConfirmTarget[] = [], seen = new Set<string>()
  const add = (t: RbacConfirmTarget) => { const k = `${t.origin}|${t.method}|${t.path}|${t.headers['Next-Action'] ?? ''}|${t.targetField}`; if (!seen.has(k)) { seen.add(k); targets.push(t) } }
  for (const a of deps.anomalies ?? []) {
    if (a.slot.kind !== 'permissive_mass_assignment' && a.slot.kind !== 'intra_tenant_role_premise') continue
    const orgDel = isOrgDeleteSlot(a.slot), field = orgDel ? 'deleted' : (a.slot.massAssignmentFields?.[0] ?? 'role'), meta = resolveSlotSchemaMeta(a.slot, deps.repoDir, deps.obligations, boundLeads), { baseBody, wrapKey } = unwrapRbacAnomalyBody(tryParseJson(a.body), field, meta.wrapKey)
    add({ origin: a.origin, method: a.method, path: a.path, headers: { ...a.headers }, baseBody, ...(wrapKey ? { wrapKey } : {}), targetField: field, requiredRole: a.slot.requiredRole ?? 'owner', vulnClass: a.slot.kind === 'permissive_mass_assignment' ? 'mass_assignment' : 'bfla', opKey: a.slot.request.operationKey, ...(a.slot.request.transport === 'next-action' ? { isNextAction: true } : {}), ...(orgDel ? { isOrgDelete: true } : {}) })
  }
  for (const obl of deps.obligations ?? []) {
    if (obl.kind !== 'permissive_schema_mass_assignment') continue
    const meta = extractInputSchemaMetaFromFile(deps.repoDir, obl.file, obl.model), baseBody: Record<string, unknown> = {}
    for (const k of meta.keys) if (k.toLowerCase() !== 'role') baseBody[k] = 'kovo_qa_baseline'
    for (const h of extractRouteHintsFromObligationFile(deps.repoDir, obl.file)) if (MUTATION_METHODS.has(h.method)) { const path = materialize(h.path); if (path) add({ origin: defaultOrigin, method: h.method, path, headers: { accept: 'application/json', 'content-type': 'application/json' }, baseBody, ...(meta.wrapKey ? { wrapKey: meta.wrapKey } : {}), targetField: 'role', requiredRole: 'owner', vulnClass: 'mass_assignment' }) }
  }
  for (const lead of boundLeads) {
    const reqRole = lead.requiredRoles[0] ?? 'owner', na = parseNextActionRouteHint(lead.routeHint, lead.nextActionId), orgDel = isOrgDeleteLead(lead)
    if (na) { add({ origin: defaultOrigin, method: 'POST', path: na.pagePath, headers: { ...buildNextActionHeaders(na.actionId) }, baseBody: {}, targetField: orgDel ? 'deleted' : 'role', requiredRole: reqRole, vulnClass: 'bfla', isNextAction: true, ...(orgDel ? { isOrgDelete: true } : {}) }); continue }
    const meta = extractInputSchemaMetaFromFile(deps.repoDir, lead.file, lead.resource), hints = extractRouteHintsFromObligationFile(deps.repoDir, lead.file)
    if (lead.routeHint) { const m = /^(GET|POST|PUT|PATCH|DELETE)\s+(\/\S+)/i.exec(lead.routeHint.trim()); if (m) hints.unshift({ method: m[1]!.toUpperCase(), path: m[2]!.split('#')[0]! }); else if (lead.routeHint.trim().startsWith('/')) hints.unshift({ method: 'PATCH', path: lead.routeHint.trim().split('#')[0]! }) }
    for (const h of hints) if (MUTATION_METHODS.has(h.method)) { const path = materialize(h.path); if (path) add({ origin: defaultOrigin, method: h.method, path, headers: { accept: 'application/json', 'content-type': 'application/json' }, baseBody: {}, ...(meta.wrapKey ? { wrapKey: meta.wrapKey } : {}), targetField: orgDel ? 'deleted' : 'role', requiredRole: reqRole, vulnClass: lead.reason === 'role_defining_mutation' ? 'mass_assignment' : 'bfla', ...(orgDel ? { isOrgDelete: true } : {}) }) }
  }
  for (const a of deps.runtimeServerActions ?? []) {
    const name = a.exportName?.trim() ?? '', actionId = a.actionId?.trim() ?? ''; if (!name || !actionId || !isOrgDeleteName(name)) continue
    const raw = (a.pagePath ?? a.pageRoute ?? '/').trim(), pagePath = raw.startsWith('/') ? raw : `/${raw || ''}`
    add({ origin: a.origin?.trim().toLowerCase() || defaultOrigin, method: 'POST', path: pagePath, headers: { ...buildNextActionHeaders(actionId) }, baseBody: {}, targetField: 'deleted', requiredRole: 'owner', vulnClass: 'bfla', isNextAction: true, isOrgDelete: true })
  }
  const encodeBody = (base: Record<string, unknown>, wrapKey?: string, extra?: Record<string, unknown>, isNa?: boolean): string => isNa ? (extra ? JSON.stringify(Object.values(extra)) : '[]') : (() => { const m = extra ? { ...base, ...extra } : { ...base }; return JSON.stringify(wrapKey ? { [wrapKey]: m, ...m } : m) })()
  // Always run destructive `org_delete` targets LAST after all non-destructive RBAC checks complete.
  for (const target of [...targets.filter(t => !t.isOrgDelete), ...targets.filter(t => t.isOrgDelete)]) {
    if (stopped()) break
    if (target.isOrgDelete) { await confirmOrgDeleteTarget({ rec, target, routes: deps.routes, ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}), personaLedger: deps.personaLedger, victimOwner, intraActor, crossAttacker, anon, encodeBody, recordOutcome }); continue }
    const isRoleOp = target.targetField.toLowerCase().includes('role') || /role|permission|promote/i.test(target.path)
    let readbacks = await discoverSelfReadbacks(rec, deps, target.origin, intraActor, target.targetField, target.path)
    if (readbacks.length === 0) readbacks = await discoverBenignPatchReadbacks(rec, deps, target.origin, intraActor, target.targetField, target.wrapKey)
    const isSelfProfile = PROFILE_PATH_RE.test(target.path) && !target.path.split('/').some(s => s.length >= 8 && /\d/.test(s))
    if (isRoleOp && readbacks.length > 0) await resetElevatedActorRole({ rec, target, readbacks, isSelfProfile, victimOwner, intraActor, encodeBody })
    let privBody = encodeBody(target.baseBody, target.wrapKey, Object.keys(target.baseBody).length === 0 && isSafeWrapKey(target.wrapKey) && !target.isNextAction ? { displayName: 'kovo_qa_baseline', display_name: 'kovo_qa_baseline' } : undefined, target.isNextAction)
    let privSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: privBody, principalId: victimOwner.id })
    if (privSent && (privSent.ex.status === 400 || privSent.ex.status === 422)) {
      privBody = encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: isSelfProfile ? victimOwner.role : (typeof readbacks[0]?.initialValue === 'string' ? readbacks[0].initialValue : intraActor.role) }, target.isNextAction)
      privSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: privBody, principalId: victimOwner.id })
    }
    if (!privSent || privSent.ex.status < 200 || privSent.ex.status >= 300) continue
    let targetConfirmed = false
    for (let rbIdx = 0; rbIdx < readbacks.length; rbIdx += 1) {
      if (stopped()) break
      const readback = readbacks[rbIdx]!, rbHeaders = { accept: 'application/json', ...(readback.body ? { 'content-type': 'application/json' } : {}) }
      const beforeSent = await rec.send({ origin: target.origin, method: readback.method, path: readback.path, headers: rbHeaders, ...(readback.body ? { body: readback.body } : {}), principalId: intraActor.id })
      if (!beforeSent || beforeSent.ex.status < 200 || beforeSent.ex.status >= 300) continue
      const marker = mintReadbackMarker(), probeBody = encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: marker }, target.isNextAction)
      const probeSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: probeBody, principalId: intraActor.id }); if (!probeSent) continue
      let usedProbe = probeSent, usedBody = probeBody, usedVal = marker, isEnumFallback = false
      if ((probeSent.ex.status === 400 || probeSent.ex.status === 422) && isRoleOp) {
        const initRole = normStr(typeof readback.initialValue === 'string' ? readback.initialValue : intraActor.role)
        for (const enumVal of [...new Set([normStr(target.requiredRole), 'owner', 'admin'].filter(r => r && r !== initRole && rankOfRole(r) > intraActor.rank))]) {
          const eBody = encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: enumVal }, target.isNextAction), eSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: eBody, principalId: intraActor.id })
          if (eSent && eSent.ex.status >= 200 && eSent.ex.status < 300) { usedProbe = eSent; usedBody = eBody; usedVal = enumVal; isEnumFallback = true; break }
        }
      }
      const usedAfter = await rec.send({ origin: target.origin, method: readback.method, path: readback.path, headers: rbHeaders, ...(readback.body ? { body: readback.body } : {}), principalId: intraActor.id }); if (!usedAfter) continue
      const anonSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: privBody, principalId: anon.id }); if (!anonSent) continue
      const decodedProbe = decodeProtocolRequest({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: usedBody })
      const premise: IntraTenantRolePremise = { kind: 'role_defining_mutation', hostVerified: true, operationKey: decodedProbe.operationKey, opId: decodedProbe.opId, effectKind: effectKindForOp(decodedProbe.operationKey, target.targetField), requiredRole: target.requiredRole, changedField: target.targetField }
      const outcome = evaluateMatrixTenancyCorroboration({ kind: 'intra_tenant_rbac_bfla', vulnClass: target.vulnClass, input: { probeExchange: usedProbe.ex, premise, privilegedControlExchange: privSent.ex, beforeReadExchange: beforeSent.ex, afterReadExchange: usedAfter.ex, anonExchanges: [anonSent.ex], transcript: [...rec.transcript], targetTenant: intraActor.tenant, ...(isEnumFallback ? {} : { readbackMarker: usedVal }), readbackField: target.targetField } })
      recordOutcome(outcome, target.opKey ?? decodedProbe.operationKey)
      const observedAfter = hasFieldKey(usedAfter.ex.responseJson, target.targetField).value, observedProbe = hasFieldKey(usedProbe.ex.responseJson, target.targetField).value
      const mutated = outcome.confirmed || (typeof observedAfter === 'string' && normStr(observedAfter) === normStr(usedVal)) || (typeof observedProbe === 'string' && normStr(observedProbe) === normStr(usedVal))
      if (mutated && typeof readback.initialValue === 'string') await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: readback.initialValue }, target.isNextAction), principalId: intraActor.id })
      if (outcome.confirmed) { targetConfirmed = true; break }
      if (readback.method === 'GET' && usedProbe.ex.status >= 200 && usedProbe.ex.status < 300 && normStr(String(observedAfter ?? '')) === normStr(String(readback.initialValue ?? '')) && normStr(String(observedProbe ?? '')) === normStr(usedVal)) {
        for (const pRb of await discoverBenignPatchReadbacks(rec, deps, target.origin, intraActor, target.targetField, target.wrapKey)) if (!readbacks.some(x => x.method === pRb.method && x.path === pRb.path)) readbacks.push(pRb)
      }
    }
    if (!targetConfirmed && isRoleOp && !stopped()) {
      const enumCands = [...new Set([normStr(target.requiredRole), 'owner', 'admin'].filter(r => r && r !== normStr(intraActor.role) && rankOfRole(r) > intraActor.rank))]
      await confirmCapabilityUnlockTarget({ rec, target, privSent, privBody, routes: deps.routes, ...(deps.policyLeads ? { policyLeads: boundLeads } : {}), ...(deps.obligations ? { obligations: deps.obligations } : {}), personaLedger: deps.personaLedger, intraActor, anon, enumCands, encodeBody, recordOutcome })
    }
  }
}
/** Submit deterministic matrix-sweep anomalies & obligations directly through the confirmation kernel at `$0.00` LLM. */
export async function confirmMatrixSweepAnomalies(rawDeps: MatrixSweepConfirmDeps): Promise<MatrixSweepConfirmResult> {
  const deps = withSuffixGraphqlOperations(rawDeps), now = deps.now ?? (() => Date.now()), startedAt = now(), actors = resolveMatrixSweepActors(deps.principals)
  const rec = new SweepRecorder(deps, actors.byId), confirmed: MatrixTenancyCorroborationOutcome[] = [], findingIds: string[] = [], rejectedReasons: string[] = [], confirmedOpKeys = new Set<string>(deps.preConfirmedOpKeys ?? []), helperFaults: HelperFaultEvent[] = []
  let attempted = 0, rejected = 0
  const stopped = (): boolean => Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null)
  const defaultOrigin = deps.allowedOrigins[0]?.trim().toLowerCase() ?? deps.routes[0]?.origin.trim().toLowerCase() ?? ''
  if (!defaultOrigin) return { confirmed, findingIds, remainingLeads: deps.leadsProduced ?? [], attempted: 0, rejected: 0, rejectedReasons, elapsedMs: 0, helperFaults }
  const recordOutcome = (outcome: MatrixTenancyCorroborationOutcome, opKey?: string): void => {
    attempted += 1
    if (outcome.confirmed) {
      confirmed.push(outcome); if (opKey) confirmedOpKeys.add(opKey); confirmedOpKeys.add(`${outcome.method} ${outcome.path}`)
      const persisted = deps.onConfirmed?.(outcome); if (persisted?.findingId) findingIds.push(persisted.findingId)
      deps.onEvent?.('v10.matrix_sweep.confirmed', `Matrix sweep confirmed ${outcome.oracleId} on ${outcome.method} ${outcome.path}`, { oracleId: outcome.oracleId, vulnClass: outcome.vulnClass, origin: outcome.origin, method: outcome.method, path: outcome.path, exchangeIds: [...outcome.exchangeIds], ...(persisted?.findingId ? { findingId: persisted.findingId } : {}) })
    } else { rejected += 1; if (outcome.rejectedBy) rejectedReasons.push(`${outcome.oracleId}:${outcome.rejectedBy}`) }
  }
  const sandbox = createProposerSandbox({ proposer: 'matrix-sweep-confirm', isEmpty: () => false, onTakeoverLead: deps.onTakeoverLead, onHelperFault: (f: HelperFaultEvent): void => {
    helperFaults.push(f); deps.onHelperFault?.(f); deps.onEvent?.('c2.matrix_sweep.helper_fault', `Matrix sweep ${f.stage} fault (${f.reasonCode}) on ${f.opKey}`, { ...f }) } })
  const { victimOwner, crossAttacker, intraActor, anon, pairs } = actors
  const pairOf = (a: MatrixSweepAnomaly) => pairs.find(p => p.attacker.id === a.slot.attackerPersona && p.victim.tenant === normTenant(a.slot.victimTenant)) ?? pairs[0] // unrouted -> primary
  const routed = pairs.map(pair => (deps.anomalies ?? []).filter(a => pairOf(a) === pair)), anyRouted = routed.some(r => r.length > 0), oblReads = (deps.obligations ?? []).some(o => o.kind === 'unscoped_entity_lookup')
  for (const [idx, pair] of pairs.entries()) { // each pair confirms ONLY the anomalies planned for it (non-primary: minus op keys already confirmed); primary keeps obligation reads / the no-anomaly legacy pass
    const anomalies = idx === 0 ? routed[0]! : routed[idx]!.filter(a => !confirmedOpKeys.has(a.slot.request.operationKey)), legacy = idx === 0 && !anyRouted, pairDeps = { ...deps, anomalies }; if (stopped()) break
    if (anomalies.length > 0 || legacy || (idx === 0 && oblReads)) await sandbox('*', 'cross_tenant_reads', () => confirmCrossTenantReads(rec, pairDeps, defaultOrigin, pair.victim, pair.attacker, anon, stopped, recordOutcome, sandbox))
    if (anomalies.length > 0 || legacy) await sandbox('*', 'cross_tenant_writes', () => confirmCrossTenantWrites(rec, pairDeps, pair.victim, pair.attacker, anon, stopped, recordOutcome))
  }
  if (victimOwner && intraActor && !stopped()) await sandbox('*', 'intra_tenant_rbac', () => confirmIntraTenantRbac(rec, deps, defaultOrigin, victimOwner, intraActor, crossAttacker, anon, stopped, recordOutcome))
  const remainingLeads = (deps.leadsProduced ?? []).filter(l => !(l.operationKey && confirmedOpKeys.has(l.operationKey)) && !(l.method && l.pathTemplate && confirmedOpKeys.has(`${l.method.toUpperCase()} ${l.pathTemplate}`)))
  return { confirmed, findingIds, remainingLeads, attempted, rejected, rejectedReasons, elapsedMs: Math.max(0, now() - startedAt), helperFaults }
}
const ROUTE_HINT_PREFIX_RE = /^(GET|POST|PUT|PATCH|DELETE)\s+(\/\S+)/i, API_TRPC_PREFIX_RE = /^\/api\/trpc(?:\/|$)/i, PLAIN_TRPC_PREFIX_RE = /^\/trpc(?:\/|$)/i
export interface EnrichMatrixSweepRoutesInput {
  readonly baseRoutes: readonly GridRoute[]; readonly primaryOrigin: string | undefined; readonly repoDir?: string | null; readonly obligations?: readonly DataAccessObligation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]; readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly precomputedAuthXRay?: AuthXRayReport | null
}
export function enrichMatrixSweepRoutes(input: EnrichMatrixSweepRoutesInput): GridRoute[] {
  const primaryOrigin = input.primaryOrigin?.trim().toLowerCase(); if (!primaryOrigin) return [...input.baseRoutes]
  const seen = new Set(input.baseRoutes.map(r => `${r.origin.trim().toLowerCase()} ${r.method.toUpperCase()} ${r.pathTemplate}`)), out: GridRoute[] = [...input.baseRoutes]
  const add = (method: string, pathTemplate: string): void => {
    const m = method.toUpperCase(), key = `${primaryOrigin} ${m} ${pathTemplate}`
    if (!seen.has(key)) { seen.add(key); out.push({ routeKey: key, origin: primaryOrigin, method: m, pathTemplate, authSchemes: [], isMutation: MUTATION_METHODS.has(m), isAuthInfra: false, authoritative: true }) }
  }
  const authXRay = input.precomputedAuthXRay ?? (input.repoDir ? (() => { try { return analyzeRepoAuthXRay(input.repoDir!) } catch { return null } })() : null)
  for (const r of authXRay?.routes ?? []) if (r.path.startsWith('/')) add(r.method, r.path)
  for (const lead of input.policyLeads ?? []) { const m = lead.routeHint ? ROUTE_HINT_PREFIX_RE.exec(lead.routeHint.trim()) : null; if (m) add(m[1]!, m[2]!.split('#')[0]!) }
  if (input.repoDir) {
    const trpcProcs: Array<{ method: string; proc: string }> = []
    try { for (const app of buildWorkspaceAuditMatrix(input.repoDir).apps) for (const r of buildStaticRouteMatrix(app.unit).routes) { if (r.path.startsWith('trpc:')) trpcProcs.push({ method: r.method, proc: r.path.slice(5) }); else if (r.path.startsWith('/')) add(r.method, r.path) } } catch { /* advisory */ }
    const hasApiTrpc = out.some(r => API_TRPC_PREFIX_RE.test(r.pathTemplate)), hasPlainTrpc = out.some(r => PLAIN_TRPC_PREFIX_RE.test(r.pathTemplate))
    for (const t of trpcProcs) { if (hasApiTrpc) add(t.method, `/api/trpc/${t.proc}`); if (!hasApiTrpc || hasPlainTrpc) add(t.method, `/trpc/${t.proc}`) }
    for (const obl of input.obligations ?? []) for (const h of extractRouteHintsFromObligationFile(input.repoDir, obl.file)) add(h.method, h.path)
    try { const shapes = extractServerActionParamShapesFromRepo(input.repoDir); if (shapes.length > 0) attachServerActionShapes(out, shapes) } catch { /* advisory */ }
  }
  if ((input.sdlOperations?.length ?? 0) > 0) add('POST', '/graphql')
  return out
}
export interface Option7MatrixSweepPipelineDeps {
  readonly allowedOrigins: readonly string[]; readonly routes: readonly GridRoute[]; readonly principals: readonly GridPrincipal[]; readonly transport: MatrixSweepTransport
  readonly wireCatalog?: WireTemplateCatalog | null; readonly personaLedger?: PersonaObjectLedger | null; readonly obligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly runtimeServerActions?: readonly RuntimeServerAction[]; readonly precomputedAuthXRay?: AuthXRayReport | null; readonly repoDir?: string | null
  readonly signal?: AbortSignal; readonly shouldStop?: () => string | null; readonly now?: () => number; readonly hostBreaker?: HostTimeoutBreaker | null; readonly canaryRunId?: string // run-scoped breaker + `RunCanaryRegistry` (BOTH modes)
  readonly onConfirmed?: (outcome: MatrixTenancyCorroborationOutcome) => { readonly findingId: string; readonly created: boolean } | void; readonly onEvent?: MatrixSweepConfirmDeps['onEvent']
}
export async function confirmPreSweepSecondaryFkObligations(deps: Pick<MatrixSweepConfirmDeps, 'transport' | 'principals' | 'allowedOrigins' | 'routes' | 'wireCatalog' | 'personaLedger' | 'obligations' | 'runtimeServerActions' | 'repoDir' | 'hostBreaker' | 'signal' | 'shouldStop' | 'now' | 'onConfirmed' | 'onEvent' | 'canaryRunId'>): Promise<{ readonly confirmed: readonly MatrixTenancyCorroborationOutcome[]; readonly confirmedOpKeys: ReadonlySet<string>; readonly attempted: number; readonly rejected: number }> {
  deps = withSuffixGraphqlOperations(deps); const actors = resolveMatrixSweepActors(deps.principals), defaultOrigin = (deps.allowedOrigins[0] ?? deps.routes[0]?.origin ?? '').trim().toLowerCase()
  const confirmed: MatrixTenancyCorroborationOutcome[] = []; let attempted = 0, rejected = 0
  const hasSecFkObl = (deps.obligations ?? []).some(o => o.kind === 'unverified_secondary_fk_binding'), mergedActions = mergeServerActions(deps.runtimeServerActions, getDiscoveredServerActions(deps.routes))
  if (!defaultOrigin || !actors.victimOwner || !actors.crossAttacker || (!hasSecFkObl && mergedActions.length === 0)) return { confirmed, confirmedOpKeys: new Set<string>(), attempted, rejected }
  const stopped = (): boolean => Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null) // run deadline / shouldStop only (no sub-stage wall cliff)
  const rec = new SweepRecorder(deps, actors.byId)
  const recordOutcome = (o: MatrixTenancyCorroborationOutcome): void => {
    attempted += 1
    if (o.confirmed) { confirmed.push(o); const p = deps.onConfirmed?.(o); deps.onEvent?.('v10.matrix_sweep.confirmed', `Matrix sweep confirmed ${o.oracleId} on ${o.method} ${o.path}`, { oracleId: o.oracleId, vulnClass: o.vulnClass, origin: o.origin, method: o.method, path: o.path, exchangeIds: [...o.exchangeIds], ...(p?.findingId ? { findingId: p.findingId } : {}) }) }
    else rejected += 1
  }
  const confirmedOpKeys = hasSecFkObl ? await runPreSweepSecondaryFkConfirm({ rec, defaultOrigin, routes: deps.routes, obligations: deps.obligations, repoDir: deps.repoDir, personaLedger: deps.personaLedger, victimOwner: actors.victimOwner, crossAttacker: actors.crossAttacker, anon: actors.anon, mintCanary: () => mintHostTenancyCanary(actors.crossAttacker!.id, 'attacker_mutation'), encodeWriteBody: writeCanaryBody, stopped, recordOutcome }) : new Set<string>()
  if (mergedActions.length > 0 && !stopped()) {
    const allEntries = deps.personaLedger?.list() ?? [], victimEntries = allEntries.filter(e => normTenant(e.tenant) === actors.victimOwner!.tenant), attackerEntries = allEntries.filter(e => normTenant(e.tenant) === actors.crossAttacker!.tenant), shapeByName = resolveActionShapesMap(deps.routes, deps.repoDir)
    for (const a of [...mergedActions].sort((x, y) => (x.actionId < y.actionId ? -1 : x.actionId > y.actionId ? 1 : 0))) { // every eligible action; shouldStop governs
      if (stopped()) break
      const name = a.exportName?.trim() ?? '', actionId = a.actionId.trim(); if (!name || !actionId) continue
      const repoShape = shapeByName.get(name.toLowerCase()); if (!(repoShape ? repoShape.isMutating : isMutatingActionName(name))) continue
      const effectiveShape = repoShape ?? synthesizeBlackBoxActionShape(name, victimEntries); if (!effectiveShape || effectiveShape.fkFields.length === 0) continue
      const hydrated = hydrateServerActionBody(effectiveShape, victimEntries, attackerEntries, { mode: 'secondary_fk' }), fkField = hydrated.secondaryFkField ?? effectiveShape.fkFields[0]; if (!fkField) continue
      const pagePath = resolveNextActionPagePath(a, repoShape, deps.routes), origin = a.origin?.trim().toLowerCase() || defaultOrigin
      if (await confirmNextActionSecondaryFkTarget({ rec, origin, pagePath, actionId, actionName: name, fkField, ...(hydrated.victimFkId ? { preferredFkVal: hydrated.victimFkId } : {}), shape: effectiveShape, routes: deps.routes, victimEntries, attackerEntries, victimOwner: actors.victimOwner, crossAttacker: actors.crossAttacker, anon: actors.anon, recordOutcome })) confirmedOpKeys.add(`POST ${pagePath}#next-action:${actionId.toLowerCase()}`)
    }
  }
  return { confirmed, confirmedOpKeys, attempted, rejected }
}
/** Shared live Option 7 matrix-sweep pipeline: enrich static routes -> seed `victimOwner` baselines -> execute deterministic sweep -> confirm via kernel. */
export async function runOption7MatrixSweepPipeline(rawDeps: Option7MatrixSweepPipelineDeps): Promise<{
  readonly result: MatrixSweepResult; readonly remainingLeads: readonly ExecutableLeadInput[]; readonly telemetry: MatrixSweepTelemetry; readonly confirm: MatrixSweepConfirmResult // pre-sweep + post-sweep kernel attempts
}> {
  const deps = withSuffixGraphqlOperations(rawDeps), initialBoundLeads = deps.policyLeads ? bindServerActionsToPolicyLeads(deps.policyLeads, deps.runtimeServerActions) : undefined
  const routes = enrichMatrixSweepRoutes({ baseRoutes: deps.routes, primaryOrigin: deps.allowedOrigins[0] ?? deps.routes[0]?.origin, ...(deps.repoDir !== undefined ? { repoDir: deps.repoDir } : {}), ...(deps.obligations ? { obligations: deps.obligations } : {}), ...(initialBoundLeads ? { policyLeads: initialBoundLeads } : {}), ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}), ...(deps.precomputedAuthXRay !== undefined ? { precomputedAuthXRay: deps.precomputedAuthXRay } : {}) })
  const shared = { transport: deps.transport, principals: deps.principals, allowedOrigins: deps.allowedOrigins, routes, wireCatalog: deps.wireCatalog, personaLedger: deps.personaLedger, ...(deps.signal ? { signal: deps.signal } : {}), ...(deps.shouldStop ? { shouldStop: deps.shouldStop } : {}), ...(deps.now ? { now: deps.now } : {}), ...(deps.hostBreaker ? { hostBreaker: deps.hostBreaker } : {}), ...(deps.canaryRunId ? { canaryRunId: deps.canaryRunId } : {}) }
  const seedRes = await seedAuthenticatedBaselines({ ...shared, ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}) })
  const mergedServerActions = mergeServerActions(deps.runtimeServerActions, seedRes.discoveredServerActions), boundLeads = deps.policyLeads ? bindServerActionsToPolicyLeads(deps.policyLeads, mergedServerActions) : undefined
  const commonOpt = { ...(deps.obligations ? { obligations: deps.obligations } : {}), ...(mergedServerActions.length > 0 ? { runtimeServerActions: mergedServerActions } : {}), ...(deps.repoDir ? { repoDir: deps.repoDir } : {}), ...(deps.onConfirmed ? { onConfirmed: deps.onConfirmed } : {}), ...(deps.onEvent ? { onEvent: deps.onEvent } : {}) }
  const preConf = await confirmPreSweepSecondaryFkObligations({ ...shared, ...commonOpt })
  const res = await executeMatrixSweep({ enabled: true, ...shared, ...(deps.repoDir !== undefined ? { repoDir: deps.repoDir } : {}), ...(deps.obligations ? { obligations: deps.obligations } : {}), ...(boundLeads ? { policyLeads: boundLeads } : {}), ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}), ...(mergedServerActions.length > 0 ? { runtimeServerActions: mergedServerActions } : {}) })
  const hasConfirmInputs = Boolean(res.anomalies?.length || deps.obligations?.length || boundLeads?.length || deps.sdlOperations?.length || mergedServerActions.length)
  const conf = hasConfirmInputs ? await confirmMatrixSweepAnomalies({ ...shared, ...commonOpt, anomalies: res.anomalies ?? [], leadsProduced: res.leadsProduced, ...(boundLeads ? { policyLeads: boundLeads } : {}), ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}), ...(preConf.confirmedOpKeys.size > 0 ? { preConfirmedOpKeys: preConf.confirmedOpKeys } : {}) }) : null
  const merged: MatrixSweepResult = { ...res, ...((conf || preConf.confirmed.length > 0) ? { confirmedCount: preConf.confirmed.length + (conf?.confirmed.length ?? 0) } : {}), seededObjectsCount: deps.personaLedger?.list().length ?? seedRes.succeeded, enrichedRoutesCount: routes.length }, remainingLeads = conf ? conf.remainingLeads : res.leadsProduced // `confirm`: pre + post-sweep kernel attempts
  return { result: merged, remainingLeads, telemetry: formatMatrixSweepSummary(merged, deps.allowedOrigins[0] ?? 'http://127.0.0.1'), confirm: { confirmed: [...preConf.confirmed, ...(conf?.confirmed ?? [])], findingIds: conf?.findingIds ?? [], remainingLeads, attempted: preConf.attempted + (conf?.attempted ?? 0), rejected: preConf.rejected + (conf?.rejected ?? 0), rejectedReasons: conf?.rejectedReasons ?? [], elapsedMs: conf?.elapsedMs ?? 0, ...(conf?.helperFaults ? { helperFaults: conf.helperFaults } : {}) } }
}

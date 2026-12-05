/**
 * V10-P2 / V11 Protocol-Agnostic Multi-Persona Matrix Sweep planner & bounded `$0`-LLM executor.
 * Plans signal-prioritized defensive-QA differential slots across REST, tRPC, GraphQL SDL, and Next.js Server Actions
 * over the 4-persona matrix (`org-a:owner`, `org-a:member`, `org-b:owner`, `anon`), governed by run request + wall-clock budgets.
 */
import { createHash } from 'node:crypto'
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import { bindServerActionsToPolicyLeads, type MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { decodeProtocolRequest, decodeProtocolResponse, type DecodedRequest, type DecodedResponse } from '../protocol/operation-ir.ts'
import type { TenancyCanaryMode } from '../kernel/oracles/tenancy-canary.ts'
import { HostQuarantinedError, HostTimeoutBreaker, sendThroughHostBreaker } from './host-timeout-breaker.ts'
import type { ExecutableLeadInput } from './lead-market.ts'
import { isOrgDeleteSlot, resolveSlotSchemaMeta } from './matrix-sweep-confirm-helpers.ts'
import { withSuffixGraphqlOperations, buildProtocolSlotWireFallback, findLeafRouteEntry, inferIdSlotFromRequest, isBaselineSeedOnlyExemplar, isEntityBearingRestReadExemplar, isPolicyBackedDomainMutationSlot, isTrpcPath, materializeMultiParamPath, materializeMutatePath, normalizeSecondaryFkField, parseNextActionRouteHint, planProtocolMatrixSlots, PRIVILEGED_ROLE_OP_RE, READABLE_SECONDARY_FK_FIELDS, resolveSecondaryFkValue, secondaryFkWasRejected, slotStratum, stratifiedSlotOrder, structuralSlotScore } from './matrix-sweep-protocol-slots.ts'
import { buildTenantHeaderBaselineHeaders, harvestExemplarTenantHeaders, planTenantHeaderSwapSlots, type TenantHeaderSwapMeta } from './matrix-sweep-tenant-headers.ts'
import { parsePersonaIdentity, SECONDARY_FK_SLOTS, type PersonaObjectEntry, type PersonaObjectLedger } from './persona-object-ledger.ts'
import { buildPrincipalTopologyGraph, SYNTHETIC_FALLBACK_PERSONAS, type PrincipalTopologyGraph } from './principal-topology.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import { isDefaultOnFlagEnabled } from '../core/fx/runtime-env.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { RedactedBodySkeleton, WireExemplar, WireTemplateCatalog } from './wire-template-catalog.ts'
import { frontierTelemetry, matrixSweepFrontierCoverage } from './option7-frontier-wiring.ts'

export const KOVO_V10_MATRIX_SWEEP_ENV = 'KOVO_V10_MATRIX_SWEEP'

export type MatrixSweepOracleId = 'tenancy_canary' | 'intra_tenant_rbac_bfla'
export type MatrixSweepSlotKind = 'cross_tenant_primary_id' | 'cross_tenant_secondary_fk' | 'intra_tenant_role_premise' | 'permissive_mass_assignment'
export interface MatrixSweepPersona { readonly persona: string; readonly tenant: string; readonly role: string; readonly anonymous: boolean; readonly parentTenant?: string | null }
export interface MatrixSweepIdSlot {
  readonly transport: 'rest' | 'trpc' | 'graphql' | 'next-action' | 'other'
  readonly location: 'path' | 'query' | 'body'
  readonly fieldName: string; readonly originalValue: string
  readonly pathSegmentIndex?: number; readonly superjson?: boolean
}
export interface MatrixSweepRequest {
  readonly transport: string; readonly method: string; readonly path: string; readonly pathTemplate: string; readonly operationKey: string
  readonly headers?: Readonly<Record<string, string>>; readonly mutationFields?: readonly string[]; readonly body?: string; readonly idSlot?: MatrixSweepIdSlot
}
export interface MatrixSweepSlot {
  readonly slotId: string; readonly kind: MatrixSweepSlotKind; readonly oracleId: MatrixSweepOracleId
  readonly mode: TenancyCanaryMode | 'bfla'; readonly attackerPersona: string; readonly victimPersona: string | null
  readonly attackerTenant: string; readonly victimTenant: string | null; readonly request: MatrixSweepRequest
  readonly canaryRole: 'victim_seed' | 'attacker_mutation' | 'none'; readonly requiresExplicitPremise: boolean; readonly requiredRole: string | null
  readonly massAssignmentFields?: readonly string[]; readonly tenantHeaderSwap?: TenantHeaderSwapMeta; readonly reason: string
}
export interface MatrixSweepSkip { readonly kind: MatrixSweepSlotKind; readonly subject: string; readonly reason: string }
export interface MatrixSweepPlan {
  readonly sweepId: string; readonly personas: readonly MatrixSweepPersona[]; readonly slots: readonly MatrixSweepSlot[]
  readonly skipped: readonly MatrixSweepSkip[]; readonly counts: Readonly<Record<MatrixSweepSlotKind, number>>; readonly slotsTotal: number // eligible unique slots before any caller `maxSlots`
}
export interface MatrixSweepInput {
  readonly catalog?: WireTemplateCatalog | null; readonly ledger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly routes?: readonly GridRoute[]; readonly personas?: readonly MatrixSweepPersona[]; readonly maxSlots?: number
  readonly repoDir?: string | null; readonly staticTenantHeaders?: readonly string[]
}
export interface MatrixSweepHttpRequest {
  readonly origin: string; readonly method: string; readonly path: string; readonly headers: Readonly<Record<string, string>>
  readonly query?: Readonly<Record<string, string>>; readonly body?: string; readonly principalId?: string
}
export interface MatrixSweepHttpResponse {
  readonly status: number; readonly exchangeId: string; readonly headers?: Readonly<Record<string, string>>; readonly bodyText?: string
  readonly finalUrl?: string; readonly redirectPaths?: readonly string[]; readonly stateMutated?: boolean; readonly crossTenantData?: boolean; readonly durationMs?: number
}
export type MatrixSweepTransport = (req: MatrixSweepHttpRequest) => Promise<MatrixSweepHttpResponse>
export interface ExecuteMatrixSweepDeps {
  readonly enabled?: boolean; readonly allowedOrigins?: readonly string[]; readonly routes?: readonly GridRoute[]
  readonly principals?: readonly GridPrincipal[]; readonly transport: MatrixSweepTransport
  readonly wireCatalog?: WireTemplateCatalog | null; readonly personaLedger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly repoDir?: string | null; readonly maxSlots?: number; readonly maxRequests?: number; readonly slotTimeoutMs?: number
  readonly maxDurationMs?: number; readonly hostBreaker?: HostTimeoutBreaker | null; readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null; readonly now?: () => number; readonly env?: Readonly<Record<string, string | undefined>>
}
export interface MatrixSweepAnomaly {
  readonly slot: MatrixSweepSlot; readonly origin: string; readonly method: string; readonly path: string; readonly headers: Readonly<Record<string, string>>
  readonly body?: string; readonly idSlot?: MatrixSweepIdSlot; readonly sentMassValues: Readonly<Record<string, unknown>>; readonly variantRes: MatrixSweepHttpResponse
  readonly anonRes: MatrixSweepHttpResponse; readonly victimRes?: MatrixSweepHttpResponse; readonly lead: ExecutableLeadInput
}
export interface MatrixSweepResult {
  readonly sweepId: string; readonly slotsPlanned: number; readonly slotsExecuted: number; readonly anomaliesFound: number
  readonly leadsProduced: readonly ExecutableLeadInput[]; readonly anomalies?: readonly MatrixSweepAnomaly[]; readonly confirmedCount?: number
  readonly seededObjectsCount?: number; readonly enrichedRoutesCount?: number; readonly elapsedMs: number; readonly aborted: boolean
  readonly slotsTotal?: number; readonly slotsProbed?: number; readonly slotsUnreached?: number; readonly stopReason?: string // exact coverage: total = probed + skipped + unreached; stopReason = envelope that ended it
}
export interface MatrixSweepTelemetry {
  readonly note: string; readonly fact: { readonly kind: 'note'; readonly origin: string; readonly summary: string; readonly data: Record<string, unknown> }
}

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PRIMARY_ID_FIELDS: ReadonlySet<string> = new Set(['id', '_id', 'uuid', 'guid', 'uid', 'cuid', 'ulid'])
const TENANT_FIELD_KEYS: ReadonlySet<string> = new Set(['tenant', 'tenantid', 'org', 'orgid', 'organizationid', 'workspaceid'])
const SHARE_OR_GRANT_RE = /(?:share|unshare|grant|revoke|invite|publish|unpublish|makepublic|visibility|collaborator|member)/i
const SHARE_ONLY_RE = /(?:share|unshare|grant|invite|publish|unpublish|makepublic|visibility|collaborator)/i
const LEADING_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/.*)$/i
const TEMPLATE_PARAM_RE = /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[\[?(?:\.\.\.)?[A-Za-z_][A-Za-z0-9_]*\]?\])/
const AUTH_OP_SKIP_RE = /(?:^|[._/-])(?:login|logout|signin|signout|signup|register|resetpassword|forgotpassword|verifyemail|refresh|oauth|callback|health|ping|version|csrf|public)(?:$|[._/-])/i
const PRIVILEGED_READ_OP_RE = /(?:api[-_]?keys?|billing|invoices?|subscription|admin|owner|sso|saml|oidc|scim|webhooks?|tokens?|secrets?|audit|roles?|permissions?|settings?)/i
const TRPC_ROUTE_RE = /^(\/(?:api\/)?trpc)\/([A-Za-z_$][\w$-]*(?:\.[A-Za-z_$][\w$-]*)*)$/i
const TRPC_MUT_ACTION_RE = /^(?:create|new|add|insert|update|edit|patch|set|upsert|delete|remove|destroy|archive|restore|invite|revoke|rotate|promote|demote|transfer|enable|disable|toggle|send|sign|publish|unpublish|share|unshare|grant|cancel|submit)/i
const TRPC_LIST_ACTION_RE = /^(?:list|listAll|getAll|findAll|findMany|all|index|search|query|count|stats|find)$/i
const TRPC_UPDATE_ACTION_RE = /^(?:update|edit|patch|rename|archive)[A-Z0-9_]*$/i
const GQL_VIEWER_RE = /^(?:me|viewer|self|whoami|currentUser|currentWorkspace|currentWorkspaceMember|myProfile|profile|session|account)$/i
const GQL_PATH_RE = /^\/(?:api\/)?(?:graphql|gql|graphiql|graphql-api)$/i, GQL_META_PATH_RE = /^\/(?:api\/)?metadata$/i
const GQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/, GQL_GENERIC_RE = /^(?:node|record|entity|object|item)$/i
const GQL_LIST_PREFIX_RE = /^(?:list|findMany|getAll|getMany|all)[A-Z]/, GQL_NON_PLURAL_S_RE = /(?:status|address|settings|access|auth|metrics|health|progress|alias|basis|exists|success|anonymous)$/i
const GQL_CONN_ERR_RE = /(?:cannot query field ["']?id["']?|connection|edges)/i, API_REST_PREFIX_RE = /^\/(?:api|v\d+|rest)\//i
const REST_READ_SKIP_RE = /(?:^|\/)(?:auth|login|logout|signin|signout|signup|session|me|self|profile|health|ping|metrics|version|csrf|public|_next|assets|static|graphql|gql|metadata|trpc)(?:\/|$)/i
const ENTITY_ID_KEY_RE = /^(?:id|_id|uuid|guid|uid|cuid|ulid|email|[a-z0-9]+(?:Id|_id))$/
/** V11-M4: the planner's only role order (no numeric ROLE_RANK); anon/opaque roles rank -1, never 1. Kernel orders opaque roles by lattice. */
const ROLE_TIERS: readonly (readonly string[])[] = [['superadmin'], ['owner'], ['admin'], ['manager', 'editor', 'billing'], ['member', 'user'], ['viewer', 'readonly', 'guest']]
const CANONICAL_ROLE_TOKENS: readonly string[] = [...ROLE_TIERS.flat(), 'anon', 'anonymous']
const DEFAULT_MAX_REQUESTS = 1_500, DEFAULT_SLOT_TIMEOUT_MS = 4_000 // per-request + per-sweep request envelopes; wall time = caller deadline / shouldStop

export function isV10MatrixSweepEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean { return isDefaultOnFlagEnabled(env[KOVO_V10_MATRIX_SWEEP_ENV]) }
export function normalizeCanonicalRole(rawRole: string | null | undefined, fallback = 'member'): string { return extractRoleToken(rawRole ?? '') ?? extractRoleToken(fallback) ?? 'member' }
const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, ''), normTenant = (raw: string): string => raw.trim().toLowerCase().replace(/_/g, '-')
const isPrimaryIdField = (field: string): boolean => PRIMARY_ID_FIELDS.has(normKey(field)), isSecondaryFkField = (field: string): boolean => SECONDARY_FK_SLOTS.has(normKey(field))
const normRouteTemplate = (raw: string): string => raw.replace(/\[\[\.\.\.([A-Za-z_][A-Za-z0-9_]*)\]\]/g, '[...$1]').replace(/\[\[([A-Za-z_][A-Za-z0-9_]*)\]\]/g, '[$1]')
const makeSlotId = (kind: MatrixSweepSlotKind, parts: readonly string[]): string => `${kind}:${parts.join(':')}`
const slotKey = (slot: MatrixSweepSlot): string => [slot.kind, slot.attackerPersona, slot.victimPersona ?? 'self', slot.request.operationKey, slot.massAssignmentFields?.join('+') ?? ''].join('|') + (slot.tenantHeaderSwap ? `|hdr:${slot.tenantHeaderSwap.headerName}=${slot.tenantHeaderSwap.victimValue}` : '')
function extractRoleToken(raw: string): string | null {
  const lower = raw.trim().toLowerCase()
  if (!lower || lower === 'unknown') return null
  if (lower === 'anonymous' || lower === 'unauthenticated') return 'anon'
  if (CANONICAL_ROLE_TOKENS.includes(lower)) return lower
  if (lower.includes('read-only')) return 'readonly'
  const parts = lower.split(/[^a-z0-9]+/).filter(Boolean), kept = new Set<string>()
  for (let i = 0; i < parts.length; i += 1) if (!(i > 0 && (parts[i - 1] === 'non' || parts[i - 1] === 'not'))) kept.add(parts[i]!)
  for (const tok of CANONICAL_ROLE_TOKENS) if (kept.has(tok)) return tok === 'anonymous' ? 'anon' : tok
  return null
}
export const rankOfRole = (role: string): number => { const tok = extractRoleToken(role), tier = ROLE_TIERS.findIndex(t => tok !== null && t.includes(tok)); return tier < 0 ? -1 : ROLE_TIERS.length - 1 - tier }
/** C8-S6: the one actor topology for planner + confirm (opaque tenants, `rankOfRole` order, parent/child aware). */
export function buildMatrixSweepTopology<P extends MatrixSweepPersona>(personas: readonly P[]): PrincipalTopologyGraph<P> {
  return buildPrincipalTopologyGraph(personas, { rankRole: rankOfRole, describe: p => ({ id: p.persona, tenant: p.tenant, role: p.role, anonymous: p.anonymous, parentTenant: p.parentTenant ?? null }) })
}
const stripTemplateMethod = (template: string): { method?: string; path: string } => { const t = template.trim(), m = LEADING_METHOD_RE.exec(t); return m ? { method: m[1]!.toUpperCase(), path: m[2]!.trim() } : { path: t || '/' } }
function parseExemplarPersona(exemplar: WireExemplar): MatrixSweepPersona {
  const id = parsePersonaIdentity(exemplar.personaLabel), tenant = normTenant(id.tenant), anonymous = id.role === 'anon' || tenant === 'public'
  return { persona: exemplar.personaLabel.trim() || (anonymous ? 'anon' : tenant), tenant, role: id.role, anonymous }
}
const isExemplarMutating = (ex: WireExemplar): boolean => ex.redactedBodySkeleton?.kind === 'graphql' && typeof ex.redactedBodySkeleton.graphqlQuery === 'string' ? /^\s*mutation\b/i.test(ex.redactedBodySkeleton.graphqlQuery) : MUTATING_METHODS.has(ex.method.toUpperCase())
function exemplarProtocolInput(exemplar: WireExemplar): { method: string; path: string; headers: Record<string, string>; body?: unknown } {
  const headers: Record<string, string> = {}, ph = exemplar.protocolHeaders, skel = exemplar.redactedBodySkeleton
  if (ph.nextAction) headers['next-action'] = ph.nextAction
  if (ph.xTrpcSource) headers['x-trpc-source'] = ph.xTrpcSource
  if (ph.apolloRequirePreflight) headers['apollo-require-preflight'] = ph.apolloRequirePreflight
  if (ph.contentType) headers['content-type'] = ph.contentType
  if (ph.accept) headers.accept = ph.accept
  const body: unknown = skel?.kind === 'graphql' && skel.graphqlQuery ? { query: skel.graphqlQuery, ...(skel.graphqlOperationName ? { operationName: skel.graphqlOperationName } : {}), ...(skel.variablesShape ? { variables: skel.variablesShape } : {}) } : skel?.jsonShape
  return { method: exemplar.method, path: exemplar.path, headers, ...(body !== undefined ? { body } : {}) }
}
function requestFor(method: string, path: string, mutationFields?: readonly string[], exemplar?: WireExemplar, idSlot?: MatrixSweepIdSlot): MatrixSweepRequest {
  const proto = exemplar ? exemplarProtocolInput(exemplar) : undefined
  const decoded = decodeProtocolRequest({ method, path, ...(proto ? { headers: proto.headers, ...(proto.body !== undefined ? { body: proto.body } : {}) } : {}) })
  return { transport: decoded.transport, method: method.toUpperCase(), path, pathTemplate: path.includes('?') ? (path.split('?')[0] ?? path) : path, operationKey: decoded.operationKey, ...(mutationFields?.length ? { mutationFields } : {}), ...(idSlot ? { idSlot } : {}) }
}
function findExemplar(exemplars: readonly WireExemplar[], tenant: string, entityKind: string | null, mutating: boolean): WireExemplar | undefined {
  return exemplars.filter(ex => {
    const id = parseExemplarPersona(ex)
    if (id.tenant !== tenant || id.anonymous || isExemplarMutating(ex) !== mutating || (!mutating && isBaselineSeedOnlyExemplar(ex))) return false
    if (!entityKind) return true
    const k = entityKind.toLowerCase(); return ex.pathTemplate.toLowerCase().includes(k) || ex.extractedEntityIds.some(e => e.entityKind.toLowerCase() === k)
  }).sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))[0]
}
function ledgerEntries(ledger: PersonaObjectLedger | null | undefined): readonly PersonaObjectEntry[] {
  return ledger ? ledger.list().filter(e => { const t = e.tenant.trim().toLowerCase(); return t.length > 0 && t !== 'public' && t !== 'anon' && t !== 'anonymous' }).sort((a, b) => a.tenant.localeCompare(b.tenant) || a.entityKind.localeCompare(b.entityKind) || a.fieldName.localeCompare(b.fieldName) || a.resourceId.localeCompare(b.resourceId)) : []
}
const routeEntityMatch = (pathTemplate: string, entityKind: string): boolean => { const k = entityKind.trim().toLowerCase().replace(/s$/, ''); return k.length >= 2 && pathTemplate.split('?')[0]!.toLowerCase().split('/').filter(Boolean).some(s => s.replace(/s$/, '') === k || s.includes(k)) }
function findHydratedRoute(routes: readonly GridRoute[], entityKind: string | null, mutating: boolean, requireParam = false, preferTrpc?: boolean): GridRoute | undefined {
  return routes.filter(r => !r.isAuthInfra && MUTATING_METHODS.has(r.method.toUpperCase()) === mutating && r.pathTemplate.startsWith('/') && (!requireParam || TEMPLATE_PARAM_RE.test(r.pathTemplate)) && (preferTrpc === undefined || isTrpcPath(r.pathTemplate) === preferTrpc) && (!entityKind || routeEntityMatch(r.pathTemplate, entityKind)))
    .sort((a, b) => (TEMPLATE_PARAM_RE.test(b.pathTemplate) ? 1 : 0) - (TEMPLATE_PARAM_RE.test(a.pathTemplate) ? 1 : 0) || a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))[0]
}
const makeReadSlot = (slotId: string, crossAttacker: MatrixSweepPersona, victimPersona: string | null, victimTenant: string, request: MatrixSweepRequest, reason: string): MatrixSweepSlot => ({ slotId, kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read', attackerPersona: crossAttacker.persona, victimPersona, attackerTenant: crossAttacker.tenant, victimTenant, request, canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null, reason })
const makeFkSlot = (slotId: string, attacker: MatrixSweepPersona, victimPersona: string | null, victimTenant: string, request: MatrixSweepRequest, reason: string): MatrixSweepSlot => ({ slotId, kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'write', attackerPersona: attacker.persona, victimPersona, attackerTenant: attacker.tenant, victimTenant, request, canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null, reason })
const makeIntraSlot = (slotId: string, intraActor: MatrixSweepPersona, victimTenant: string, request: MatrixSweepRequest, requiredRole: string, reason: string, opts?: { readonly victimPersona?: string | null; readonly massAssignmentFields?: readonly string[] }): MatrixSweepSlot => ({ slotId, kind: opts?.massAssignmentFields?.length ? 'permissive_mass_assignment' : 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla', attackerPersona: intraActor.persona, victimPersona: opts?.victimPersona ?? null, attackerTenant: victimTenant, victimTenant, request, canaryRole: 'none', requiresExplicitPremise: true, requiredRole, ...(opts?.massAssignmentFields?.length ? { massAssignmentFields: opts.massAssignmentFields } : {}), reason })
function pickEntityVictimEntry(entity: string, entries: readonly PersonaObjectEntry[], allowFallback: boolean): PersonaObjectEntry | undefined {
  if (entries.length === 0) return undefined
  const norm = entity.trim().toLowerCase().replace(/[^a-z0-9]/g, '').replace(/s$/, '')
  if (norm.length >= 2) {
    const exact = entries.find(e => e.entityKind.trim().toLowerCase().replace(/s$/, '') === norm && isPrimaryIdField(e.fieldName))
      ?? entries.find(e => e.entityKind.trim().toLowerCase().replace(/s$/, '') === norm || normKey(e.fieldName).replace(/id$/, '').replace(/s$/, '') === norm)
    if (exact) return exact
  }
  return allowFallback ? (entries.find(e => isPrimaryIdField(e.fieldName)) ?? entries[0]) : undefined
}
function discoverGqlScalarSelection(field: string, exemplars: readonly WireExemplar[], op?: GraphqlSdlOperation): string {
  const extra = op as (GraphqlSdlOperation & { readonly scalarFields?: readonly string[]; readonly selectionSet?: readonly string[] }) | undefined
  const meta = (extra?.scalarFields ?? extra?.selectionSet ?? []).filter(f => GQL_IDENT_RE.test(f))
  if (meta.length > 0) return [...new Set(meta)].join(' ')
  for (const ex of exemplars) {
    const q = ex.redactedBodySkeleton?.kind === 'graphql' ? ex.redactedBodySkeleton.graphqlQuery : undefined
    if (!q || !q.includes(field)) continue
    for (let idx = q.indexOf(field); idx >= 0; idx = q.indexOf(field, idx + field.length)) {
      if ((idx > 0 && /[A-Za-z0-9_]/.test(q[idx - 1]!)) || /[A-Za-z0-9_]/.test(q[idx + field.length] ?? ' ')) continue
      let p = idx + field.length
      while (p < q.length && /\s/.test(q[p]!)) p += 1
      if (q[p] === '(') for (let d = 1, i = p + 1; i < q.length && d > 0; i += 1) { if (q[i] === '(') d += 1; else if (q[i] === ')') d -= 1; p = i + 1 }
      while (p < q.length && /\s/.test(q[p]!)) p += 1
      if (q[p] !== '{') continue
      const scalars: string[] = []
      for (let d = 1, cur = '', i = p + 1; i < q.length && d > 0; i += 1) {
        const ch = q[i]!
        if (ch === '{') { if (d === 1) scalars.pop(); d += 1; cur = '' }
        else if (ch === '}') { if (d === 1 && GQL_IDENT_RE.test(cur) && cur !== '__typename') scalars.push(cur); d -= 1; cur = '' }
        else if (d === 1) { if (/[A-Za-z0-9_]/.test(ch)) cur += ch; else { if (GQL_IDENT_RE.test(cur) && cur !== '__typename') scalars.push(cur); cur = '' } }
      }
      if (scalars.length > 0) return [...new Set(scalars)].slice(0, 12).join(' ')
    }
  }
  return GQL_GENERIC_RE.test(field) ? '__typename id' : 'id'
}

function planExpandedProtocolSlots(args: {
  readonly routes: readonly GridRoute[]; readonly sdlOperations: readonly GraphqlSdlOperation[]; readonly exemplars: readonly WireExemplar[]
  readonly victimEntries: readonly PersonaObjectEntry[]; readonly victimTenant: string; readonly victimOwner: MatrixSweepPersona | undefined
  readonly crossAttacker: MatrixSweepPersona | undefined; readonly intraActor: MatrixSweepPersona | undefined
  readonly policyLeads: readonly MissingRoleGuardLead[]; readonly runtimeServerActions: readonly RuntimeServerAction[]; readonly slots: MatrixSweepSlot[]
}): void {
  const { routes, sdlOperations, exemplars, victimEntries, victimTenant, victimOwner, crossAttacker, intraActor, policyLeads, runtimeServerActions, slots } = args
  const victimPersona = victimOwner?.persona ?? null, existingKeys = new Set(slots.map(slotKey))
  const leadSyms = new Set(policyLeads.flatMap(l => [l.enclosingSymbol, l.operationHint, l.resource].filter(Boolean).map(s => s.toLowerCase())))
  const hasLead = (name: string): boolean => { const lc = name.toLowerCase(); return leadSyms.has(lc) || [...leadSyms].some(s => s.length >= 4 && lc.includes(s)) }
  const pushNew = (s: MatrixSweepSlot): void => { const k = slotKey(s); if (!existingKeys.has(k)) { existingKeys.add(k); slots.push(s) } }
  const postJsonReq = (path: string, bodyObj: unknown, mutationFields?: readonly string[], idSlot?: MatrixSweepIdSlot): MatrixSweepRequest => {
    const dec = decodeProtocolRequest({ method: 'POST', path, headers: { 'content-type': 'application/json' }, body: bodyObj })
    return { transport: dec.transport, method: 'POST', path, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, ...(mutationFields?.length ? { mutationFields } : {}), body: JSON.stringify(bodyObj), ...(idSlot ? { idSlot } : {}) }
  }
  let primaryGql: string | null = null, metaGql: string | null = null
  for (const r of routes) { if (r.isAuthInfra) continue; const c = r.pathTemplate.split('?')[0]?.trim() ?? ''; if (!primaryGql && GQL_PATH_RE.test(c)) primaryGql = c; if (!metaGql && GQL_META_PATH_RE.test(c)) metaGql = c }
  const seenSdl = new Set<string>()
  for (const op of [...sdlOperations].sort((a, b) => a.type.localeCompare(b.type) || a.field.localeCompare(b.field))) {
    const sk = `${op.type}:${op.field}`
    if (seenSdl.has(sk) || !GQL_IDENT_RE.test(op.field) || op.field.startsWith('__') || AUTH_OP_SKIP_RE.test(op.field)) continue
    seenSdl.add(sk)
    const gqlPath = op.file.toLowerCase().includes('metadata') && metaGql ? metaGql : (primaryGql ?? metaGql ?? '/graphql')
    const entity = op.field.replace(/^(?:get|findOne|findMany|findBy|find|fetch|load|read|list|delete|remove|update|create|invite|revoke)/, '').replace(/(?:ById|ByUuid|BySlug|One|Settings|Role|Member|Members)$/, '') || op.field
    if (op.type === 'Query') {
      if (GQL_VIEWER_RE.test(op.field)) continue
      const isList = GQL_LIST_PREFIX_RE.test(op.field) || op.field === 'people' || op.field === 'children' || (op.field.endsWith('s') && op.field.length > 3 && !GQL_NON_PLURAL_S_RE.test(op.field))
      const scalars = discoverGqlScalarSelection(op.field, exemplars, op), entry = isList ? undefined : pickEntityVictimEntry(entity, victimEntries, true)
      const qBody = (prefix: string) => !isList && entry
        ? { query: `query ${prefix}_${op.field}($id: ID!) { ${op.field}(id: $id) { ${scalars} } }`, operationName: `${prefix}_${op.field}`, variables: { id: entry.resourceId } }
        : { query: `query ${prefix}_${op.field} { ${op.field} { ${scalars} } }`, operationName: `${prefix}_${op.field}`, variables: {} }
      if (crossAttacker) {
        const gqlIdSlot: MatrixSweepIdSlot | undefined = !isList && entry ? { transport: 'graphql', location: 'body', fieldName: 'id', originalValue: entry.resourceId } : undefined
        const slot = makeReadSlot(!isList && entry ? `cross_tenant_primary_id:gql:${crossAttacker.persona}:${op.field}:${entry.resourceId}` : `cross_tenant_primary_id:gql-list:${crossAttacker.persona}:${op.field}`, crossAttacker, entry?.ownerPersona.trim() || victimPersona, victimTenant, postJsonReq(gqlPath, qBody(!isList && entry ? 'MatrixRead' : 'MatrixList'), undefined, gqlIdSlot), !isList && entry ? `GraphQL SDL Query ${op.field} on ${gqlPath} with ${victimTenant} ${entry.entityKind} ${entry.resourceId}` : `GraphQL SDL collection Query ${op.field} on ${gqlPath} [collection]`)
        const k = slotKey(slot), prevIdx = scalars !== 'id' ? slots.findIndex(s => slotKey(s) === k) : -1
        if (prevIdx >= 0) slots[prevIdx] = slot; else pushNew(slot)
      }
      if (intraActor && (PRIVILEGED_READ_OP_RE.test(op.field) || hasLead(op.field))) {
        pushNew(makeIntraSlot(`intra_tenant_role_premise:gql-read:${op.field}`, intraActor, victimTenant, postJsonReq(gqlPath, qBody('MatrixRbacRead')), 'owner', `GraphQL SDL privileged read Query ${op.field} on ${gqlPath}`, { victimPersona }))
      }
    } else if (op.type === 'Mutation' && intraActor && (PRIVILEGED_ROLE_OP_RE.test(op.field) || hasLead(op.field))) {
      const entry = pickEntityVictimEntry(entity, victimEntries, true)
      const bodyObj = entry ? { query: `mutation MatrixMut_${op.field}($id: ID!) { ${op.field}(id: $id) { id } }`, operationName: `MatrixMut_${op.field}`, variables: { id: entry.resourceId } } : { query: `mutation MatrixMut_${op.field} { ${op.field} { id } }`, operationName: `MatrixMut_${op.field}`, variables: {} }
      pushNew(makeIntraSlot(`intra_tenant_role_premise:gql:${op.field}`, intraActor, victimTenant, postJsonReq(gqlPath, bodyObj), 'owner', `GraphQL SDL privileged Mutation ${op.field} on ${gqlPath}`))
    }
  }
  for (const r of [...routes].sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))) {
    if (r.isAuthInfra) continue
    const clean = (r.pathTemplate.split('?')[0] ?? '').split('#')[0]?.trim() ?? '', tm = TRPC_ROUTE_RE.exec(clean)
    if (tm && !AUTH_OP_SKIP_RE.test(tm[2]!)) {
      const prefix = tm[1]!, proc = tm[2]!, parts = proc.split('.').filter(Boolean), action = parts[parts.length - 1] ?? '', router = parts.length > 1 ? parts[parts.length - 2]! : ''
      if (!action || GQL_VIEWER_RE.test(action)) continue
      const isMut = MUTATING_METHODS.has(r.method.toUpperCase()) || TRPC_MUT_ACTION_RE.test(action), entity = router || action.replace(/^(?:get|find|list|fetch|load|read|create|update|delete|remove)/i, '')
      const entry = pickEntityVictimEntry(entity, victimEntries, true)
      if (!isMut) {
        const isList = TRPC_LIST_ACTION_RE.test(action) || /^find(?!One$|By)[A-Z]/i.test(action) || (/^get[A-Z].*s$/.test(action) && !GQL_NON_PLURAL_S_RE.test(action))
        const payload: Record<string, unknown> = !isList && entry ? { id: entry.resourceId, ...(!isPrimaryIdField(entry.fieldName) ? { [entry.fieldName]: entry.resourceId } : {}) } : {}
        const wirePath = `${prefix}/${proc}?input=${encodeURIComponent(JSON.stringify({ json: payload }))}`, dec = decodeProtocolRequest({ method: 'GET', path: wirePath })
        const trpcIdSlot: MatrixSweepIdSlot | undefined = !isList && entry ? { transport: 'trpc', location: 'query', fieldName: 'id', originalValue: entry.resourceId, superjson: true } : undefined
        const req: MatrixSweepRequest = { transport: dec.transport, method: 'GET', path: wirePath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, ...(trpcIdSlot ? { idSlot: trpcIdSlot } : {}) }
        if (crossAttacker) pushNew(makeReadSlot(!isList && entry ? `cross_tenant_primary_id:trpc:${crossAttacker.persona}:${proc}:${entry.resourceId}` : `cross_tenant_primary_id:trpc-list:${crossAttacker.persona}:${proc}`, crossAttacker, (!isList && entry ? entry.ownerPersona.trim() : null) || victimPersona, victimTenant, req, !isList && entry ? `tRPC read procedure ${proc} with ${victimTenant} ${entry.entityKind} ${entry.resourceId}` : `tRPC collection read procedure ${proc} [collection]`))
        if (intraActor && (PRIVILEGED_READ_OP_RE.test(proc) || hasLead(proc))) pushNew(makeIntraSlot(`intra_tenant_role_premise:trpc-read:${proc}`, intraActor, victimTenant, req, 'owner', `tRPC privileged read procedure ${proc}`, { victimPersona }))
      } else {
        const isApiTrpc = /^\/api\/trpc\//i.test(clean), wirePath = `${prefix}/${proc}`
        if (intraActor && (PRIVILEGED_ROLE_OP_RE.test(proc) || hasLead(proc))) {
          const payload: Record<string, unknown> = { ...(entry ? { id: entry.resourceId, ...(!isPrimaryIdField(entry.fieldName) ? { [entry.fieldName]: entry.resourceId } : {}) } : {}), name: 'kovo_qa_probe', title: 'kovo_qa_probe' }
          pushNew(makeIntraSlot(`intra_tenant_role_premise:trpc:${proc}`, intraActor, victimTenant, postJsonReq(wirePath, isApiTrpc ? { json: payload } : payload), 'owner', `tRPC privileged mutation ${proc}`))
        }
        if (crossAttacker && victimEntries.length > 0 && (/^(?:create|new|add|insert)[A-Z0-9_]*$/i.test(action) || (TRPC_UPDATE_ACTION_RE.test(action) && !PRIVILEGED_ROLE_OP_RE.test(proc)))) {
          const isUpd = TRPC_UPDATE_ACTION_RE.test(action), fkEntry = isUpd ? entry : (victimEntries.find(e => isSecondaryFkField(e.fieldName)) ?? entry)
          if (fkEntry) {
            const fkField = isUpd ? 'id' : (isPrimaryIdField(fkEntry.fieldName) ? `${fkEntry.entityKind}Id` : fkEntry.fieldName)
            const payload = { [fkField]: fkEntry.resourceId, name: 'kovo_qa_probe', title: 'kovo_qa_probe' }
            pushNew(makeFkSlot(`cross_tenant_secondary_fk:create:${crossAttacker.persona}:${wirePath}:${fkField}:${fkEntry.resourceId}`, crossAttacker, fkEntry.ownerPersona.trim() || victimPersona, victimTenant, postJsonReq(wirePath, isApiTrpc ? { json: payload } : payload, [fkField]), `cross-tenant tRPC ${isUpd ? 'update' : 'create'} (${fkField}=${fkEntry.resourceId}) on POST ${wirePath}`))
          }
        }
      }
      continue
    }
    if (!MUTATING_METHODS.has(r.method.toUpperCase()) && !TEMPLATE_PARAM_RE.test(clean) && API_REST_PREFIX_RE.test(clean) && !REST_READ_SKIP_RE.test(clean)) {
      const leaf = clean.split('/').filter(Boolean).pop()?.toLowerCase().replace(/s$/, '') ?? ''
      const parentFk = victimEntries.find(e => READABLE_SECONDARY_FK_FIELDS.has(normKey(e.fieldName)) && e.entityKind.toLowerCase().replace(/s$/, '') !== leaf)
      const qPath = parentFk && !r.pathTemplate.includes('?') ? `${clean}?${encodeURIComponent(parentFk.fieldName)}=${encodeURIComponent(parentFk.resourceId)}` : clean
      const qSlot: MatrixSweepIdSlot | undefined = parentFk && !r.pathTemplate.includes('?') ? { transport: 'rest', location: 'query', fieldName: parentFk.fieldName, originalValue: parentFk.resourceId } : undefined
      if (crossAttacker) pushNew(makeReadSlot(`cross_tenant_primary_id:rest-col:${crossAttacker.persona}:${clean}`, crossAttacker, parentFk?.ownerPersona.trim() || victimPersona, victimTenant, requestFor(r.method, qPath, undefined, undefined, qSlot), `API REST collection read ${r.method} ${qPath} [collection]`))
      if (intraActor && hasLead(clean)) pushNew(makeIntraSlot(`intra_tenant_role_premise:rest-read:${clean}`, intraActor, victimTenant, requestFor(r.method, qPath), 'owner', `API REST privileged read ${r.method} ${clean}`, { victimPersona }))
    }
  }
  if (intraActor && runtimeServerActions.length > 16) {
    for (const a of [...runtimeServerActions].sort((x, y) => x.actionId.localeCompare(y.actionId))) {
      const name = a.exportName?.trim() ?? '', id = a.actionId.trim(); if (!name || !id || (!PRIVILEGED_ROLE_OP_RE.test(name) && !hasLead(name))) continue
      const pagePath = a.pageRoute?.trim()?.startsWith('/') ? a.pageRoute.trim() : '/', headers = { 'Next-Action': id, Accept: 'text/x-component', 'Content-Type': 'text/plain;charset=UTF-8' }, body = JSON.stringify([victimEntries[0]?.resourceId ?? 'kovo_qa'])
      const dec = decodeProtocolRequest({ method: 'POST', path: pagePath, headers, body })
      pushNew(makeIntraSlot(`intra_tenant_role_premise:next-action:${name}:${id.slice(0, 12).toLowerCase()}`, intraActor, victimTenant, { transport: dec.transport, method: 'POST', path: pagePath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, headers, body }, 'owner', `Next.js Server Action ${name} (${pagePath})`))
    }
  }
}

function planHydratedFallbacks(
  routes: readonly GridRoute[], policyLeads: readonly MissingRoleGuardLead[], victimEntries: readonly PersonaObjectEntry[],
  victimExemplarCount: number, victimTenant: string, victimOwner: MatrixSweepPersona | undefined,
  crossAttacker: MatrixSweepPersona | undefined, intraActor: MatrixSweepPersona | undefined, slots: MatrixSweepSlot[],
): void {
  const findEntry = (hint: string | null): PersonaObjectEntry | undefined =>
    (hint ? victimEntries.find(e => routeEntityMatch(`/${e.entityKind}`, hint) || normKey(e.fieldName).replace(/id$/, '') === normKey(hint).replace(/s$/, '')) : undefined) ?? victimEntries[0]
  if (intraActor) {
    for (const lead of [...policyLeads].sort((a, b) => a.id.localeCompare(b.id))) {
      if (parseNextActionRouteHint(lead.routeHint, lead.nextActionId)) continue
      const hint = lead.routeHint ? stripTemplateMethod(lead.routeHint) : null
      const route = !hint?.path.startsWith('/') ? findHydratedRoute(routes, lead.resource, true) : undefined
      const rawPath = hint?.path.startsWith('/') ? hint.path : route?.pathTemplate
      if (!rawPath || (SHARE_ONLY_RE.test(rawPath) && !PRIVILEGED_ROLE_OP_RE.test(rawPath))) continue
      const normTpl = normRouteTemplate(rawPath), method = hint?.method ?? route?.method ?? 'PATCH'
      const entry = TEMPLATE_PARAM_RE.test(normTpl) ? (findLeafRouteEntry(normTpl, victimEntries) ?? findEntry(lead.resource)) : undefined
      if (TEMPLATE_PARAM_RE.test(normTpl) && !entry) continue
      const path = entry ? materializeMultiParamPath(normTpl, entry.resourceId, victimEntries) : normTpl
      if (!path) continue
      const isRoleMut = lead.reason === 'role_defining_mutation'
      slots.push(makeIntraSlot(makeSlotId(isRoleMut ? 'permissive_mass_assignment' : 'intra_tenant_role_premise', [lead.id, method, path]), intraActor, victimTenant, requestFor(method, path, isRoleMut ? ['role'] : undefined), lead.requiredRoles[0] ?? 'owner', `white-box policy lead ${lead.id} (${lead.file}:${lead.line})`, { ...(isRoleMut ? { massAssignmentFields: ['role'] } : {}) }))
    }
  }
  const resolveLeafPath = (normTpl: string, entry: PersonaObjectEntry): { leaf: PersonaObjectEntry; path: string } | null => {
    const direct = materializeMultiParamPath(normTpl, entry.resourceId, victimEntries)
    if (direct) return { leaf: entry, path: direct }
    const alt = victimEntries.find(e => e.resourceId !== entry.resourceId && isPrimaryIdField(e.fieldName)) ?? victimEntries.find(e => e.resourceId !== entry.resourceId)
    const altPath = alt ? materializeMultiParamPath(normTpl, alt.resourceId, victimEntries) : null
    return alt && altPath ? { leaf: alt, path: altPath } : null
  }
  if (crossAttacker && victimEntries.length > 0) {
    const primaryFallback = victimEntries.find(e => isPrimaryIdField(e.fieldName)) ?? victimEntries[0]
    for (const r of [...routes].sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate))) {
      if (r.isAuthInfra || MUTATING_METHODS.has(r.method.toUpperCase()) || !TEMPLATE_PARAM_RE.test(r.pathTemplate)) continue
      const normTpl = normRouteTemplate(r.pathTemplate)
      const entry = findLeafRouteEntry(normTpl, victimEntries)
        ?? victimEntries.find(e => routeEntityMatch(normTpl, e.entityKind) || routeEntityMatch(normTpl, e.fieldName.replace(/(_?id)$/i, '')))
        ?? (normTpl.split('/').filter(s => TEMPLATE_PARAM_RE.test(s)).length === 1 ? primaryFallback : undefined)
      if (!entry) continue
      const res = resolveLeafPath(normTpl, entry)
      if (!res) continue
      const rSlot = inferIdSlotFromRequest({ transport: 'rest', method: r.method, path: res.path, pathTemplate: normTpl, originalValue: res.leaf.resourceId, fieldName: res.leaf.fieldName })
      slots.push(makeReadSlot(makeSlotId('cross_tenant_primary_id', ['route', crossAttacker.persona, res.leaf.resourceId, r.pathTemplate]), crossAttacker, res.leaf.ownerPersona.trim() || victimOwner?.persona || null, victimTenant, requestFor(r.method, res.path, undefined, undefined, rSlot), `hydrated parameterized route ${r.method} ${r.pathTemplate} with ${victimTenant} ${res.leaf.entityKind} ${res.leaf.resourceId}`))
    }
  }
  if (intraActor && (victimExemplarCount > 0 || victimEntries.length > 0)) {
    for (const r of [...routes].sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))) {
      const method = r.method.toUpperCase(), isPrivPath = PRIVILEGED_ROLE_OP_RE.test(r.pathTemplate)
      if (r.isAuthInfra || !MUTATING_METHODS.has(method) || (!isPrivPath && method !== 'DELETE') || (SHARE_ONLY_RE.test(r.pathTemplate) && !isPrivPath)) continue
      const normTpl = normRouteTemplate(r.pathTemplate)
      const entry = TEMPLATE_PARAM_RE.test(normTpl) ? (findLeafRouteEntry(normTpl, victimEntries) ?? findEntry(normTpl.split('/').filter(s => s && !TEMPLATE_PARAM_RE.test(s)).pop() ?? null)) : undefined
      if (TEMPLATE_PARAM_RE.test(normTpl) && !entry) continue
      const path = entry ? resolveLeafPath(normTpl, entry)?.path ?? null : normTpl
      if (!path) continue
      slots.push(makeIntraSlot(makeSlotId('intra_tenant_role_premise', ['route', r.method, path]), intraActor, victimTenant, requestFor(r.method, path), 'owner', `hydrated privileged mutation ${r.method} ${r.pathTemplate} with ${victimTenant} baseline`))
    }
  }
}

function slotPriority(slot: MatrixSweepSlot): number {
  if (slot.kind === 'permissive_mass_assignment' || slot.reason.startsWith('white-box policy lead ') || slot.reason.startsWith('unscoped ') || slot.reason.startsWith('unverified secondary-FK ')) return 0
  if (slot.request.method === 'DELETE') return 6
  if (slot.tenantHeaderSwap) return 4
  if (slot.kind === 'cross_tenant_primary_id') return slot.reason.includes('[collection]') ? 5 : 1
  if (slot.kind === 'intra_tenant_role_premise') return 2
  return 3
}

/** ONE victim frame (victim tenant + owner, optional intra-tenant actor, ONE cross-tenant attacker) -> every slot incl. tenant-header swaps; the caller dedups + orders across frames. */
interface SweepFrameActors { readonly victimTenant: string; readonly victimOwner?: MatrixSweepPersona; readonly intraActor?: MatrixSweepPersona; readonly crossAttacker?: MatrixSweepPersona }
interface SweepPlanCtx { readonly input: MatrixSweepInput; readonly exemplars: readonly WireExemplar[]; readonly entries: readonly PersonaObjectEntry[]; readonly obligations: readonly DataAccessObligation[]; readonly routes: NonNullable<MatrixSweepInput['routes']>; readonly maxSlots: number }
function planFrameSlots(ctx: SweepPlanCtx, frame: SweepFrameActors): { readonly slots: MatrixSweepSlot[]; readonly skipped: MatrixSweepSkip[]; readonly slotScores: Map<string, number> } {
  const { input, exemplars, entries, obligations, routes, maxSlots } = ctx, { victimTenant, victimOwner, intraActor, crossAttacker } = frame, victimEntries = entries.filter(e => normTenant(e.tenant) === victimTenant)
  const slots: MatrixSweepSlot[] = [], skipped: MatrixSweepSkip[] = [], slotScores = new Map<string, number>()
  for (const entry of victimEntries) {
    const victimPersona = entry.ownerPersona.trim() || null
    const readEx = findExemplar(exemplars, victimTenant, entry.entityKind, false), mutEx = findExemplar(exemplars, victimTenant, entry.entityKind, true)
    if (isPrimaryIdField(entry.fieldName)) {
      if (!crossAttacker) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'no cross-tenant owner persona' }); continue }
      const hydratedRead = findHydratedRoute(routes, entry.entityKind, false, true)
      const template = entry.sampleReadTemplate?.trim() || readEx?.pathTemplate || hydratedRead?.pathTemplate
      if (!template) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'no host-observed read template' }); continue }
      const parsedTpl = stripTemplateMethod(template), useEx = !entry.sampleReadTemplate?.trim() && readEx?.redactedBodySkeleton?.kind === 'graphql' ? readEx : undefined
      const method = useEx ? useEx.method : (parsedTpl.method ?? 'GET'), path = useEx ? useEx.path : materializeMultiParamPath(normRouteTemplate(template), entry.resourceId, victimEntries)
      if (!path) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'unresolved multi-param read template' }); continue }
      const pSlot = inferIdSlotFromRequest({ method, path, pathTemplate: normRouteTemplate(template), originalValue: entry.resourceId, fieldName: entry.fieldName })
      slots.push(makeReadSlot(makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, entry.resourceId]), crossAttacker, victimPersona, victimTenant, requestFor(method, path, undefined, useEx, pSlot), `cross-tenant primary-id read of ${entry.entityKind} ${entry.resourceId} (${entry.fieldName})`))
    } else if (crossAttacker && READABLE_SECONDARY_FK_FIELDS.has(normKey(entry.fieldName))) {
      const hydratedRead = findHydratedRoute(routes, entry.entityKind, false, true)
      const path = hydratedRead ? materializeMultiParamPath(normRouteTemplate(hydratedRead.pathTemplate), entry.resourceId, victimEntries) : null
      if (hydratedRead && path) slots.push(makeReadSlot(makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, entry.resourceId, entry.fieldName]), crossAttacker, victimPersona, victimTenant, requestFor(hydratedRead.method, path, undefined, undefined, inferIdSlotFromRequest({ transport: 'rest', method: hydratedRead.method, path, pathTemplate: normRouteTemplate(hydratedRead.pathTemplate), originalValue: entry.resourceId, fieldName: entry.fieldName })), `cross-tenant secondary-FK read of ${entry.entityKind} ${entry.resourceId} (${entry.fieldName}) via ${hydratedRead.pathTemplate}`))
    }
    if (isSecondaryFkField(entry.fieldName)) {
      if (!crossAttacker) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'no cross-tenant owner persona' }); continue }
      const hydratedMut = findHydratedRoute(routes, entry.entityKind, true)
      const template = entry.sampleMutateTemplate?.trim() || mutEx?.pathTemplate || hydratedMut?.pathTemplate
      if (!template) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'no host-observed mutate template' }); continue }
      const parsedTpl = stripTemplateMethod(template), fields = [entry.fieldName], mutPath = materializeMultiParamPath(normRouteTemplate(template), entry.resourceId, victimEntries)
      if (!mutPath) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'unresolved multi-param mutate template' }); continue }
      slots.push(makeFkSlot(makeSlotId('cross_tenant_secondary_fk', [crossAttacker.persona, entry.resourceId, entry.fieldName]), crossAttacker, victimPersona, victimTenant, requestFor(parsedTpl.method ?? mutEx?.method ?? hydratedMut?.method ?? 'POST', mutPath, fields, mutEx), `cross-tenant secondary-FK write binding ${entry.fieldName} on ${entry.entityKind}`))
    }
  }
  for (const obligation of obligations) {
    if (!intraActor && !crossAttacker) break
    if (obligation.kind === 'unscoped_entity_lookup') {
      const entry = victimEntries.find(e => (e.entityKind.toLowerCase() === obligation.model.toLowerCase() || e.fieldName.toLowerCase() === obligation.model.toLowerCase()) && (isPrimaryIdField(e.fieldName) || Boolean(e.sampleReadTemplate))) ?? victimEntries.find(e => routeEntityMatch(`/${e.entityKind}`, obligation.model))
      const ex = findExemplar(exemplars, victimTenant, obligation.model, false), hRead = findHydratedRoute(routes, obligation.model, false, true) ?? findHydratedRoute(routes, obligation.model, false)
      const template = entry?.sampleReadTemplate?.trim() || ex?.pathTemplate || hRead?.pathTemplate
      if (!entry || !template) { skipped.push({ kind: 'cross_tenant_primary_id', subject: obligation.id, reason: 'obligation model has no ledger id + read template' }); continue }
      const attacker = crossAttacker ?? intraActor!, oblReadPath = materializeMultiParamPath(normRouteTemplate(template), entry.resourceId, victimEntries)
      if (!oblReadPath) { skipped.push({ kind: 'cross_tenant_primary_id', subject: obligation.id, reason: 'unresolved multi-param obligation read template' }); continue }
      slots.push(makeReadSlot(makeSlotId('cross_tenant_primary_id', [obligation.id, entry.resourceId]), attacker, entry.ownerPersona.trim() || null, victimTenant, requestFor('GET', oblReadPath, undefined, undefined, inferIdSlotFromRequest({ method: 'GET', path: oblReadPath, pathTemplate: normRouteTemplate(template), originalValue: entry.resourceId, fieldName: entry.fieldName })), `unscoped ${obligation.model} lookup (${obligation.file}:${obligation.line})`))
    } else if (obligation.kind === 'unverified_secondary_fk_binding') {
      const wantsTrpc = /\btrpc\b/i.test(obligation.file)
      const ex = findExemplar(exemplars, victimTenant, obligation.model, true)
      const hMut = ex ? undefined : (findHydratedRoute(routes, obligation.model, true, false, wantsTrpc) ?? findHydratedRoute(routes, obligation.model, true))
      const template = ex?.pathTemplate ?? hMut?.pathTemplate
      const rawFields = obligation.secondaryFkFields.length > 0 ? obligation.secondaryFkFields : obligation.missingPredicates
      const fields = rawFields.map(f => normalizeSecondaryFkField(f, { language: obligation.language, isTrpc: Boolean(template && isTrpcPath(template)), existingKeys: victimEntries.map(e => e.fieldName) }))
      const entry = (fields[0] ? resolveSecondaryFkValue(fields[0], victimEntries) : undefined) ?? victimEntries.find(e => e.entityKind.toLowerCase() === obligation.model.toLowerCase() || fields.some(f => normKey(f) === normKey(e.fieldName))) ?? victimEntries[0]
      if (!template || !entry || fields.length === 0) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: obligation.id, reason: 'obligation lacks a bound object + mutate template' }); continue }
      const attacker = crossAttacker ?? intraActor!, oblMutPath = materializeMutatePath(normRouteTemplate(template), victimEntries)
      if (!oblMutPath) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: obligation.id, reason: 'unresolved multi-param obligation mutate template' }); continue }
      slots.push(makeFkSlot(makeSlotId('cross_tenant_secondary_fk', [obligation.id, entry.resourceId, fields.join('+')]), attacker, entry.ownerPersona.trim() || null, victimTenant, requestFor(ex?.method ?? hMut?.method ?? 'POST', oblMutPath, fields, ex), `unverified secondary-FK binding (${obligation.file}:${obligation.line})`))
    } else if (obligation.kind === 'permissive_schema_mass_assignment') {
      if (!intraActor) continue
      const ex = findExemplar(exemplars, victimTenant, obligation.model, true) ?? findExemplar(exemplars, victimTenant, null, true)
      const hMut = ex ? undefined : findHydratedRoute(routes, obligation.model, true), rawPath = ex?.pathTemplate ?? hMut?.pathTemplate
      const fields = obligation.secondaryFkFields.length > 0 ? obligation.secondaryFkFields : obligation.missingPredicates
      const paramEntry = rawPath && TEMPLATE_PARAM_RE.test(rawPath) ? (victimEntries.find(e => routeEntityMatch(`/${e.entityKind}`, obligation.model)) ?? victimEntries[0]) : undefined
      if (!rawPath || fields.length === 0 || (TEMPLATE_PARAM_RE.test(rawPath) && !paramEntry)) { skipped.push({ kind: 'permissive_mass_assignment', subject: obligation.id, reason: 'obligation lacks a mutate template + caller-bindable fields' }); continue }
      const path = paramEntry ? materializeMultiParamPath(normRouteTemplate(rawPath), paramEntry.resourceId, victimEntries) : rawPath
      if (!path) { skipped.push({ kind: 'permissive_mass_assignment', subject: obligation.id, reason: 'unresolved multi-param mass-assignment template' }); continue }
      slots.push(makeIntraSlot(makeSlotId('permissive_mass_assignment', [obligation.id, fields.join('+')]), intraActor, victimTenant, requestFor(ex?.method ?? hMut?.method ?? 'PATCH', path, fields, ex), 'owner', `permissive mass assignment on ${obligation.model} requires an explicit role premise (${obligation.file}:${obligation.line})`, { massAssignmentFields: fields }))
    }
  }
  const seenIntra = new Set<string>(), seenMultiRead = new Set<string>(); let victimExemplarCount = 0
  for (const exemplar of exemplars) {
    const id = parseExemplarPersona(exemplar)
    if (id.tenant !== victimTenant || id.anonymous) continue
    victimExemplarCount += 1
    const reqBase = requestFor(exemplar.method, exemplar.path, undefined, exemplar)
    const exSlot = inferIdSlotFromRequest({ transport: reqBase.transport, method: exemplar.method, path: exemplar.path, pathTemplate: exemplar.pathTemplate, victimEntries })
    const req: MatrixSweepRequest = exSlot ? { ...reqBase, idSlot: exSlot } : reqBase
    const allowRestRead = req.transport === 'rest' && isEntityBearingRestReadExemplar(exemplar, victimEntries)
    if (crossAttacker && !isExemplarMutating(exemplar) && (req.transport !== 'rest' || allowRestRead) && !isBaselineSeedOnlyExemplar(exemplar, req) && !seenMultiRead.has(req.operationKey)) {
      seenMultiRead.add(req.operationKey)
      slots.push(makeReadSlot(makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, req.operationKey]), crossAttacker, id.persona, victimTenant, req, `cross-tenant ${req.transport} read differential on ${req.operationKey}`))
      continue
    }
    if (!intraActor || rankOfRole(id.role) <= rankOfRole(intraActor.role) || !isExemplarMutating(exemplar) || SHARE_OR_GRANT_RE.test(exemplar.path) || seenIntra.has(req.operationKey)) continue
    seenIntra.add(req.operationKey)
    slots.push(makeIntraSlot(makeSlotId('intra_tenant_role_premise', [req.operationKey]), intraActor, victimTenant, req, id.role, 'owner-observed mutation; member-vs-owner confirmation requires an explicit host premise (never inferred)'))
  }
  const boundLeads = bindServerActionsToPolicyLeads(input.policyLeads ?? [], input.runtimeServerActions)
  planHydratedFallbacks(routes, boundLeads, victimEntries, victimExemplarCount, victimTenant, victimOwner, crossAttacker, intraActor, slots)
  planProtocolMatrixSlots({ sdlOperations: input.sdlOperations ?? [], routes, victimEntries, victimTenant, crossAttacker, intraActor, policyLeads: boundLeads, obligations, exemplars, ...(input.runtimeServerActions ? { runtimeServerActions: input.runtimeServerActions } : {}), slots, slotScores })
  planExpandedProtocolSlots({ routes, sdlOperations: input.sdlOperations ?? [], exemplars, victimEntries, victimTenant, victimOwner, crossAttacker, intraActor, policyLeads: boundLeads, runtimeServerActions: input.runtimeServerActions ?? [], slots })
  slots.push(...planTenantHeaderSwapSlots({ ledger: input.ledger ?? null, exemplars, routes, victimOwner, attackerOwner: crossAttacker, victimEntries, ...(input.repoDir !== undefined ? { repoDir: input.repoDir } : {}), ...(input.staticTenantHeaders ? { staticHeaders: input.staticTenantHeaders } : {}), maxSlots: Math.min(12, maxSlots) }))
  return { slots, skipped, slotScores }
}

/** Build a deterministic probe matrix from catalog + ledger + data-access obligations + hydrated routes. */
export function buildMatrixSweepPlan(rawInput: MatrixSweepInput): MatrixSweepPlan {
  const input = withSuffixGraphqlOperations(rawInput), personas = (input.personas && input.personas.length > 0 ? input.personas : SYNTHETIC_FALLBACK_PERSONAS)
    .map(p => ({ ...p, tenant: normTenant(p.tenant), role: p.anonymous ? 'anon' : normalizeCanonicalRole(p.role, parsePersonaIdentity(p.persona).role) }))
  const exemplars = input.catalog ? input.catalog.list() : []
  harvestExemplarTenantHeaders(input.ledger, exemplars)
  const entries = ledgerEntries(input.ledger), obligations = [...(input.obligations ?? [])].sort((a, b) => a.id.localeCompare(b.id)), routes = input.routes ?? []
  // C8-S6 topology (no tenant-label preference): the primary frame (with its intra actor) plus every further `topology.pairs()` cross-tenant pair (count
  // <= tenants x (tenants - 1), bounded by personas). ONE stratified order over every frame's slots keeps tier semantics (destructive last) global; primary wins ties.
  const topology = buildMatrixSweepTopology(personas), primary = topology.primary, maxSlots = input.maxSlots !== undefined ? Math.max(1, Math.floor(input.maxSlots)) : Number.POSITIVE_INFINITY
  const ctx: SweepPlanCtx = { input, exemplars, entries, obligations, routes, maxSlots }, frames: SweepFrameActors[] = [
    { victimTenant: primary?.victimTenant ?? '', victimOwner: primary?.victimOwner ?? undefined, intraActor: primary?.intraActor ?? undefined, crossAttacker: primary?.crossAttacker ?? undefined },
    ...topology.pairs().filter(p => !(p.victimTenant === primary?.victimTenant && p.attacker === primary.crossAttacker)).map(p => ({ victimTenant: p.victimTenant, victimOwner: p.victim, crossAttacker: p.attacker }))]
  const seenKeys = new Set<string>(), seenSkips = new Set<string>(), skipped: MatrixSweepSkip[] = [], pool: MatrixSweepSlot[] = [], scoreOf = new Map<MatrixSweepSlot, number>(), frameOf = new Map<MatrixSweepSlot, number>()
  for (const [idx, frame] of frames.entries()) {
    const out = planFrameSlots(ctx, frame); pool.push(...out.slots); for (const slot of out.slots) { const sc = out.slotScores.get(slot.slotId); frameOf.set(slot, idx); if (sc !== undefined) scoreOf.set(slot, sc) }
    for (const s of out.skipped) { const k = `${s.kind}|${s.subject}|${s.reason}`; if (idx === 0 || !seenSkips.has(k)) skipped.push(s); seenSkips.add(k) } // primary skips verbatim, later frames add only new ones
  }
  const unique = pool.sort((a, b) => slotPriority(a) - slotPriority(b) || a.slotId.localeCompare(b.slotId)).filter(slot => { const key = slotKey(slot); if (seenKeys.has(key)) return false; seenKeys.add(key); return true }) // deterministic dedup winner only (stable: primary frame wins ties)
  const ordered = [...stratifiedSlotOrder(unique, s => ({ tier: slotPriority(s), stratum: slotStratum(s), score: scoreOf.get(s) ?? structuralSlotScore(s), tieKey: `${s.request.operationKey}\u0000${frameOf.get(s) ?? 0}\u0000${s.slotId}` }))].slice(0, maxSlots), counts: Record<MatrixSweepSlotKind, number> = { cross_tenant_primary_id: 0, cross_tenant_secondary_fk: 0, intra_tenant_role_premise: 0, permissive_mass_assignment: 0 }
  for (const slot of ordered) counts[slot.kind] += 1
  const digest = createHash('sha256').update(JSON.stringify({ personas: personas.map(p => `${p.persona}@${p.tenant}:${p.role}`), slots: ordered.map(slotKey) })).digest('hex').slice(0, 16)
  return Object.freeze({
    sweepId: `v10-matrix-sweep:${digest}`, personas: Object.freeze(personas.map(p => Object.freeze({ ...p }))),
    slots: Object.freeze(ordered.map(slot => Object.freeze({ ...slot, request: Object.freeze({ ...slot.request, ...(slot.request.headers ? { headers: Object.freeze({ ...slot.request.headers }) } : {}), ...(slot.request.idSlot ? { idSlot: Object.freeze({ ...slot.request.idSlot }) } : {}) }), ...(slot.massAssignmentFields ? { massAssignmentFields: Object.freeze([...slot.massAssignmentFields]) } : {}), ...(slot.tenantHeaderSwap ? { tenantHeaderSwap: Object.freeze({ ...slot.tenantHeaderSwap }) } : {}) }))),
    skipped: Object.freeze(skipped.map(s => Object.freeze({ ...s }))), counts: Object.freeze(counts), slotsTotal: unique.length,
  })
}

// ---------------------------------------------------------------------------
// Bounded $0-LLM live execution (default-ON; KOVO_V10_MATRIX_SWEEP=0 opts out)
// ---------------------------------------------------------------------------

export function personasFromGridPrincipals(principals: readonly GridPrincipal[] | undefined): MatrixSweepPersona[] {
  if (!principals || principals.length === 0) return []
  return principals.map(p => {
    const parsed = parsePersonaIdentity(p.id), tenantRaw = normTenant(p.tenantId ?? '')
    const tenant = tenantRaw && tenantRaw !== 'unresolved' ? tenantRaw : normTenant(parsed.tenant)
    const role = extractRoleToken(p.role ?? '') ?? extractRoleToken(parsed.role) ?? (p.privilegeTier === 'high' ? 'owner' : 'member')
    const anonymous = role === 'anon' || tenant === 'public' || p.privilegeTier === 'anon'
    return { persona: p.id, tenant: anonymous ? 'public' : tenant, role: anonymous ? 'anon' : role, anonymous }
  })
}
function hydrateSkeletonValue(node: unknown): unknown {
  if (node === '<number>') return 1
  if (node === '<boolean>') return false
  if (node === '[redacted]' || node === '<nested>' || node === '<unknown>') return 'kovo_qa'
  if (Array.isArray(node)) return node.map(hydrateSkeletonValue)
  if (node && typeof node === 'object') { const out: Record<string, unknown> = {}; for (const [k, v] of Object.entries(node as Record<string, unknown>)) out[k] = hydrateSkeletonValue(v); return out }
  return node
}
function massAssignmentValueForField(field: string, requiredRole: string | null): unknown {
  if (field.toLowerCase().includes('role')) return requiredRole || 'owner'
  return /^(?:is|has|can)[A-Z_]|admin|owner|verified|super/i.test(field) ? true : 'kovo_qa_elevated'
}
function findMatchingExemplar(slot: MatrixSweepSlot, exemplars: readonly WireExemplar[]): WireExemplar | undefined {
  for (const ex of exemplars) if (decodeProtocolRequest(exemplarProtocolInput(ex)).operationKey === slot.request.operationKey) return ex
  if (slot.request.transport === 'graphql' || slot.request.transport === 'next-action' || slot.request.transport === 'jsonrpc') return undefined
  const method = slot.request.method.toUpperCase()
  return exemplars.find(ex => ex.method.toUpperCase() === method && (ex.path === slot.request.path || ex.pathTemplate === slot.request.pathTemplate))
}
function resolveSlotOrigin(slot: MatrixSweepSlot, exemplar: WireExemplar | undefined, entries: readonly PersonaObjectEntry[], routes: readonly GridRoute[] | undefined, allowed: ReadonlySet<string>): string | null {
  const accept = (raw?: string): string | null => { const n = raw?.trim().toLowerCase() ?? ''; return (n.startsWith('http://') || n.startsWith('https://')) && (allowed.size === 0 || allowed.has(n)) ? n : null }
  return accept(exemplar?.origin) ?? accept(entries.find(e => e.origin && slot.request.path.includes(e.resourceId))?.origin)
    ?? accept(routes?.find(r => r.method.toUpperCase() === slot.request.method && (r.pathTemplate === slot.request.pathTemplate || slot.request.path.startsWith(r.pathTemplate.split(/[:{[]/)[0] ?? '')))?.origin) ?? ([...allowed][0] ?? null)
}
function buildSlotWireRequest(
  slot: MatrixSweepSlot, exemplar: WireExemplar | undefined, entries: readonly PersonaObjectEntry[],
  ctx?: { readonly repoDir?: string | null; readonly obligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[] },
): { method: string; path: string; headers: Record<string, string>; body?: string; sentMassValues: Record<string, unknown>; sentFkValues: Record<string, string> } {
  const headers: Record<string, string> = { accept: 'application/json' }, sentMassValues: Record<string, unknown> = {}, sentFkValues: Record<string, string> = {}
  const applyHdrs = (src?: Readonly<Record<string, string>>): void => { for (const [k, v] of Object.entries(src ?? {})) { for (const ex of Object.keys(headers)) if (ex.toLowerCase() === k.toLowerCase()) delete headers[ex]; headers[k] = v } }
  const proto = exemplar ? exemplarProtocolInput(exemplar) : undefined
  applyHdrs(proto?.headers); applyHdrs(slot.request.headers)
  const method = slot.request.method.toUpperCase(), skel: RedactedBodySkeleton | null = exemplar?.redactedBodySkeleton ?? null
  let path = slot.request.path, bodyObj: unknown
  if (skel?.kind === 'graphql' && skel.graphqlQuery) bodyObj = { query: skel.graphqlQuery, ...(skel.graphqlOperationName ? { operationName: skel.graphqlOperationName } : {}), ...(skel.variablesShape ? { variables: hydrateSkeletonValue(skel.variablesShape) } : {}) }
  else if (skel?.jsonShape !== undefined) bodyObj = hydrateSkeletonValue(skel.jsonShape)
  else { const fb = buildProtocolSlotWireFallback(slot, entries); path = fb.path; bodyObj = fb.bodyObj }
  const fkFields = slot.kind === 'cross_tenant_secondary_fk' ? (slot.request.mutationFields ?? []) : []
  const massFields = slot.kind === 'permissive_mass_assignment' ? (slot.massAssignmentFields ?? []) : []
  const schemaMeta = resolveSlotSchemaMeta(slot, ctx?.repoDir, ctx?.obligations, ctx?.policyLeads)
  if (fkFields.length > 0 || massFields.length > 0 || (MUTATING_METHODS.has(method) && method !== 'DELETE' && bodyObj === undefined) || (schemaMeta.wrapKey && bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj))) {
    const rec: Record<string, unknown> = bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj) ? { ...(bodyObj as Record<string, unknown>) } : {}
    const isTrpc = skel?.kind === 'trpc' || slot.request.transport === 'trpc' || isTrpcPath(path)
    const targetRec = isTrpc && rec.json && typeof rec.json === 'object' && !Array.isArray(rec.json) ? (rec.json as Record<string, unknown>) : rec
    const vEntries = entries.filter(e => normTenant(e.tenant) === normTenant(slot.victimTenant ?? '')), fkHints = [...Object.keys(targetRec), ...vEntries.map(e => e.fieldName)]
    for (const rawF of fkFields) {
      const f = normalizeSecondaryFkField(rawF, { isTrpc, existingKeys: fkHints, ...(schemaMeta.language ? { language: schemaMeta.language } : {}) })
      const val = resolveSecondaryFkValue(f, vEntries)?.resourceId ?? (typeof targetRec[f] === 'string' ? String(targetRec[f]) : 'kovo_fk_probe')
      if (f !== rawF && rawF in targetRec) delete targetRec[rawF]
      targetRec[f] = val; sentFkValues[f] = val
    }
    for (const f of massFields) { const val = massAssignmentValueForField(f, slot.requiredRole); targetRec[f] = val; sentMassValues[f] = val }
    bodyObj = schemaMeta.wrapKey && !(schemaMeta.wrapKey in rec) && !isTrpc ? { [schemaMeta.wrapKey]: rec, ...rec } : rec
  }
  const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined
  if (body !== undefined && !Object.keys(headers).some(k => k.toLowerCase() === 'content-type')) headers['content-type'] = 'application/json'
  return { method, path, headers, ...(body !== undefined ? { body } : {}), sentMassValues, sentFkValues }
}

function tryParseJsonAny(raw?: string): unknown { const t = raw?.trim(); if (!t || (t[0] !== '{' && t[0] !== '[')) return null; try { return JSON.parse(t) } catch { return null } }
function tryParseJsonBody(raw?: string): Record<string, unknown> | null { const p = tryParseJsonAny(raw); return p && typeof p === 'object' && !Array.isArray(p) ? (p as Record<string, unknown>) : null }
function walkJsonLeaves(raw: string | undefined, onLeaf: (key: string, path: string, val: unknown) => void, maxArr = 32): void {
  const root = tryParseJsonAny(raw); if (!root) return
  const walk = (n: unknown, key: string, p: string, d: number): void => {
    if (d > 8 || n === null || n === undefined) return
    if (Array.isArray(n)) { for (const x of n.slice(0, maxArr)) walk(x, key, `${p}[]`, d + 1); return }
    if (typeof n === 'object') { for (const [k, v] of Object.entries(n as Record<string, unknown>)) walk(v, k, p ? `${p}.${k}` : k, d + 1); return }
    onLeaf(key, p, n)
  }
  walk(root, '', '', 0)
}
function extractResponseEntityIds(raw?: string): Set<string> {
  const out = new Set<string>()
  walkJsonLeaves(raw, (k, _p, v) => { if ((typeof v === 'string' || typeof v === 'number') && ENTITY_ID_KEY_RE.test(k)) { const s = String(v).trim(); if (s.length >= 3) out.add(s) } }, 64)
  return out
}
function collectionLeakedVictimData(variantBody: string | undefined, victimBody: string | undefined, victimLedgerIds: ReadonlySet<string>, attackerLedgerIds: ReadonlySet<string>): boolean {
  const variantIds = extractResponseEntityIds(variantBody); if (variantIds.size === 0) return false
  for (const id of variantIds) if (victimLedgerIds.has(id) && !attackerLedgerIds.has(id)) return true
  for (const id of extractResponseEntityIds(victimBody)) if (!attackerLedgerIds.has(id) && variantIds.has(id)) return true
  return false
}
function isDisjointEntityResponse(variantBody: string | undefined, victimBody: string | undefined): boolean {
  const variantIds = extractResponseEntityIds(variantBody), victimIds = extractResponseEntityIds(victimBody)
  if (variantIds.size === 0 || victimIds.size === 0) return false
  for (const id of victimIds) if (variantIds.has(id) || (variantBody && variantBody.includes(id))) return false
  return true
}
function hasFieldScopeRedaction(memberBody: string | undefined, ownerBody: string | undefined): boolean {
  const leafKeys = (raw?: string) => { const s = new Set<string>(); walkJsonLeaves(raw, (_k, p, v) => { if (typeof v !== 'string' || v.trim().length > 0) s.add(p) }, 16); return s }
  const ownerKeys = leafKeys(ownerBody), memberKeys = leafKeys(memberBody)
  for (const k of ownerKeys) if (!memberKeys.has(k)) return true
  const memberIds = extractResponseEntityIds(memberBody)
  for (const id of extractResponseEntityIds(ownerBody)) if (!memberIds.has(id)) return true
  return false
}
function toTrpcBatchWire(wire: { method: string; path: string; headers: Record<string, string>; body?: string }): { method: string; path: string; headers: Record<string, string>; body?: string } | null {
  if (wire.path.includes('batch=1')) return null
  const [pathOnly = wire.path, qs = ''] = wire.path.split('?')
  if (wire.method === 'GET') { const raw = new URLSearchParams(qs).get('input'); return { ...wire, path: `${pathOnly}?batch=1&input=${encodeURIComponent(JSON.stringify({ '0': (raw ? tryParseJsonAny(raw) : null) ?? { json: {} } }))}` } }
  return { ...wire, path: `${pathOnly}?batch=1`, body: JSON.stringify({ '0': (wire.body ? tryParseJsonAny(wire.body) : null) ?? { json: {} } }) }
}
function isSelfScopedTenantResponse(variantBody: string | undefined, victimBody: string | undefined, attackerTenant: string, victimTenant: string | null): boolean {
  if (!victimTenant || attackerTenant === victimTenant || (victimBody && variantBody && variantBody === victimBody) || !tryParseJsonBody(variantBody)) return false
  let sawAttacker = false, sawVictim = false
  const attLc = attackerTenant.toLowerCase(), vicLc = victimTenant.toLowerCase()
  walkJsonLeaves(variantBody, (k, _p, v) => { if (typeof v === 'string' && TENANT_FIELD_KEYS.has(normKey(k))) { const lo = v.trim().toLowerCase(); if (lo === attLc) sawAttacker = true; if (lo === vicLc) sawVictim = true } }, 16)
  return sawAttacker && !sawVictim
}
function massAssignmentWasRejected(variantBody: string | undefined, fields: readonly string[] | undefined, sentValues: Readonly<Record<string, unknown>>): boolean {
  if (!fields?.length) return false
  const parsed = tryParseJsonBody(variantBody); if (!parsed) return false
  let checked = 0, matched = 0
  for (const f of fields) { if (!(f in parsed)) continue; checked += 1; if (parsed[f] === sentValues[f]) matched += 1 }
  return checked > 0 && matched === 0
}
const SLOT_VULN_CLASS: Readonly<Record<MatrixSweepSlotKind, string>> = {
  cross_tenant_primary_id: 'cross_tenant_data_access', cross_tenant_secondary_fk: 'secondary_fk_bola',
  intra_tenant_role_premise: 'bfla', permissive_mass_assignment: 'mass_assignment',
}
function leadFromSweepAnomaly(
  slot: MatrixSweepSlot, origin: string, decodedReq: DecodedRequest, variantRes: MatrixSweepHttpResponse,
  variantDecoded: DecodedResponse, anonRes: MatrixSweepHttpResponse, anonDecoded: DecodedResponse, anonId: string,
): ExecutableLeadInput {
  const missingCheck = slot.kind === 'intra_tenant_role_premise' ? `role:${slot.requiredRole ?? 'owner'}` : slot.kind === 'permissive_mass_assignment' ? (slot.massAssignmentFields?.join(',') || 'mass_assignment') : 'tenant_isolation'
  const requiredPersonas = [...new Set([slot.victimPersona, slot.attackerPersona, anonId].filter((p): p is string => Boolean(p)))]
  return {
    id: `matrix_${slot.slotId}`, operationKey: decodedReq.operationKey, origin, method: slot.request.method, pathTemplate: decodedReq.key.pathTemplate,
    vulnClass: SLOT_VULN_CLASS[slot.kind], targetOracle: 'authz', missingCheck, requiredPersonas, evidenceStrength: 0.95, specialistId: 'matrix_sweep',
    summary: `[matrix-sweep] Live authorization differential on ${decodedReq.operationKey}: ${slot.attackerPersona} got HTTP ${variantRes.status} (${variantDecoded.outcome}) while ${anonId} got HTTP ${anonRes.status} (${anonDecoded.outcome}); ${slot.reason}`,
  }
}
async function sendWithTimeout(transport: MatrixSweepTransport, req: MatrixSweepHttpRequest, timeoutMs: number, signal?: AbortSignal): Promise<MatrixSweepHttpResponse> {
  if (signal?.aborted) throw Object.assign(new Error('matrix sweep aborted'), { name: 'AbortError' })
  let timer: ReturnType<typeof setTimeout> | undefined, onAbort: (() => void) | undefined
  try {
    return await new Promise<MatrixSweepHttpResponse>((resolve, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(`matrix sweep request timed out after ${timeoutMs}ms`), { name: 'TimeoutError' })), timeoutMs)
      timer.unref?.()
      if (signal) { onAbort = () => reject(Object.assign(new Error('matrix sweep aborted'), { name: 'AbortError' })); signal.addEventListener('abort', onAbort, { once: true }) }
      transport(req).then(resolve, reject)
    })
  } finally { if (timer !== undefined) clearTimeout(timer); if (signal && onAbort) signal.removeEventListener('abort', onAbort) }
}
function decodeSweepRespText(res: MatrixSweepHttpResponse, origin: string): string | undefined {
  if (tryParseJsonAny(res.bodyText) !== null) return res.bodyText
  const fl = extractNextActionFlightData(res.headers, res.bodyText, origin)
  return fl !== undefined ? JSON.stringify(fl) : res.bodyText
}
function recordWorldState2xx(deps: ExecuteMatrixSweepDeps, origin: string, req: { method: string; path: string; headers: Record<string, string>; body?: string }, res: MatrixSweepHttpResponse, decoded: DecodedResponse, personaId: string): void {
  if (res.status < 200 || res.status >= 300 || decoded.outcome !== 'ok') return
  const flightJson = tryParseJsonAny(res.bodyText) === null ? extractNextActionFlightData(res.headers, res.bodyText, origin) : undefined
  deps.personaLedger?.ingestLiveResponse({ origin, method: req.method, path: req.path, status: res.status, ownerPersona: personaId, ...(flightJson !== undefined ? { responseJson: flightJson } : res.bodyText !== undefined ? { bodyText: res.bodyText } : {}) })
  deps.wireCatalog?.record({ origin, method: req.method, path: req.path, requestHeaders: req.headers, ...(req.body !== undefined ? { requestBody: req.body } : {}), responseStatus: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}), ...(res.bodyText !== undefined ? { responseBody: res.bodyText } : {}), personaLabel: personaId })
}

/** V10-P2 / V11 Bounded `$0`-LLM deterministic differential sweep (default-ON; `KOVO_V10_MATRIX_SWEEP=0` opts out). */
export async function executeMatrixSweep(deps: ExecuteMatrixSweepDeps): Promise<MatrixSweepResult> {
  if (!(deps.enabled ?? isV10MatrixSweepEnabled(deps.env ?? process.env))) {
    return Object.freeze({ sweepId: 'v10-matrix-sweep:disabled', slotsPlanned: 0, slotsExecuted: 0, anomaliesFound: 0, leadsProduced: Object.freeze([]), anomalies: Object.freeze([]), elapsedMs: 0, aborted: false })
  }
  const now = deps.now ?? (() => Date.now()), startedAt = now()
  const slotTimeoutMs = Math.max(250, Math.floor(deps.slotTimeoutMs ?? DEFAULT_SLOT_TIMEOUT_MS))
  const maxDurationMs = deps.maxDurationMs !== undefined ? Math.max(500, Math.floor(deps.maxDurationMs)) : Number.POSITIVE_INFINITY
  const maxRequests = Math.max(1, Math.floor(deps.maxRequests ?? DEFAULT_MAX_REQUESTS))
  const personas = personasFromGridPrincipals(deps.principals)
  const plan = buildMatrixSweepPlan({
    catalog: deps.wireCatalog ?? null, ledger: deps.personaLedger ?? null,
    ...(deps.obligations ? { obligations: deps.obligations } : {}), ...(deps.policyLeads ? { policyLeads: deps.policyLeads } : {}),
    ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}), ...(deps.runtimeServerActions ? { runtimeServerActions: deps.runtimeServerActions } : {}),
    ...(deps.routes ? { routes: deps.routes } : {}), ...(personas.length > 0 ? { personas } : {}),
    ...(deps.repoDir !== undefined ? { repoDir: deps.repoDir } : {}), ...(deps.maxSlots !== undefined ? { maxSlots: deps.maxSlots } : {}),
  })
  const exemplars = deps.wireCatalog ? deps.wireCatalog.list() : [], entries = deps.personaLedger ? deps.personaLedger.list() : []
  const allowed = new Set<string>((deps.allowedOrigins ?? []).map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))
  const massOps = new Set<string>(plan.slots.filter(s => s.kind === 'permissive_mass_assignment').map(s => s.request.operationKey))
  const breaker = deps.hostBreaker ?? new HostTimeoutBreaker({ requestTimeoutMs: slotTimeoutMs, maxConsecutiveTimeouts: 2 }, {})
  const anonId = personas.find(p => p.anonymous)?.persona ?? 'anon', leadsProduced: ExecutableLeadInput[] = [], anomalies: MatrixSweepAnomaly[] = []
  let slotsExecuted = 0, slotsVisited = 0, anomaliesFound = 0, requestsSent = 0, aborted = false, stopReason: string | null = null, stopHint: string | null = null
  const stopped = (): boolean => { const ss = deps.signal?.aborted ? 'aborted' : deps.shouldStop?.() ?? null; stopHint = ss !== null ? (ss || 'should_stop') : (now() - startedAt) >= maxDurationMs ? 'max_duration' : requestsSent >= maxRequests ? 'request_budget' : null; stopReason ??= stopHint; return stopHint !== null }
  const decodeRes = (dReq: DecodedRequest, res: MatrixSweepHttpResponse): DecodedResponse =>
    decodeProtocolResponse(dReq, { status: res.status, ...(res.headers ? { headers: res.headers } : {}), ...(res.bodyText !== undefined ? { body: res.bodyText } : {}) })
  const sendAs = async (origin: string, w: { method: string; path: string; headers: Record<string, string>; body?: string }, principalId: string): Promise<MatrixSweepHttpResponse | null> => {
    if (requestsSent >= maxRequests) { aborted = true; return null }
    requestsSent += 1
    try { return await sendThroughHostBreaker(breaker, origin, { aborted: () => Boolean(deps.signal?.aborted), emitQuarantined: () => undefined }, () => sendWithTimeout(deps.transport, { origin, method: w.method, path: w.path, headers: w.headers, ...(w.body !== undefined ? { body: w.body } : {}), principalId }, slotTimeoutMs, deps.signal)) }
    catch (err) { if (err instanceof HostQuarantinedError) return null; if (deps.signal?.aborted) aborted = true; return null }
  }

  for (const slot of plan.slots) {
    if (stopped()) { aborted = true; break }
    slotsVisited += 1; if (isOrgDeleteSlot(slot)) continue
    const exemplar = findMatchingExemplar(slot, exemplars), origin = resolveSlotOrigin(slot, exemplar, entries, deps.routes, allowed)
    if (!origin || breaker.check(origin).quarantined) continue
    let wire = buildSlotWireRequest(slot, exemplar, entries, deps)
    let decodedReq = decodeProtocolRequest({ origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}) })
    let variantRes = await sendAs(origin, wire, slot.attackerPersona)
    slotsExecuted += 1
    if (!variantRes) { if (stopped()) { aborted = true; break } continue }
    let variantDecoded = decodeRes(decodedReq, variantRes)
    const tryAdapt = async (nextW: { method: string; path: string; headers: Record<string, string>; body?: string } | null): Promise<void> => {
      if (!nextW || stopped()) return
      const nDecReq = decodeProtocolRequest({ origin, method: nextW.method, path: nextW.path, headers: nextW.headers, ...(nextW.body !== undefined ? { body: nextW.body } : {}) })
      const nRes = await sendAs(origin, nextW, slot.attackerPersona); if (!nRes) return
      const nDec = decodeRes(nDecReq, nRes)
      if (nRes.status >= 200 && nRes.status < 300 && nDec.outcome === 'ok') { wire = { ...wire, ...nextW }; decodedReq = nDecReq; variantRes = nRes; variantDecoded = nDec }
    }
    if (decodedReq.transport === 'trpc' && (variantRes.status === 400 || variantRes.status === 404 || variantRes.status === 405 || variantDecoded.outcome === 'invalid')) await tryAdapt(toTrpcBatchWire(wire))
    else if (decodedReq.transport === 'graphql' && variantDecoded.outcome !== 'ok' && wire.body && !wire.body.includes('edges') && GQL_CONN_ERR_RE.test(variantRes.bodyText ?? '')) {
      const connBody = wire.body.replace(/\{\s*id\s*\}/, '{ edges { node { id } } }')
      if (connBody !== wire.body) await tryAdapt({ ...wire, body: connBody })
    }
    recordWorldState2xx(deps, origin, wire, variantRes, variantDecoded, slot.attackerPersona)
    const isRead = slot.kind === 'cross_tenant_primary_id', isIntraRead = slot.kind === 'intra_tenant_role_premise' && decodedReq.isReadOperation, isColRead = isRead && slot.reason.includes('[collection]')
    if (variantRes.status < 200 || variantRes.status >= 300 || variantDecoded.outcome !== 'ok') continue
    if ((isRead || isIntraRead) && !variantDecoded.hasSubstantiveData) continue
    if (slot.kind === 'intra_tenant_role_premise' && (massOps.has(slot.request.operationKey) || (!PRIVILEGED_ROLE_OP_RE.test(slot.request.operationKey) && !isPolicyBackedDomainMutationSlot(slot, deps.policyLeads)))) continue
    const variantText = decodeSweepRespText(variantRes, origin)
    if (slot.kind === 'permissive_mass_assignment' && massAssignmentWasRejected(variantText, slot.massAssignmentFields, wire.sentMassValues)) continue
    const sentFkKeys = Object.keys(wire.sentFkValues)
    if (slot.kind === 'cross_tenant_secondary_fk' && secondaryFkWasRejected(variantText, sentFkKeys.length > 0 ? sentFkKeys : slot.request.mutationFields, wire.sentFkValues, slot.attackerTenant, slot.victimTenant)) continue
    if (stopped()) { aborted = true; break }

    const anonRes = await sendAs(origin, wire, anonId); if (!anonRes) continue
    const anonDecoded = decodeRes(decodedReq, anonRes)
    if (anonRes.status >= 200 && anonRes.status < 300 && anonDecoded.outcome === 'ok' && (!(isRead || isIntraRead) || anonDecoded.hasSubstantiveData)) continue

    let victimRes: MatrixSweepHttpResponse | undefined
    const vNorm = normTenant(slot.victimTenant ?? ''), aNorm = normTenant(slot.attackerTenant)
    const vLedgerIds = isColRead ? new Set(entries.filter(e => normTenant(e.tenant) === vNorm).map(e => e.resourceId)) : undefined
    const aLedgerIds = isColRead ? new Set(entries.filter(e => normTenant(e.tenant) === aNorm).map(e => e.resourceId)) : undefined
    if ((isRead || isIntraRead) && slot.victimPersona && slot.victimPersona !== slot.attackerPersona && !stopped()) {
      const vRes = await sendAs(origin, wire, slot.victimPersona)
      if (vRes) {
        victimRes = vRes
        const victimDecoded = decodeRes(decodedReq, vRes), vOk = vRes.status >= 200 && vRes.status < 300 && victimDecoded.outcome === 'ok', victimText = decodeSweepRespText(vRes, origin)
        recordWorldState2xx(deps, origin, wire, vRes, victimDecoded, slot.victimPersona)
        if ((slot.tenantHeaderSwap || isColRead) && !vOk) continue
        if (isRead && isSelfScopedTenantResponse(variantText, victimText, slot.attackerTenant, slot.victimTenant)) continue
        if (isColRead && !collectionLeakedVictimData(variantText, victimText, vLedgerIds!, aLedgerIds!)) continue
        if (isRead && !isColRead && !slot.tenantHeaderSwap && vOk && isDisjointEntityResponse(variantText, victimText)) continue
        if (isIntraRead && vOk && hasFieldScopeRedaction(variantText, victimText)) continue
      } else if (isColRead) continue
    } else if (isColRead && !collectionLeakedVictimData(variantText, undefined, vLedgerIds!, aLedgerIds!)) continue
    if (slot.tenantHeaderSwap && !stopped()) {
      const attBaseRes = await sendAs(origin, { ...wire, headers: buildTenantHeaderBaselineHeaders(wire.headers, slot.tenantHeaderSwap) }, slot.attackerPersona)
      if (attBaseRes && attBaseRes.status >= 200 && attBaseRes.status < 300 && attBaseRes.bodyText?.trim() && attBaseRes.bodyText.trim() === (variantRes.bodyText?.trim() ?? '')) continue
    }
    anomaliesFound += 1
    const lead = leadFromSweepAnomaly(slot, origin, decodedReq, variantRes, variantDecoded, anonRes, anonDecoded, anonId)
    const idSlot = slot.request.idSlot ?? inferIdSlotFromRequest({ transport: decodedReq.transport, method: wire.method, path: wire.path, pathTemplate: slot.request.pathTemplate, ...(wire.body !== undefined ? { body: wire.body } : {}), decoded: decodedReq, victimEntries: entries })
    leadsProduced.push(lead)
    anomalies.push({ slot, origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}), ...(idSlot ? { idSlot } : {}), sentMassValues: wire.sentMassValues, variantRes, anonRes, ...(victimRes ? { victimRes } : {}), lead })
  }
  return Object.freeze({
    sweepId: plan.sweepId, slotsPlanned: plan.slots.length, slotsExecuted, anomaliesFound, leadsProduced: Object.freeze(leadsProduced), anomalies: Object.freeze(anomalies),
    ...(deps.personaLedger ? { seededObjectsCount: deps.personaLedger.list().length } : {}), ...(deps.routes ? { enrichedRoutesCount: deps.routes.length } : {}),
    elapsedMs: Math.max(0, now() - startedAt), aborted, slotsTotal: plan.slotsTotal, slotsProbed: slotsExecuted, slotsUnreached: plan.slotsTotal - slotsVisited, stopReason: stopReason ?? (aborted ? 'aborted' : plan.slotsTotal > plan.slots.length ? 'slot_budget' : 'completed'),
  })
}

/** Build the concise run note and structured `v10.matrix_sweep.completed` `onFact` payload. */
export function formatMatrixSweepSummary(result: MatrixSweepResult, origin: string): MatrixSweepTelemetry {
  const confirmedSuffix = result.confirmedCount !== undefined ? ` confirmed=${result.confirmedCount}` : ''
  const extra = `${confirmedSuffix}${result.seededObjectsCount !== undefined ? ` seeded=${result.seededObjectsCount}` : ''}${result.enrichedRoutesCount !== undefined ? ` routes=${result.enrichedRoutesCount}` : ''}`
  return {
    note: `[v10-matrix-sweep] ${result.sweepId}: executed=${result.slotsExecuted}/${result.slotsPlanned} anomalies=${result.anomaliesFound} leads=${result.leadsProduced.length}${extra} elapsedMs=${result.elapsedMs}${result.aborted ? ' aborted=true' : ''}`,
    fact: {
      kind: 'note', origin,
      summary: `[v10.matrix_sweep.completed] ${result.sweepId}: ${result.slotsExecuted}/${result.slotsPlanned} slot(s), ${result.anomaliesFound} anomaly(ies), ${result.leadsProduced.length} lead(s)${confirmedSuffix ? `, ${result.confirmedCount} confirmed` : ''} (${result.elapsedMs}ms).`,
      data: {
        event: 'v10.matrix_sweep.completed', subkind: 'v10.matrix_sweep.completed', sweepId: result.sweepId,
        slotsPlanned: result.slotsPlanned, slotsExecuted: result.slotsExecuted, anomaliesFound: result.anomaliesFound, leadsProduced: result.leadsProduced.length,
        ...(result.confirmedCount !== undefined ? { confirmedCount: result.confirmedCount } : {}), ...(result.seededObjectsCount !== undefined ? { seededObjectsCount: result.seededObjectsCount } : {}),
        ...(result.enrichedRoutesCount !== undefined ? { enrichedRoutesCount: result.enrichedRoutesCount } : {}), elapsedMs: result.elapsedMs, aborted: result.aborted, ...(result.slotsTotal !== undefined ? { slotsTotal: result.slotsTotal, slotsProbed: result.slotsProbed ?? result.slotsExecuted, slotsUnreached: result.slotsUnreached ?? 0, stopReason: result.stopReason ?? 'completed', frontier: frontierTelemetry(matrixSweepFrontierCoverage(result)) } : {}),
      },
    },
  }
}

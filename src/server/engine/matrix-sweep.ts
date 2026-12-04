/**
 * V10-P2 Deterministic Multi-Persona Matrix Sweep planner.
 *
 * Turns host-known state — the secret-redacted `WireTemplateCatalog`, the run-wide
 * `PersonaObjectLedger` (org-a:owner / org-a:member / org-b:owner / anon), and the polyglot
 * `DataAccessObligation` graph — into a deterministic, deduplicated list of defensive-QA probe
 * slots. Every slot names the oracle that must adjudicate it:
 *
 *   - `tenancy_canary`          cross-tenant primary-ID read and secondary-FK write slots (the
 *                               oracle proves them with host-minted 128-bit canaries);
 *   - `intra_tenant_rbac_bfla`  same-tenant member-vs-owner operations and permissive-schema
 *                               mass-assignment fields. These slots ALWAYS require an explicit
 *                               host premise (white-box guard / schema annotation / role-defining
 *                               mutation) and are never marked privileged from an `org-b` denial.
 *
 * Default-ON (`KOVO_V10_MATRIX_SWEEP=0|false|off|no` opts out); the planner is pure (no I/O, wall clock, RNG, or
 * model calls) so a recorded catalog + ledger + obligation graph always yields the same plan.
 */
import { createHash } from 'node:crypto'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import { bindServerActionsToPolicyLeads, type MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { decodeProtocolRequest, decodeProtocolResponse, type DecodedRequest, type DecodedResponse } from '../protocol/operation-ir.ts'
import type { TenancyCanaryMode } from '../kernel/oracles/tenancy-canary.ts'
import { HostQuarantinedError, HostTimeoutBreaker, sendThroughHostBreaker } from './host-timeout-breaker.ts'
import type { ExecutableLeadInput } from './lead-market.ts'
import { isOrgDeleteSlot, resolveSlotSchemaMeta } from './matrix-sweep-confirm-helpers.ts'
import { buildProtocolSlotWireFallback, findLeafRouteEntry, isBaselineSeedOnlyExemplar, isEntityBearingRestReadExemplar, isPolicyBackedDomainMutationSlot, isTrpcPath, materializeMultiParamPath, materializeMutatePath, normalizeSecondaryFkField, parseNextActionRouteHint, planProtocolMatrixSlots, PRIVILEGED_ROLE_OP_RE, READABLE_SECONDARY_FK_FIELDS, resolveSecondaryFkValue, secondaryFkWasRejected } from './matrix-sweep-protocol-slots.ts'
import { buildTenantHeaderBaselineHeaders, harvestExemplarTenantHeaders, planTenantHeaderSwapSlots, type TenantHeaderSwapMeta } from './matrix-sweep-tenant-headers.ts'
import { parsePersonaIdentity, SECONDARY_FK_SLOTS, type PersonaObjectEntry, type PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import { isDefaultOnFlagEnabled } from './spend-controller.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { RedactedBodySkeleton, WireExemplar, WireTemplateCatalog } from './wire-template-catalog.ts'

export const KOVO_V10_MATRIX_SWEEP_ENV = 'KOVO_V10_MATRIX_SWEEP'

export type MatrixSweepOracleId = 'tenancy_canary' | 'intra_tenant_rbac_bfla'
export type MatrixSweepSlotKind = 'cross_tenant_primary_id' | 'cross_tenant_secondary_fk' | 'intra_tenant_role_premise' | 'permissive_mass_assignment'
export interface MatrixSweepPersona { readonly persona: string; readonly tenant: string; readonly role: string; readonly anonymous: boolean }
export interface MatrixSweepRequest {
  readonly transport: string; readonly method: string; readonly path: string; readonly pathTemplate: string; readonly operationKey: string
  readonly headers?: Readonly<Record<string, string>>; readonly mutationFields?: readonly string[]; readonly body?: string
}
export interface MatrixSweepSlot {
  readonly slotId: string; readonly kind: MatrixSweepSlotKind; readonly oracleId: MatrixSweepOracleId
  readonly mode: TenancyCanaryMode | 'bfla'; readonly attackerPersona: string; readonly victimPersona: string | null
  readonly attackerTenant: string; readonly victimTenant: string | null; readonly request: MatrixSweepRequest
  /** Host-minted canary the executor must inject; `none` means the oracle uses state readback. */
  readonly canaryRole: 'victim_seed' | 'attacker_mutation' | 'none'
  /** Intra-tenant slots never confirm without an independently supplied, host-verified premise. */
  readonly requiresExplicitPremise: boolean; readonly requiredRole: string | null
  readonly massAssignmentFields?: readonly string[]; readonly tenantHeaderSwap?: TenantHeaderSwapMeta; readonly reason: string
}
export interface MatrixSweepSkip { readonly kind: MatrixSweepSlotKind; readonly subject: string; readonly reason: string }
export interface MatrixSweepPlan {
  readonly sweepId: string; readonly personas: readonly MatrixSweepPersona[]
  readonly slots: readonly MatrixSweepSlot[]; readonly skipped: readonly MatrixSweepSkip[]
  readonly counts: Readonly<Record<MatrixSweepSlotKind, number>>
}

export interface MatrixSweepInput {
  readonly catalog?: WireTemplateCatalog | null; readonly ledger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly routes?: readonly GridRoute[]; readonly personas?: readonly MatrixSweepPersona[]; readonly maxSlots?: number
  readonly repoDir?: string | null; readonly staticTenantHeaders?: readonly string[]
}

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PRIMARY_ID_FIELDS: ReadonlySet<string> = new Set(['id', '_id', 'uuid', 'guid', 'uid', 'cuid', 'ulid'])
const SHARE_OR_GRANT_RE = /(?:share|unshare|grant|revoke|invite|publish|unpublish|makepublic|visibility|collaborator|member)/i
const SHARE_ONLY_RE = /(?:share|unshare|grant|invite|publish|unpublish|makepublic|visibility|collaborator)/i
const LEADING_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/.*)$/i
const TEMPLATE_PARAM_RE = /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const TENANT_FIELD_KEYS: ReadonlySet<string> = new Set(['tenant', 'tenantid', 'org', 'orgid', 'organizationid', 'workspaceid'])
/** V11-M4: the planner's only role order (no numeric ROLE_RANK); anon/opaque roles rank -1, never 1. Kernel orders opaque roles by lattice. */
const ROLE_TIERS: readonly (readonly string[])[] = [
  ['superadmin'], ['owner'], ['admin'], ['manager', 'editor', 'billing'], ['member', 'user'], ['viewer', 'readonly', 'guest'],
]
const CANONICAL_ROLE_TOKENS: readonly string[] = [...ROLE_TIERS.flat(), 'anon', 'anonymous']
const DEFAULT_MAX_SLOTS = 60, DEFAULT_SLOT_TIMEOUT_MS = 4_000, DEFAULT_MAX_SWEEP_DURATION_MS = 15_000

const DEFAULT_PERSONAS: readonly MatrixSweepPersona[] = Object.freeze([
  Object.freeze({ persona: 'org-a:owner', tenant: 'org-a', role: 'owner', anonymous: false }),
  Object.freeze({ persona: 'org-a:member', tenant: 'org-a', role: 'member', anonymous: false }),
  Object.freeze({ persona: 'org-b:owner', tenant: 'org-b', role: 'owner', anonymous: false }),
  Object.freeze({ persona: 'anon', tenant: 'public', role: 'anon', anonymous: true }),
])

export interface MatrixSweepHttpRequest {
  readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Readonly<Record<string, string>>; readonly query?: Readonly<Record<string, string>>
  readonly body?: string; readonly principalId?: string
}
export interface MatrixSweepHttpResponse {
  readonly status: number; readonly exchangeId: string; readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string; readonly finalUrl?: string; readonly redirectPaths?: readonly string[]
  readonly stateMutated?: boolean; readonly crossTenantData?: boolean; readonly durationMs?: number
}
export type MatrixSweepTransport = (req: MatrixSweepHttpRequest) => Promise<MatrixSweepHttpResponse>
export interface ExecuteMatrixSweepDeps {
  readonly enabled?: boolean; readonly allowedOrigins?: readonly string[]; readonly routes?: readonly GridRoute[]
  readonly principals?: readonly GridPrincipal[]; readonly transport: MatrixSweepTransport
  readonly wireCatalog?: WireTemplateCatalog | null; readonly personaLedger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]; readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly repoDir?: string | null; readonly maxSlots?: number; readonly slotTimeoutMs?: number; readonly maxDurationMs?: number; readonly hostBreaker?: HostTimeoutBreaker | null
  readonly signal?: AbortSignal; readonly shouldStop?: () => string | null; readonly now?: () => number; readonly env?: Readonly<Record<string, string | undefined>>
}
export interface MatrixSweepAnomaly {
  readonly slot: MatrixSweepSlot; readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Readonly<Record<string, string>>; readonly body?: string
  readonly sentMassValues: Readonly<Record<string, unknown>>
  readonly variantRes: MatrixSweepHttpResponse; readonly anonRes: MatrixSweepHttpResponse
  readonly victimRes?: MatrixSweepHttpResponse; readonly lead: ExecutableLeadInput
}
export interface MatrixSweepResult {
  readonly sweepId: string; readonly slotsPlanned: number; readonly slotsExecuted: number; readonly anomaliesFound: number
  readonly leadsProduced: readonly ExecutableLeadInput[]; readonly anomalies?: readonly MatrixSweepAnomaly[]
  readonly confirmedCount?: number; readonly seededObjectsCount?: number; readonly enrichedRoutesCount?: number
  readonly elapsedMs: number; readonly aborted: boolean
}
export interface MatrixSweepTelemetry {
  readonly note: string
  readonly fact: { readonly kind: 'note'; readonly origin: string; readonly summary: string; readonly data: Record<string, unknown> }
}

/** Default-ON (certified); `KOVO_V10_MATRIX_SWEEP=0|false|off|no` opts out. */
export function isV10MatrixSweepEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return isDefaultOnFlagEnabled(env[KOVO_V10_MATRIX_SWEEP_ENV])
}

const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, '')
const normTenant = (raw: string): string => raw.trim().toLowerCase().replace(/_/g, '-')
const isPrimaryIdField = (field: string): boolean => PRIMARY_ID_FIELDS.has(normKey(field))
const isSecondaryFkField = (field: string): boolean => SECONDARY_FK_SLOTS.has(normKey(field))
function extractRoleToken(raw: string): string | null {
  const lower = raw.trim().toLowerCase()
  if (!lower || lower === 'unknown') return null
  if (lower === 'anonymous' || lower === 'unauthenticated') return 'anon'
  if (CANONICAL_ROLE_TOKENS.includes(lower)) return lower
  if (lower.includes('read-only')) return 'readonly'
  const parts = lower.split(/[^a-z0-9]+/).filter(Boolean)
  const kept = new Set<string>()
  for (let i = 0; i < parts.length; i += 1) {
    if (i > 0 && (parts[i - 1] === 'non' || parts[i - 1] === 'not')) continue
    kept.add(parts[i]!)
  }
  for (const tok of CANONICAL_ROLE_TOKENS) if (kept.has(tok)) return tok === 'anonymous' ? 'anon' : tok
  return null
}
export function normalizeCanonicalRole(rawRole: string | null | undefined, fallback = 'member'): string {
  return extractRoleToken(rawRole ?? '') ?? extractRoleToken(fallback) ?? 'member'
}
const rankOfRole = (role: string): number => {
  const tok = extractRoleToken(role), tier = ROLE_TIERS.findIndex(t => tok !== null && t.includes(tok))
  return tier < 0 ? -1 : ROLE_TIERS.length - 1 - tier
}

function stripTemplateMethod(template: string): { method?: string; path: string } {
  const trimmed = template.trim()
  const m = LEADING_METHOD_RE.exec(trimmed)
  return m ? { method: m[1]!.toUpperCase(), path: m[2]!.trim() } : { path: trimmed || '/' }
}

function parseExemplarPersona(exemplar: WireExemplar): MatrixSweepPersona {
  const identity = parsePersonaIdentity(exemplar.personaLabel), tenant = normTenant(identity.tenant)
  const anonymous = identity.role === 'anon' || tenant === 'public'
  return { persona: exemplar.personaLabel.trim() || (anonymous ? 'anon' : tenant), tenant, role: identity.role, anonymous }
}
function isExemplarMutating(exemplar: WireExemplar): boolean {
  const skel = exemplar.redactedBodySkeleton
  if (skel?.kind === 'graphql' && typeof skel.graphqlQuery === 'string') return /^\s*mutation\b/i.test(skel.graphqlQuery)
  return MUTATING_METHODS.has(exemplar.method.toUpperCase())
}
function exemplarProtocolInput(exemplar: WireExemplar): { method: string; path: string; headers: Record<string, string>; body?: unknown } {
  const headers: Record<string, string> = {}, ph = exemplar.protocolHeaders
  if (ph.nextAction) headers['next-action'] = ph.nextAction
  if (ph.xTrpcSource) headers['x-trpc-source'] = ph.xTrpcSource
  if (ph.apolloRequirePreflight) headers['apollo-require-preflight'] = ph.apolloRequirePreflight
  if (ph.contentType) headers['content-type'] = ph.contentType
  if (ph.accept) headers.accept = ph.accept
  const skel = exemplar.redactedBodySkeleton
  const body: unknown = skel?.kind === 'graphql' && skel.graphqlQuery
    ? { query: skel.graphqlQuery, ...(skel.graphqlOperationName ? { operationName: skel.graphqlOperationName } : {}), ...(skel.variablesShape ? { variables: skel.variablesShape } : {}) }
    : skel?.jsonShape
  return { method: exemplar.method, path: exemplar.path, headers, ...(body !== undefined ? { body } : {}) }
}
function requestFor(method: string, path: string, mutationFields?: readonly string[], exemplar?: WireExemplar): MatrixSweepRequest {
  const proto = exemplar ? exemplarProtocolInput(exemplar) : undefined
  const decoded = decodeProtocolRequest({ method, path, ...(proto ? { headers: proto.headers, ...(proto.body !== undefined ? { body: proto.body } : {}) } : {}) })
  const template = path.includes('?') ? (path.split('?')[0] ?? path) : path
  return { transport: decoded.transport, method: method.toUpperCase(), path, pathTemplate: template, operationKey: decoded.operationKey, ...(mutationFields && mutationFields.length > 0 ? { mutationFields } : {}) }
}

function findExemplar(
  exemplars: readonly WireExemplar[], tenant: string, entityKind: string | null, mutating: boolean,
): WireExemplar | undefined {
  const matches = exemplars.filter(ex => {
    const identity = parseExemplarPersona(ex)
    if (identity.tenant !== tenant || identity.anonymous) return false
    if (isExemplarMutating(ex) !== mutating) return false
    if (!mutating && isBaselineSeedOnlyExemplar(ex)) return false
    if (!entityKind) return true
    const kind = entityKind.toLowerCase()
    return ex.pathTemplate.toLowerCase().includes(kind) || ex.extractedEntityIds.some(id => id.entityKind.toLowerCase() === kind)
  })
  matches.sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))
  return matches[0]
}

function selectVictimTenant(
  personas: readonly MatrixSweepPersona[], entries: readonly PersonaObjectEntry[], exemplars: readonly WireExemplar[],
): string {
  const nonAnon = personas.filter(p => !p.anonymous && p.tenant && p.tenant !== 'public' && p.tenant !== 'unresolved')
  if (nonAnon.some(p => p.tenant === 'org-a')) return 'org-a'
  const entryTenants = new Set(entries.map(e => e.tenant.trim().toLowerCase()))
  const withEntry = nonAnon.find(p => entryTenants.has(p.tenant))
  if (withEntry) return withEntry.tenant
  const exTenants = new Set(exemplars.map(ex => parseExemplarPersona(ex).tenant))
  const withEx = nonAnon.find(p => exTenants.has(p.tenant))
  if (withEx) return withEx.tenant
  return nonAnon[0]?.tenant ?? 'org-a'
}

const slotKey = (slot: MatrixSweepSlot): string =>
  [slot.kind, slot.attackerPersona, slot.victimPersona ?? 'self', slot.request.operationKey, slot.massAssignmentFields?.join('+') ?? ''].join('|')
  + (slot.tenantHeaderSwap ? `|hdr:${slot.tenantHeaderSwap.headerName}=${slot.tenantHeaderSwap.victimValue}` : '')
const makeSlotId = (kind: MatrixSweepSlotKind, parts: readonly string[]): string => `${kind}:${parts.join(':')}`

function ledgerEntries(ledger: PersonaObjectLedger | null | undefined): readonly PersonaObjectEntry[] {
  if (!ledger) return []
  const entries = ledger.list().filter(entry => {
    const tenant = entry.tenant.trim().toLowerCase()
    return tenant.length > 0 && tenant !== 'public' && tenant !== 'anon' && tenant !== 'anonymous'
  })
  entries.sort((a, b) => a.tenant.localeCompare(b.tenant) || a.entityKind.localeCompare(b.entityKind)
    || a.fieldName.localeCompare(b.fieldName) || a.resourceId.localeCompare(b.resourceId))
  return entries
}

function routeEntityMatch(pathTemplate: string, entityKind: string): boolean {
  const kind = entityKind.trim().toLowerCase().replace(/s$/, '')
  if (kind.length < 2) return false
  return pathTemplate.split('?')[0]!.toLowerCase().split('/').filter(Boolean).some(s => s.replace(/s$/, '') === kind || s.includes(kind))
}
function findHydratedRoute(routes: readonly GridRoute[], entityKind: string | null, mutating: boolean, requireParam = false): GridRoute | undefined {
  const matches = routes.filter(r => !r.isAuthInfra && MUTATING_METHODS.has(r.method.toUpperCase()) === mutating
    && r.pathTemplate.startsWith('/') && (!requireParam || TEMPLATE_PARAM_RE.test(r.pathTemplate))
    && (!entityKind || routeEntityMatch(r.pathTemplate, entityKind)))
  matches.sort((a, b) => (TEMPLATE_PARAM_RE.test(b.pathTemplate) ? 1 : 0) - (TEMPLATE_PARAM_RE.test(a.pathTemplate) ? 1 : 0)
    || a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))
  return matches[0]
}
function planHydratedFallbacks(
  routes: readonly GridRoute[], policyLeads: readonly MissingRoleGuardLead[], victimEntries: readonly PersonaObjectEntry[],
  victimExemplarCount: number, victimTenant: string, crossAttacker: MatrixSweepPersona | undefined, intraActor: MatrixSweepPersona | undefined, slots: MatrixSweepSlot[],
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
      const method = hint?.method ?? route?.method ?? 'PATCH'
      const entry = TEMPLATE_PARAM_RE.test(rawPath) ? (findLeafRouteEntry(rawPath, victimEntries) ?? findEntry(lead.resource)) : undefined
      if (TEMPLATE_PARAM_RE.test(rawPath) && !entry) continue
      const path = entry ? materializeMultiParamPath(rawPath, entry.resourceId, victimEntries) : rawPath
      if (!path) continue
      const isRoleMut = lead.reason === 'role_defining_mutation'
      slots.push({
        slotId: makeSlotId(isRoleMut ? 'permissive_mass_assignment' : 'intra_tenant_role_premise', [lead.id, method, path]),
        kind: isRoleMut ? 'permissive_mass_assignment' : 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla',
        attackerPersona: intraActor.persona, victimPersona: null, attackerTenant: victimTenant, victimTenant,
        request: requestFor(method, path, isRoleMut ? ['role'] : undefined), canaryRole: 'none', requiresExplicitPremise: true,
        requiredRole: lead.requiredRoles[0] ?? 'owner', ...(isRoleMut ? { massAssignmentFields: ['role'] } : {}),
        reason: `white-box policy lead ${lead.id} (${lead.file}:${lead.line})`,
      })
    }
  }
  if (crossAttacker && victimEntries.length > 0) {
    let added = 0
    for (const r of [...routes].sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate))) {
      if (added >= 24) break
      if (r.isAuthInfra || MUTATING_METHODS.has(r.method.toUpperCase()) || !TEMPLATE_PARAM_RE.test(r.pathTemplate)) continue
      const entry = findLeafRouteEntry(r.pathTemplate, victimEntries)
        ?? victimEntries.find(e => routeEntityMatch(r.pathTemplate, e.entityKind) || routeEntityMatch(r.pathTemplate, e.fieldName.replace(/(_?id)$/i, '')))
      if (!entry) continue
      const path = materializeMultiParamPath(r.pathTemplate, entry.resourceId, victimEntries)
      if (!path) continue
      slots.push({
        slotId: makeSlotId('cross_tenant_primary_id', ['route', crossAttacker.persona, entry.resourceId, r.pathTemplate]),
        kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read', attackerPersona: crossAttacker.persona,
        victimPersona: entry.ownerPersona.trim() || null, attackerTenant: crossAttacker.tenant, victimTenant,
        request: requestFor(r.method, path), canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null,
        reason: `hydrated parameterized route ${r.method} ${r.pathTemplate} with ${victimTenant} ${entry.entityKind} ${entry.resourceId}`,
      })
      added += 1
    }
  }
  if (intraActor && (victimExemplarCount > 0 || victimEntries.length > 0)) {
    let added = 0
    for (const r of [...routes].sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))) {
      if (added >= 16) break
      const method = r.method.toUpperCase(), isPrivPath = PRIVILEGED_ROLE_OP_RE.test(r.pathTemplate)
      if (r.isAuthInfra || !MUTATING_METHODS.has(method) || (!isPrivPath && method !== 'DELETE') || (SHARE_ONLY_RE.test(r.pathTemplate) && !isPrivPath)) continue
      const entry = TEMPLATE_PARAM_RE.test(r.pathTemplate) ? (findLeafRouteEntry(r.pathTemplate, victimEntries) ?? findEntry(r.pathTemplate.split('/').filter(s => s && !TEMPLATE_PARAM_RE.test(s)).pop() ?? null)) : undefined
      if (TEMPLATE_PARAM_RE.test(r.pathTemplate) && !entry) continue
      const path = entry ? materializeMultiParamPath(r.pathTemplate, entry.resourceId, victimEntries) : r.pathTemplate
      if (!path) continue
      slots.push({
        slotId: makeSlotId('intra_tenant_role_premise', ['route', r.method, path]), kind: 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla',
        attackerPersona: intraActor.persona, victimPersona: null, attackerTenant: victimTenant, victimTenant,
        request: requestFor(r.method, path), canaryRole: 'none', requiresExplicitPremise: true, requiredRole: 'owner',
        reason: `hydrated privileged mutation ${r.method} ${r.pathTemplate} with ${victimTenant} baseline`,
      })
      added += 1
    }
  }
}

/** Build a deterministic probe matrix from catalog + ledger + data-access obligations + hydrated routes. */
export function buildMatrixSweepPlan(input: MatrixSweepInput): MatrixSweepPlan {
  const personas = (input.personas && input.personas.length > 0 ? input.personas : DEFAULT_PERSONAS)
    .map(p => ({ ...p, tenant: normTenant(p.tenant), role: p.anonymous ? 'anon' : normalizeCanonicalRole(p.role, parsePersonaIdentity(p.persona).role) }))
  const exemplars = input.catalog ? input.catalog.list() : []
  harvestExemplarTenantHeaders(input.ledger, exemplars)
  const entries = ledgerEntries(input.ledger), obligations = [...(input.obligations ?? [])].sort((a, b) => a.id.localeCompare(b.id)), routes = input.routes ?? []
  const victimTenant = selectVictimTenant(personas, entries, exemplars), victimEntries = entries.filter(e => normTenant(e.tenant) === victimTenant)
  const tenantPersonas = personas.filter(p => !p.anonymous && p.tenant === victimTenant)
  const maxVictimRank = tenantPersonas.reduce((hi, p) => Math.max(hi, rankOfRole(p.role)), 1)
  const victimOwner = tenantPersonas.find(p => p.role === 'owner') ?? [...tenantPersonas].sort((a, b) => rankOfRole(b.role) - rankOfRole(a.role))[0]
  const intraActor = tenantPersonas.find(p => p.role === 'member')
    ?? tenantPersonas.filter(p => rankOfRole(p.role) < maxVictimRank).sort((a, b) => rankOfRole(a.role) - rankOfRole(b.role))[0]
  const crossAttacker = personas.find(p => !p.anonymous && p.tenant !== victimTenant && p.role === 'owner')
    ?? personas.find(p => !p.anonymous && p.tenant !== victimTenant)
  const slots: MatrixSweepSlot[] = []
  const skipped: MatrixSweepSkip[] = []

  for (const entry of victimEntries) {
    const victimPersona = entry.ownerPersona.trim() || null
    const readExemplar = findExemplar(exemplars, victimTenant, entry.entityKind, false)
    const mutateExemplar = findExemplar(exemplars, victimTenant, entry.entityKind, true)
    if (isPrimaryIdField(entry.fieldName)) {
      if (!crossAttacker) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'no cross-tenant owner persona' }); continue }
      const hydratedRead = findHydratedRoute(routes, entry.entityKind, false, true)
      const template = entry.sampleReadTemplate?.trim() || readExemplar?.pathTemplate || hydratedRead?.pathTemplate
      if (!template) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'no host-observed read template' }); continue }
      const parsedTpl = stripTemplateMethod(template)
      const useEx = !entry.sampleReadTemplate?.trim() && readExemplar?.redactedBodySkeleton?.kind === 'graphql' ? readExemplar : undefined
      const method = useEx ? useEx.method : (parsedTpl.method ?? 'GET')
      const path = useEx ? useEx.path : materializeMultiParamPath(template, entry.resourceId, victimEntries)
      if (!path) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'unresolved multi-param read template' }); continue }
      slots.push({
        slotId: makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, entry.resourceId]), kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
        attackerPersona: crossAttacker.persona, victimPersona, attackerTenant: crossAttacker.tenant, victimTenant,
        request: requestFor(method, path, undefined, useEx), canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant primary-id read of ${entry.entityKind} ${entry.resourceId} (${entry.fieldName})`,
      })
    } else if (crossAttacker && READABLE_SECONDARY_FK_FIELDS.has(normKey(entry.fieldName))) {
      const hydratedRead = findHydratedRoute(routes, entry.entityKind, false, true)
      const path = hydratedRead ? materializeMultiParamPath(hydratedRead.pathTemplate, entry.resourceId, victimEntries) : null
      if (hydratedRead && path) {
        slots.push({
          slotId: makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, entry.resourceId, entry.fieldName]), kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
          attackerPersona: crossAttacker.persona, victimPersona, attackerTenant: crossAttacker.tenant, victimTenant,
          request: requestFor(hydratedRead.method, path), canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null,
          reason: `cross-tenant secondary-FK read of ${entry.entityKind} ${entry.resourceId} (${entry.fieldName}) via ${hydratedRead.pathTemplate}`,
        })
      }
    }
    if (isSecondaryFkField(entry.fieldName)) {
      if (!crossAttacker) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'no cross-tenant owner persona' }); continue }
      const hydratedMut = findHydratedRoute(routes, entry.entityKind, true)
      const template = entry.sampleMutateTemplate?.trim() || mutateExemplar?.pathTemplate || hydratedMut?.pathTemplate
      if (!template) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'no host-observed mutate template' }); continue }
      const parsedTpl = stripTemplateMethod(template)
      const fields = [entry.fieldName]
      const mutPath = materializeMultiParamPath(template, entry.resourceId, victimEntries)
      if (!mutPath) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'unresolved multi-param mutate template' }); continue }
      slots.push({
        slotId: makeSlotId('cross_tenant_secondary_fk', [crossAttacker.persona, entry.resourceId, entry.fieldName]), kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'write',
        attackerPersona: crossAttacker.persona, victimPersona, attackerTenant: crossAttacker.tenant, victimTenant,
        request: requestFor(parsedTpl.method ?? mutateExemplar?.method ?? hydratedMut?.method ?? 'POST', mutPath, fields, mutateExemplar),
        canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant secondary-FK write binding ${entry.fieldName} on ${entry.entityKind}`,
      })
    }
  }

  for (const obligation of obligations) {
    if (!intraActor && !crossAttacker) break
    if (obligation.kind === 'unscoped_entity_lookup') {
      const entry = victimEntries.find(e => (e.entityKind.toLowerCase() === obligation.model.toLowerCase() || e.fieldName.toLowerCase() === obligation.model.toLowerCase())
        && (isPrimaryIdField(e.fieldName) || Boolean(e.sampleReadTemplate)))
        ?? victimEntries.find(e => routeEntityMatch(`/${e.entityKind}`, obligation.model))
      const exemplar = findExemplar(exemplars, victimTenant, obligation.model, false)
      const hydratedRead = findHydratedRoute(routes, obligation.model, false, true) ?? findHydratedRoute(routes, obligation.model, false)
      const template = entry?.sampleReadTemplate?.trim() || exemplar?.pathTemplate || hydratedRead?.pathTemplate
      if (!entry || !template) { skipped.push({ kind: 'cross_tenant_primary_id', subject: obligation.id, reason: 'obligation model has no ledger id + read template' }); continue }
      const attacker = crossAttacker ?? intraActor!
      const oblReadPath = materializeMultiParamPath(template, entry.resourceId, victimEntries)
      if (!oblReadPath) { skipped.push({ kind: 'cross_tenant_primary_id', subject: obligation.id, reason: 'unresolved multi-param obligation read template' }); continue }
      slots.push({
        slotId: makeSlotId('cross_tenant_primary_id', [obligation.id, entry.resourceId]), kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
        attackerPersona: attacker.persona, victimPersona: entry.ownerPersona.trim() || null, attackerTenant: attacker.tenant, victimTenant,
        request: requestFor('GET', oblReadPath), canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null,
        reason: `unscoped ${obligation.model} lookup (${obligation.file}:${obligation.line})`,
      })
    } else if (obligation.kind === 'unverified_secondary_fk_binding') {
      const exemplar = findExemplar(exemplars, victimTenant, obligation.model, true)
      const hydratedMut = exemplar ? undefined : findHydratedRoute(routes, obligation.model, true)
      const template = exemplar?.pathTemplate ?? hydratedMut?.pathTemplate
      const rawFields = obligation.secondaryFkFields.length > 0 ? obligation.secondaryFkFields : obligation.missingPredicates
      const fields = rawFields.map(f => normalizeSecondaryFkField(f, { language: obligation.language, isTrpc: Boolean(template && isTrpcPath(template)), existingKeys: victimEntries.map(e => e.fieldName) }))
      const entry = (fields[0] ? resolveSecondaryFkValue(fields[0], victimEntries) : undefined)
        ?? victimEntries.find(e => e.entityKind.toLowerCase() === obligation.model.toLowerCase() || fields.some(f => normKey(f) === normKey(e.fieldName))) ?? victimEntries[0]
      if (!template || !entry || fields.length === 0) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: obligation.id, reason: 'obligation lacks a bound object + mutate template' }); continue }
      const attacker = crossAttacker ?? intraActor!
      const oblMutPath = materializeMutatePath(template, victimEntries)
      if (!oblMutPath) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: obligation.id, reason: 'unresolved multi-param obligation mutate template' }); continue }
      slots.push({
        slotId: makeSlotId('cross_tenant_secondary_fk', [obligation.id, entry.resourceId, fields.join('+')]), kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'write',
        attackerPersona: attacker.persona, victimPersona: entry.ownerPersona.trim() || null, attackerTenant: attacker.tenant, victimTenant,
        request: requestFor(exemplar?.method ?? hydratedMut?.method ?? 'POST', oblMutPath, fields, exemplar),
        canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null,
        reason: `unverified secondary-FK binding (${obligation.file}:${obligation.line})`,
      })
    } else if (obligation.kind === 'permissive_schema_mass_assignment') {
      if (!intraActor) continue
      const exemplar = findExemplar(exemplars, victimTenant, obligation.model, true) ?? findExemplar(exemplars, victimTenant, null, true)
      const hydratedMut = exemplar ? undefined : findHydratedRoute(routes, obligation.model, true)
      const rawPath = exemplar?.pathTemplate ?? hydratedMut?.pathTemplate
      const fields = obligation.secondaryFkFields.length > 0 ? obligation.secondaryFkFields : obligation.missingPredicates
      const paramEntry = rawPath && TEMPLATE_PARAM_RE.test(rawPath) ? (victimEntries.find(e => routeEntityMatch(`/${e.entityKind}`, obligation.model)) ?? victimEntries[0]) : undefined
      if (!rawPath || fields.length === 0 || (TEMPLATE_PARAM_RE.test(rawPath) && !paramEntry)) {
        skipped.push({ kind: 'permissive_mass_assignment', subject: obligation.id, reason: 'obligation lacks a mutate template + caller-bindable fields' }); continue
      }
      const path = paramEntry ? materializeMultiParamPath(rawPath, paramEntry.resourceId, victimEntries) : rawPath
      if (!path) { skipped.push({ kind: 'permissive_mass_assignment', subject: obligation.id, reason: 'unresolved multi-param mass-assignment template' }); continue }
      slots.push({
        slotId: makeSlotId('permissive_mass_assignment', [obligation.id, fields.join('+')]), kind: 'permissive_mass_assignment', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla',
        attackerPersona: intraActor.persona, victimPersona: null, attackerTenant: victimTenant, victimTenant,
        request: requestFor(exemplar?.method ?? hydratedMut?.method ?? 'PATCH', path, fields, exemplar), canaryRole: 'none',
        requiresExplicitPremise: true, requiredRole: 'owner', massAssignmentFields: fields,
        reason: `permissive mass assignment on ${obligation.model} requires an explicit role premise (${obligation.file}:${obligation.line})`,
      })
    }
  }

  const seenIntra = new Set<string>(), seenMultiRead = new Set<string>()
  let victimExemplarCount = 0
  for (const exemplar of exemplars) {
    const identity = parseExemplarPersona(exemplar)
    if (identity.tenant !== victimTenant || identity.anonymous) continue
    victimExemplarCount += 1
    const req = requestFor(exemplar.method, exemplar.path, undefined, exemplar)
    const allowRestRead = req.transport === 'rest' && isEntityBearingRestReadExemplar(exemplar, victimEntries)
    if (crossAttacker && !isExemplarMutating(exemplar) && (req.transport !== 'rest' || allowRestRead) && !isBaselineSeedOnlyExemplar(exemplar, req) && !seenMultiRead.has(req.operationKey)) {
      seenMultiRead.add(req.operationKey)
      slots.push({
        slotId: makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, req.operationKey]), kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
        attackerPersona: crossAttacker.persona, victimPersona: identity.persona, attackerTenant: crossAttacker.tenant, victimTenant,
        request: req, canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant ${req.transport} read differential on ${req.operationKey}`,
      })
      continue
    }
    if (!intraActor || rankOfRole(identity.role) <= rankOfRole(intraActor.role)) continue
    if (!isExemplarMutating(exemplar) || SHARE_OR_GRANT_RE.test(exemplar.path)) continue
    if (seenIntra.has(req.operationKey)) continue
    seenIntra.add(req.operationKey)
    slots.push({
      slotId: makeSlotId('intra_tenant_role_premise', [req.operationKey]), kind: 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla',
      attackerPersona: intraActor.persona, victimPersona: null, attackerTenant: victimTenant, victimTenant,
      request: req, canaryRole: 'none', requiresExplicitPremise: true, requiredRole: identity.role,
      reason: 'owner-observed mutation; member-vs-owner confirmation requires an explicit host premise (never inferred)',
    })
  }
  const boundLeads = bindServerActionsToPolicyLeads(input.policyLeads ?? [], input.runtimeServerActions)
  planHydratedFallbacks(routes, boundLeads, victimEntries, victimExemplarCount, victimTenant, crossAttacker, intraActor, slots)
  planProtocolMatrixSlots({
    sdlOperations: input.sdlOperations ?? [], routes, victimEntries, victimTenant, crossAttacker, intraActor,
    policyLeads: boundLeads, obligations, exemplars, ...(input.runtimeServerActions ? { runtimeServerActions: input.runtimeServerActions } : {}), slots,
  })

  const maxSlots = Math.max(1, input.maxSlots ?? DEFAULT_MAX_SLOTS), seenKeys = new Set<string>()
  const takeUnique = (list: readonly MatrixSweepSlot[]) => list.filter(slot => { const key = slotKey(slot); if (seenKeys.has(key)) return false; seenKeys.add(key); return true })
  const primaryOrdered = takeUnique(slots.sort((a, b) => a.slotId.localeCompare(b.slotId))).slice(0, maxSlots)
  const remainingSlots = Math.max(0, maxSlots - primaryOrdered.length)
  const tenantHdrSlots = remainingSlots > 0 ? takeUnique(planTenantHeaderSwapSlots({ ledger: input.ledger ?? null, exemplars, routes, victimOwner, attackerOwner: crossAttacker, victimEntries, ...(input.repoDir !== undefined ? { repoDir: input.repoDir } : {}), ...(input.staticTenantHeaders ? { staticHeaders: input.staticTenantHeaders } : {}), maxSlots: remainingSlots })) : []
  const ordered = [...primaryOrdered, ...tenantHdrSlots].slice(0, maxSlots)
  const counts: Record<MatrixSweepSlotKind, number> = { cross_tenant_primary_id: 0, cross_tenant_secondary_fk: 0, intra_tenant_role_premise: 0, permissive_mass_assignment: 0 }
  for (const slot of ordered) counts[slot.kind] += 1
  const digest = createHash('sha256').update(JSON.stringify({ personas: personas.map(p => `${p.persona}@${p.tenant}:${p.role}`), slots: ordered.map(slotKey) })).digest('hex').slice(0, 16)
  return Object.freeze({
    sweepId: `v10-matrix-sweep:${digest}`, personas: Object.freeze(personas.map(p => Object.freeze({ ...p }))),
    slots: Object.freeze(ordered.map(slot => Object.freeze({ ...slot, request: Object.freeze({ ...slot.request, ...(slot.request.headers ? { headers: Object.freeze({ ...slot.request.headers }) } : {}) }), ...(slot.massAssignmentFields ? { massAssignmentFields: Object.freeze([...slot.massAssignmentFields]) } : {}), ...(slot.tenantHeaderSwap ? { tenantHeaderSwap: Object.freeze({ ...slot.tenantHeaderSwap }) } : {}) }))),
    skipped: Object.freeze(skipped.map(s => Object.freeze({ ...s }))), counts: Object.freeze(counts),
  })
}

// ---------------------------------------------------------------------------
// Bounded $0-LLM live execution (default-ON; KOVO_V10_MATRIX_SWEEP=0 opts out)
// ---------------------------------------------------------------------------

export function personasFromGridPrincipals(principals: readonly GridPrincipal[] | undefined): MatrixSweepPersona[] {
  if (!principals || principals.length === 0) return []
  return principals.map(p => {
    const parsed = parsePersonaIdentity(p.id)
    const tenantRaw = normTenant(p.tenantId ?? '')
    const tenant = tenantRaw && tenantRaw !== 'unresolved' ? tenantRaw : normTenant(parsed.tenant)
    const extracted = extractRoleToken(p.role ?? '') ?? extractRoleToken(parsed.role)
    const role = extracted ?? (p.privilegeTier === 'high' ? 'owner' : 'member')
    const anonymous = role === 'anon' || tenant === 'public' || p.privilegeTier === 'anon'
    return { persona: p.id, tenant: anonymous ? 'public' : tenant, role: anonymous ? 'anon' : role, anonymous }
  })
}

function hydrateSkeletonValue(node: unknown): unknown {
  if (node === '<number>') return 1
  if (node === '<boolean>') return false
  if (node === '[redacted]' || node === '<nested>' || node === '<unknown>') return 'kovo_qa'
  if (Array.isArray(node)) return node.map(hydrateSkeletonValue)
  if (node && typeof node === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) out[k] = hydrateSkeletonValue(v)
    return out
  }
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
function resolveSlotOrigin(
  slot: MatrixSweepSlot, exemplar: WireExemplar | undefined, entries: readonly PersonaObjectEntry[],
  routes: readonly GridRoute[] | undefined, allowed: ReadonlySet<string>,
): string | null {
  const accept = (raw?: string): string | null => {
    const norm = raw?.trim().toLowerCase() ?? ''
    return (norm.startsWith('http://') || norm.startsWith('https://')) && (allowed.size === 0 || allowed.has(norm)) ? norm : null
  }
  return accept(exemplar?.origin)
    ?? accept(entries.find(e => e.origin && slot.request.path.includes(e.resourceId))?.origin)
    ?? accept(routes?.find(r => r.method.toUpperCase() === slot.request.method && (r.pathTemplate === slot.request.pathTemplate || slot.request.path.startsWith(r.pathTemplate.split(/[:{[]/)[0] ?? '')))?.origin)
    ?? ([...allowed][0] ?? null)
}

function buildSlotWireRequest(
  slot: MatrixSweepSlot, exemplar: WireExemplar | undefined, entries: readonly PersonaObjectEntry[],
  ctx?: { readonly repoDir?: string | null; readonly obligations?: readonly DataAccessObligation[]; readonly policyLeads?: readonly MissingRoleGuardLead[] },
): { method: string; path: string; headers: Record<string, string>; body?: string; sentMassValues: Record<string, unknown>; sentFkValues: Record<string, string> } {
  const headers: Record<string, string> = { accept: 'application/json' }, sentMassValues: Record<string, unknown> = {}, sentFkValues: Record<string, string> = {}
  const applyHdrs = (src?: Readonly<Record<string, string>>): void => {
    for (const [k, v] of Object.entries(src ?? {})) {
      for (const ex of Object.keys(headers)) if (ex.toLowerCase() === k.toLowerCase()) delete headers[ex]
      headers[k] = v
    }
  }
  const proto = exemplar ? exemplarProtocolInput(exemplar) : undefined
  applyHdrs(proto?.headers); applyHdrs(slot.request.headers)
  const method = slot.request.method.toUpperCase(), skel: RedactedBodySkeleton | null = exemplar?.redactedBodySkeleton ?? null
  let path = slot.request.path, bodyObj: unknown
  if (skel?.kind === 'graphql' && skel.graphqlQuery) {
    bodyObj = { query: skel.graphqlQuery, ...(skel.graphqlOperationName ? { operationName: skel.graphqlOperationName } : {}), ...(skel.variablesShape ? { variables: hydrateSkeletonValue(skel.variablesShape) } : {}) }
  } else if (skel?.jsonShape !== undefined) { bodyObj = hydrateSkeletonValue(skel.jsonShape) }
  else { const fb = buildProtocolSlotWireFallback(slot, entries); path = fb.path; bodyObj = fb.bodyObj }
  const fkFields = slot.kind === 'cross_tenant_secondary_fk' ? (slot.request.mutationFields ?? []) : []
  const massFields = slot.kind === 'permissive_mass_assignment' ? (slot.massAssignmentFields ?? []) : []
  const schemaMeta = resolveSlotSchemaMeta(slot, ctx?.repoDir, ctx?.obligations, ctx?.policyLeads)
  if (fkFields.length > 0 || massFields.length > 0 || (MUTATING_METHODS.has(method) && method !== 'DELETE' && bodyObj === undefined) || (schemaMeta.wrapKey && bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj))) {
    const rec: Record<string, unknown> = bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj) ? { ...(bodyObj as Record<string, unknown>) } : {}
    const isTrpc = skel?.kind === 'trpc' || slot.request.transport === 'trpc' || isTrpcPath(path)
    const targetRec = isTrpc && rec.json && typeof rec.json === 'object' && !Array.isArray(rec.json) ? (rec.json as Record<string, unknown>) : rec
    const vEntries = entries.filter(e => normTenant(e.tenant) === normTenant(slot.victimTenant ?? ''))
    const fkHints = [...Object.keys(targetRec), ...vEntries.map(e => e.fieldName)]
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

function tryParseJsonBody(raw?: string): Record<string, unknown> | null {
  const t = raw?.trim()
  if (!t || !t.startsWith('{')) return null
  try { const parsed: unknown = JSON.parse(t); return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null } catch { return null }
}
function isSelfScopedTenantResponse(variantBody: string | undefined, victimBody: string | undefined, attackerTenant: string, victimTenant: string | null): boolean {
  if (!victimTenant || attackerTenant === victimTenant || (victimBody && variantBody && variantBody === victimBody)) return false
  const parsed = tryParseJsonBody(variantBody); if (!parsed) return false
  let sawAttacker = false, sawVictim = false
  const attLc = attackerTenant.toLowerCase(), vicLc = victimTenant.toLowerCase()
  const walk = (node: unknown, depth: number): void => {
    if (depth > 6 || !node || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const item of node.slice(0, 16)) walk(item, depth + 1); return }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (typeof v === 'string' && TENANT_FIELD_KEYS.has(normKey(k))) {
        const lower = v.trim().toLowerCase(); if (lower === attLc) sawAttacker = true; if (lower === vicLc) sawVictim = true
      } else if (v && typeof v === 'object') walk(v, depth + 1)
    }
  }
  walk(parsed, 0); return sawAttacker && !sawVictim
}
function massAssignmentWasRejected(variantBody: string | undefined, fields: readonly string[] | undefined, sentValues: Readonly<Record<string, unknown>>): boolean {
  if (!fields || fields.length === 0) return false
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
  slot: MatrixSweepSlot, origin: string, decodedReq: DecodedRequest,
  variantRes: MatrixSweepHttpResponse, variantDecoded: DecodedResponse,
  anonRes: MatrixSweepHttpResponse, anonDecoded: DecodedResponse, anonId: string,
): ExecutableLeadInput {
  const missingCheck = slot.kind === 'intra_tenant_role_premise' ? `role:${slot.requiredRole ?? 'owner'}`
    : slot.kind === 'permissive_mass_assignment' ? (slot.massAssignmentFields?.join(',') || 'mass_assignment') : 'tenant_isolation'
  const requiredPersonas = [...new Set([slot.victimPersona, slot.attackerPersona, anonId].filter((p): p is string => Boolean(p)))]
  return {
    id: `matrix_${slot.slotId}`, operationKey: decodedReq.operationKey, origin, method: slot.request.method,
    pathTemplate: decodedReq.key.pathTemplate, vulnClass: SLOT_VULN_CLASS[slot.kind], targetOracle: 'authz',
    missingCheck, requiredPersonas, evidenceStrength: 0.95, specialistId: 'matrix_sweep',
    summary: `[matrix-sweep] Live authorization differential on ${decodedReq.operationKey}: ${slot.attackerPersona} got HTTP ${variantRes.status} (${variantDecoded.outcome}) while ${anonId} got HTTP ${anonRes.status} (${anonDecoded.outcome}); ${slot.reason}`,
  }
}
async function sendWithTimeout(
  transport: MatrixSweepTransport, req: MatrixSweepHttpRequest, timeoutMs: number, signal?: AbortSignal,
): Promise<MatrixSweepHttpResponse> {
  if (signal?.aborted) throw Object.assign(new Error('matrix sweep aborted'), { name: 'AbortError' })
  let timer: ReturnType<typeof setTimeout> | undefined, onAbort: (() => void) | undefined
  try {
    return await new Promise<MatrixSweepHttpResponse>((resolve, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(`matrix sweep request timed out after ${timeoutMs}ms`), { name: 'TimeoutError' })), timeoutMs)
      timer.unref?.()
      if (signal) { onAbort = () => reject(Object.assign(new Error('matrix sweep aborted'), { name: 'AbortError' })); signal.addEventListener('abort', onAbort, { once: true }) }
      transport(req).then(resolve, reject)
    })
  } finally {
    if (timer !== undefined) clearTimeout(timer)
    if (signal && onAbort) signal.removeEventListener('abort', onAbort)
  }
}
function recordWorldState2xx(
  deps: ExecuteMatrixSweepDeps, origin: string, req: { method: string; path: string; headers: Record<string, string>; body?: string },
  res: MatrixSweepHttpResponse, decoded: DecodedResponse, personaId: string,
): void {
  if (res.status < 200 || res.status >= 300 || decoded.outcome !== 'ok') return
  deps.personaLedger?.ingestLiveResponse({ origin, method: req.method, path: req.path, status: res.status, ownerPersona: personaId, ...(res.bodyText !== undefined ? { bodyText: res.bodyText } : {}) })
  deps.wireCatalog?.record({ origin, method: req.method, path: req.path, requestHeaders: req.headers, ...(req.body !== undefined ? { requestBody: req.body } : {}), responseStatus: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}), ...(res.bodyText !== undefined ? { responseBody: res.bodyText } : {}), personaLabel: personaId })
}

/**
 * V10-P2 Bounded `$0`-LLM deterministic differential sweep (default-ON; `KOVO_V10_MATRIX_SWEEP=0` opts out).
 * Sends bounded control-vs-variant requests over the run's transport, decodes every response via
 * `decodeProtocolResponse` (REST / GraphQL `200+errors[]` / tRPC / Next-Action), updates `PersonaWorldState`,
 * and returns high-priority `LeadMarket` candidate leads. 100% inert (0 requests) when disabled.
 */
export async function executeMatrixSweep(deps: ExecuteMatrixSweepDeps): Promise<MatrixSweepResult> {
  const enabled = deps.enabled ?? isV10MatrixSweepEnabled(deps.env ?? process.env)
  if (!enabled) {
    return Object.freeze({
      sweepId: 'v10-matrix-sweep:disabled', slotsPlanned: 0, slotsExecuted: 0,
      anomaliesFound: 0, leadsProduced: Object.freeze([]), anomalies: Object.freeze([]), elapsedMs: 0, aborted: false,
    })
  }
  const now = deps.now ?? (() => Date.now())
  const startedAt = now()
  const slotTimeoutMs = Math.max(250, Math.floor(deps.slotTimeoutMs ?? DEFAULT_SLOT_TIMEOUT_MS))
  const maxDurationMs = Math.max(500, Math.floor(deps.maxDurationMs ?? DEFAULT_MAX_SWEEP_DURATION_MS))
  const personas = personasFromGridPrincipals(deps.principals)
  const plan = buildMatrixSweepPlan({
    catalog: deps.wireCatalog ?? null, ledger: deps.personaLedger ?? null,
    ...(deps.obligations ? { obligations: deps.obligations } : {}), ...(deps.policyLeads ? { policyLeads: deps.policyLeads } : {}),
    ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}), ...(deps.runtimeServerActions ? { runtimeServerActions: deps.runtimeServerActions } : {}),
    ...(deps.routes ? { routes: deps.routes } : {}), ...(personas.length > 0 ? { personas } : {}),
    ...(deps.repoDir !== undefined ? { repoDir: deps.repoDir } : {}), ...(deps.maxSlots !== undefined ? { maxSlots: deps.maxSlots } : {}),
  })
  const exemplars = deps.wireCatalog ? deps.wireCatalog.list() : []
  const entries = deps.personaLedger ? deps.personaLedger.list() : []
  const allowed = new Set<string>((deps.allowedOrigins ?? []).map(o => o.trim().toLowerCase()).filter(o => o.startsWith('http://') || o.startsWith('https://')))
  const massOps = new Set<string>(plan.slots.filter(s => s.kind === 'permissive_mass_assignment').map(s => s.request.operationKey))
  const breaker = deps.hostBreaker ?? new HostTimeoutBreaker({ requestTimeoutMs: slotTimeoutMs, maxConsecutiveTimeouts: 2 }, {})
  const anonId = personas.find(p => p.anonymous)?.persona ?? 'anon'
  const leadsProduced: ExecutableLeadInput[] = []
  const anomalies: MatrixSweepAnomaly[] = []
  let slotsExecuted = 0, anomaliesFound = 0, aborted = false

  const stopped = (): boolean => Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null || (now() - startedAt) >= maxDurationMs)
  const safeSend = async (origin: string, req: MatrixSweepHttpRequest): Promise<MatrixSweepHttpResponse | null> => {
    try {
      return await sendThroughHostBreaker(breaker, origin, { aborted: () => Boolean(deps.signal?.aborted), emitQuarantined: () => undefined },
        () => sendWithTimeout(deps.transport, req, slotTimeoutMs, deps.signal))
    } catch (err) {
      if (err instanceof HostQuarantinedError) return null
      if (deps.signal?.aborted) aborted = true
      return null
    }
  }

  for (const slot of plan.slots) {
    if (stopped()) { aborted = true; break }
    if (isOrgDeleteSlot(slot)) continue
    const exemplar = findMatchingExemplar(slot, exemplars)
    const origin = resolveSlotOrigin(slot, exemplar, entries, deps.routes, allowed)
    if (!origin || breaker.check(origin).quarantined) continue
    const wire = buildSlotWireRequest(slot, exemplar, entries, deps)
    const decodedReq = decodeProtocolRequest({ origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}) })

    const variantRes = await safeSend(origin, { origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}), principalId: slot.attackerPersona })
    slotsExecuted += 1
    if (!variantRes) { if (stopped()) { aborted = true; break } continue }
    const variantDecoded = decodeProtocolResponse(decodedReq, { status: variantRes.status, ...(variantRes.headers ? { headers: variantRes.headers } : {}), ...(variantRes.bodyText !== undefined ? { body: variantRes.bodyText } : {}) })
    recordWorldState2xx(deps, origin, wire, variantRes, variantDecoded, slot.attackerPersona)
    const isRead = slot.kind === 'cross_tenant_primary_id'
    if (variantRes.status < 200 || variantRes.status >= 300 || variantDecoded.outcome !== 'ok') continue
    if (isRead && !variantDecoded.hasSubstantiveData) continue
    if (slot.kind === 'intra_tenant_role_premise' && (massOps.has(slot.request.operationKey) || (!PRIVILEGED_ROLE_OP_RE.test(slot.request.operationKey) && !isPolicyBackedDomainMutationSlot(slot, deps.policyLeads)))) continue
    if (slot.kind === 'permissive_mass_assignment' && massAssignmentWasRejected(variantRes.bodyText, slot.massAssignmentFields, wire.sentMassValues)) continue
    const sentFkKeys = Object.keys(wire.sentFkValues)
    if (slot.kind === 'cross_tenant_secondary_fk' && secondaryFkWasRejected(variantRes.bodyText, sentFkKeys.length > 0 ? sentFkKeys : slot.request.mutationFields, wire.sentFkValues, slot.attackerTenant, slot.victimTenant)) continue
    if (stopped()) { aborted = true; break }

    const anonRes = await safeSend(origin, { origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}), principalId: anonId })
    if (!anonRes) continue
    const anonDecoded = decodeProtocolResponse(decodedReq, { status: anonRes.status, ...(anonRes.headers ? { headers: anonRes.headers } : {}), ...(anonRes.bodyText !== undefined ? { body: anonRes.bodyText } : {}) })
    if (anonRes.status >= 200 && anonRes.status < 300 && anonDecoded.outcome === 'ok' && (!isRead || anonDecoded.hasSubstantiveData)) continue

    let victimRes: MatrixSweepHttpResponse | undefined
    if (isRead && slot.victimPersona && slot.victimPersona !== slot.attackerPersona && !stopped()) {
      const vRes = await safeSend(origin, { origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}), principalId: slot.victimPersona })
      if (vRes) {
        victimRes = vRes
        const victimDecoded = decodeProtocolResponse(decodedReq, { status: vRes.status, ...(vRes.headers ? { headers: vRes.headers } : {}), ...(vRes.bodyText !== undefined ? { body: vRes.bodyText } : {}) })
        recordWorldState2xx(deps, origin, wire, vRes, victimDecoded, slot.victimPersona)
        if (slot.tenantHeaderSwap && (vRes.status < 200 || vRes.status >= 300 || victimDecoded.outcome !== 'ok')) continue
        if (isSelfScopedTenantResponse(variantRes.bodyText, vRes.bodyText, slot.attackerTenant, slot.victimTenant)) continue
      }
    }
    if (slot.tenantHeaderSwap && !stopped()) {
      const attBaseRes = await safeSend(origin, { origin, method: wire.method, path: wire.path, headers: buildTenantHeaderBaselineHeaders(wire.headers, slot.tenantHeaderSwap), ...(wire.body !== undefined ? { body: wire.body } : {}), principalId: slot.attackerPersona })
      if (attBaseRes && attBaseRes.status >= 200 && attBaseRes.status < 300 && attBaseRes.bodyText?.trim() && attBaseRes.bodyText.trim() === (variantRes.bodyText?.trim() ?? '')) continue
    }
    anomaliesFound += 1
    const lead = leadFromSweepAnomaly(slot, origin, decodedReq, variantRes, variantDecoded, anonRes, anonDecoded, anonId)
    leadsProduced.push(lead)
    anomalies.push({ slot, origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}), sentMassValues: wire.sentMassValues, variantRes, anonRes, ...(victimRes ? { victimRes } : {}), lead })
  }
  return Object.freeze({
    sweepId: plan.sweepId, slotsPlanned: plan.slots.length, slotsExecuted, anomaliesFound, leadsProduced: Object.freeze(leadsProduced), anomalies: Object.freeze(anomalies),
    ...(deps.personaLedger ? { seededObjectsCount: deps.personaLedger.list().length } : {}), ...(deps.routes ? { enrichedRoutesCount: deps.routes.length } : {}),
    elapsedMs: Math.max(0, now() - startedAt), aborted,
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
        ...(result.confirmedCount !== undefined ? { confirmedCount: result.confirmedCount } : {}),
        ...(result.seededObjectsCount !== undefined ? { seededObjectsCount: result.seededObjectsCount } : {}),
        ...(result.enrichedRoutesCount !== undefined ? { enrichedRoutesCount: result.enrichedRoutesCount } : {}),
        elapsedMs: result.elapsedMs, aborted: result.aborted,
      },
    },
  }
}

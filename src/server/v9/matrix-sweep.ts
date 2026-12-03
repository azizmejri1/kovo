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
 * Default-OFF behind `KOVO_V10_MATRIX_SWEEP`; the planner is pure (no I/O, wall clock, RNG, or
 * model calls) so a recorded catalog + ledger + obligation graph always yields the same plan.
 */
import { createHash } from 'node:crypto'
import type { DataAccessObligation } from '../discovery/audit/data-access-obligations.ts'
import { decodeProtocolRequest, decodeProtocolResponse, type DecodedRequest, type DecodedResponse } from '../protocol/operation-ir.ts'
import type { TenancyCanaryMode } from '../kernel/oracles/tenancy-canary.ts'
import { HostQuarantinedError, HostTimeoutBreaker, sendThroughHostBreaker } from './host-timeout-breaker.ts'
import type { ExecutableLeadInput } from './lead-market.ts'
import { parsePersonaIdentity, SECONDARY_FK_SLOTS, type PersonaObjectEntry, type PersonaObjectLedger } from './persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { RedactedBodySkeleton, WireExemplar, WireTemplateCatalog } from './wire-template-catalog.ts'

export const KOVO_V10_MATRIX_SWEEP_ENV = 'KOVO_V10_MATRIX_SWEEP'

export type MatrixSweepOracleId = 'tenancy_canary' | 'intra_tenant_rbac_bfla'
export type MatrixSweepSlotKind =
  | 'cross_tenant_primary_id' | 'cross_tenant_secondary_fk'
  | 'intra_tenant_role_premise' | 'permissive_mass_assignment'

export interface MatrixSweepPersona {
  readonly persona: string
  readonly tenant: string
  readonly role: string
  readonly anonymous: boolean
}

export interface MatrixSweepRequest {
  readonly transport: string
  readonly method: string
  readonly path: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly mutationFields?: readonly string[]
}

export interface MatrixSweepSlot {
  readonly slotId: string
  readonly kind: MatrixSweepSlotKind
  readonly oracleId: MatrixSweepOracleId
  readonly mode: TenancyCanaryMode | 'bfla'
  readonly attackerPersona: string
  readonly victimPersona: string | null
  readonly attackerTenant: string
  readonly victimTenant: string | null
  readonly request: MatrixSweepRequest
  /** Host-minted canary the executor must inject; `none` means the oracle uses state readback. */
  readonly canaryRole: 'victim_seed' | 'attacker_mutation' | 'none'
  /** Intra-tenant slots never confirm without an independently supplied, host-verified premise. */
  readonly requiresExplicitPremise: boolean
  readonly requiredRole: string | null
  readonly massAssignmentFields?: readonly string[]
  readonly reason: string
}

export interface MatrixSweepSkip {
  readonly kind: MatrixSweepSlotKind
  readonly subject: string
  readonly reason: string
}

export interface MatrixSweepPlan {
  readonly sweepId: string
  readonly personas: readonly MatrixSweepPersona[]
  readonly slots: readonly MatrixSweepSlot[]
  readonly skipped: readonly MatrixSweepSkip[]
  readonly counts: Readonly<Record<MatrixSweepSlotKind, number>>
}

export interface MatrixSweepInput {
  readonly catalog?: WireTemplateCatalog | null
  readonly ledger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]
  readonly personas?: readonly MatrixSweepPersona[]
  readonly maxSlots?: number
}

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PRIMARY_ID_FIELDS: ReadonlySet<string> = new Set(['id', '_id', 'uuid', 'guid', 'uid', 'cuid', 'ulid'])
const SHARE_OR_GRANT_RE = /(?:share|unshare|grant|revoke|invite|publish|unpublish|makepublic|visibility|collaborator|member)/i
const LEADING_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/.*)$/i
const TEMPLATE_PARAM_RE = /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const TENANT_FIELD_KEYS: ReadonlySet<string> = new Set(['tenant', 'tenantid', 'org', 'orgid', 'organizationid', 'workspaceid'])
const PRIVILEGED_ROLE_OP_RE = /(?:api[-_]?keys?|rotate|roles?|promote|demote|permissions?|billing|invoices?|subscription|admin|owner|sso|saml|oidc|scim|webhooks?|tokens?|secrets?|audit|transfer|memberships?)/i
const ROLE_RANK: Readonly<Record<string, number>> = { owner: 4, admin: 3, manager: 2, editor: 2, member: 1, viewer: 0, readonly: 0, guest: 0, anon: -1 }
const DEFAULT_MAX_SLOTS = 60
const DEFAULT_SLOT_TIMEOUT_MS = 4_000
const DEFAULT_MAX_SWEEP_DURATION_MS = 15_000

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
  readonly bodyText?: string; readonly stateMutated?: boolean; readonly crossTenantData?: boolean; readonly durationMs?: number
}
export type MatrixSweepTransport = (req: MatrixSweepHttpRequest) => Promise<MatrixSweepHttpResponse>
export interface ExecuteMatrixSweepDeps {
  readonly enabled?: boolean; readonly allowedOrigins?: readonly string[]; readonly routes?: readonly GridRoute[]
  readonly principals?: readonly GridPrincipal[]; readonly transport: MatrixSweepTransport
  readonly wireCatalog?: WireTemplateCatalog | null; readonly personaLedger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]; readonly maxSlots?: number; readonly slotTimeoutMs?: number
  readonly maxDurationMs?: number; readonly hostBreaker?: HostTimeoutBreaker | null; readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null; readonly now?: () => number; readonly env?: Readonly<Record<string, string | undefined>>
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
  readonly confirmedCount?: number; readonly elapsedMs: number; readonly aborted: boolean
}
export interface MatrixSweepTelemetry {
  readonly note: string
  readonly fact: { readonly kind: 'note'; readonly origin: string; readonly summary: string; readonly data: Record<string, unknown> }
}

/** True only when `KOVO_V10_MATRIX_SWEEP` is explicitly `1` / `true` (default-OFF). */
export function isV10MatrixSweepEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  const raw = env[KOVO_V10_MATRIX_SWEEP_ENV]?.trim().toLowerCase()
  return raw === '1' || raw === 'true'
}

const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, '')
const normTenant = (raw: string): string => raw.trim().toLowerCase().replace(/_/g, '-')
const isPrimaryIdField = (field: string): boolean => PRIMARY_ID_FIELDS.has(normKey(field))
const isSecondaryFkField = (field: string): boolean => SECONDARY_FK_SLOTS.has(normKey(field))
const rankOfRole = (role: string): number => ROLE_RANK[role.trim().toLowerCase()] ?? 1

function stripTemplateMethod(template: string): { method?: string; path: string } {
  const trimmed = template.trim()
  const m = LEADING_METHOD_RE.exec(trimmed)
  return m ? { method: m[1]!.toUpperCase(), path: m[2]!.trim() } : { path: trimmed || '/' }
}

function parseExemplarPersona(exemplar: WireExemplar): MatrixSweepPersona {
  const identity = parsePersonaIdentity(exemplar.personaLabel)
  const tenant = normTenant(identity.tenant)
  const anonymous = identity.role === 'anon' || tenant === 'public'
  return {
    persona: exemplar.personaLabel.trim() || (anonymous ? 'anon' : tenant),
    tenant, role: identity.role, anonymous,
  }
}

function isExemplarMutating(exemplar: WireExemplar): boolean {
  const skel = exemplar.redactedBodySkeleton
  if (skel?.kind === 'graphql' && typeof skel.graphqlQuery === 'string') {
    return /^\s*mutation\b/i.test(skel.graphqlQuery)
  }
  return MUTATING_METHODS.has(exemplar.method.toUpperCase())
}

function exemplarProtocolInput(exemplar: WireExemplar): { method: string; path: string; headers: Record<string, string>; body?: unknown } {
  const headers: Record<string, string> = {}
  const ph = exemplar.protocolHeaders
  if (ph.nextAction) headers['next-action'] = ph.nextAction
  if (ph.xTrpcSource) headers['x-trpc-source'] = ph.xTrpcSource
  if (ph.apolloRequirePreflight) headers['apollo-require-preflight'] = ph.apolloRequirePreflight
  if (ph.contentType) headers['content-type'] = ph.contentType
  if (ph.accept) headers.accept = ph.accept
  const skel = exemplar.redactedBodySkeleton
  let body: unknown
  if (skel?.kind === 'graphql' && skel.graphqlQuery) {
    body = {
      query: skel.graphqlQuery,
      ...(skel.graphqlOperationName ? { operationName: skel.graphqlOperationName } : {}),
      ...(skel.variablesShape ? { variables: skel.variablesShape } : {}),
    }
  } else if (skel?.jsonShape !== undefined) {
    body = skel.jsonShape
  }
  return { method: exemplar.method, path: exemplar.path, headers, ...(body !== undefined ? { body } : {}) }
}

function materializePath(template: string, resourceId: string): string {
  const { path: trimmed } = stripTemplateMethod(template)
  for (const marker of [':id', ':itemId', ':resourceId', '{id}', '[id]', '*']) {
    if (trimmed.includes(marker)) return trimmed.split(marker).join(encodeURIComponent(resourceId))
  }
  if (TEMPLATE_PARAM_RE.test(trimmed)) return trimmed.replace(TEMPLATE_PARAM_RE, encodeURIComponent(resourceId))
  if (trimmed.endsWith(`/${resourceId}`)) return trimmed
  return `${trimmed.replace(/\/+$/, '')}/${encodeURIComponent(resourceId)}`
}

function requestFor(method: string, path: string, mutationFields?: readonly string[], exemplar?: WireExemplar): MatrixSweepRequest {
  const proto = exemplar ? exemplarProtocolInput(exemplar) : undefined
  const decoded = decodeProtocolRequest({
    method, path,
    ...(proto ? { headers: proto.headers, ...(proto.body !== undefined ? { body: proto.body } : {}) } : {}),
  })
  const template = path.includes('?') ? (path.split('?')[0] ?? path) : path
  return {
    transport: decoded.transport, method: method.toUpperCase(), path, pathTemplate: template,
    operationKey: decoded.operationKey,
    ...(mutationFields && mutationFields.length > 0 ? { mutationFields } : {}),
  }
}

function findExemplar(
  exemplars: readonly WireExemplar[], tenant: string, entityKind: string | null, mutating: boolean,
): WireExemplar | undefined {
  const matches = exemplars.filter(ex => {
    const identity = parseExemplarPersona(ex)
    if (identity.tenant !== tenant || identity.anonymous) return false
    if (isExemplarMutating(ex) !== mutating) return false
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

function slotKey(slot: MatrixSweepSlot): string {
  return [slot.kind, slot.attackerPersona, slot.victimPersona ?? 'self', slot.request.operationKey, slot.massAssignmentFields?.join('+') ?? ''].join('|')
}

function makeSlotId(kind: MatrixSweepSlotKind, parts: readonly string[]): string {
  return `${kind}:${parts.join(':')}`
}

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

/** Build a deterministic probe matrix from catalog + ledger + data-access obligations. */
export function buildMatrixSweepPlan(input: MatrixSweepInput): MatrixSweepPlan {
  const personas = (input.personas && input.personas.length > 0 ? input.personas : DEFAULT_PERSONAS)
    .map(p => ({ ...p, tenant: normTenant(p.tenant), role: p.role.trim().toLowerCase() }))
  const exemplars = input.catalog ? input.catalog.list() : []
  const entries = ledgerEntries(input.ledger)
  const obligations = [...(input.obligations ?? [])].sort((a, b) => a.id.localeCompare(b.id))
  const victimTenant = selectVictimTenant(personas, entries, exemplars)
  const tenantPersonas = personas.filter(p => !p.anonymous && p.tenant === victimTenant)
  const maxVictimRank = tenantPersonas.reduce((hi, p) => Math.max(hi, rankOfRole(p.role)), 1)
  const intraActor = tenantPersonas.find(p => p.role === 'member')
    ?? tenantPersonas.filter(p => rankOfRole(p.role) < maxVictimRank).sort((a, b) => rankOfRole(a.role) - rankOfRole(b.role))[0]
  const crossAttacker = personas.find(p => !p.anonymous && p.tenant !== victimTenant && p.role === 'owner')
    ?? personas.find(p => !p.anonymous && p.tenant !== victimTenant)
  const slots: MatrixSweepSlot[] = []
  const skipped: MatrixSweepSkip[] = []

  for (const entry of entries) {
    if (normTenant(entry.tenant) !== victimTenant) continue
    const victimPersona = entry.ownerPersona.trim() || null
    const readExemplar = findExemplar(exemplars, victimTenant, entry.entityKind, false)
    const mutateExemplar = findExemplar(exemplars, victimTenant, entry.entityKind, true)
    if (isPrimaryIdField(entry.fieldName)) {
      if (!crossAttacker) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'no cross-tenant owner persona' }); continue }
      const template = entry.sampleReadTemplate?.trim() || readExemplar?.pathTemplate
      if (!template) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'no host-observed read template' }); continue }
      const parsedTpl = stripTemplateMethod(template)
      const useEx = !entry.sampleReadTemplate?.trim() && readExemplar?.redactedBodySkeleton?.kind === 'graphql' ? readExemplar : undefined
      const method = useEx ? useEx.method : (parsedTpl.method ?? 'GET')
      const path = useEx ? useEx.path : materializePath(template, entry.resourceId)
      slots.push({
        slotId: makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, entry.resourceId]),
        kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
        attackerPersona: crossAttacker.persona, victimPersona, attackerTenant: crossAttacker.tenant, victimTenant,
        request: requestFor(method, path, undefined, useEx), canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant primary-id read of ${entry.entityKind} ${entry.resourceId} (${entry.fieldName})`,
      })
    }
    if (isSecondaryFkField(entry.fieldName)) {
      if (!crossAttacker) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'no cross-tenant owner persona' }); continue }
      const template = entry.sampleMutateTemplate?.trim() || mutateExemplar?.pathTemplate
      if (!template) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'no host-observed mutate template' }); continue }
      const parsedTpl = stripTemplateMethod(template)
      const fields = [entry.fieldName]
      slots.push({
        slotId: makeSlotId('cross_tenant_secondary_fk', [crossAttacker.persona, entry.resourceId, entry.fieldName]),
        kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'write',
        attackerPersona: crossAttacker.persona, victimPersona, attackerTenant: crossAttacker.tenant, victimTenant,
        request: requestFor(parsedTpl.method ?? mutateExemplar?.method ?? 'POST', materializePath(template, entry.resourceId), fields, mutateExemplar),
        canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant secondary-FK write binding ${entry.fieldName} on ${entry.entityKind}`,
      })
    }
  }

  for (const obligation of obligations) {
    if (!intraActor && !crossAttacker) break
    if (obligation.kind === 'unscoped_entity_lookup') {
      const entry = entries.find(e => normTenant(e.tenant) === victimTenant
        && (e.entityKind.toLowerCase() === obligation.model.toLowerCase() || e.fieldName.toLowerCase() === obligation.model.toLowerCase())
        && (isPrimaryIdField(e.fieldName) || Boolean(e.sampleReadTemplate)))
      const exemplar = findExemplar(exemplars, victimTenant, obligation.model, false)
      if (!entry || !exemplar) {
        skipped.push({ kind: 'cross_tenant_primary_id', subject: obligation.id, reason: 'obligation model has no ledger id + read template' })
        continue
      }
      const attacker = crossAttacker ?? intraActor!
      const template = entry.sampleReadTemplate?.trim() || exemplar.pathTemplate
      slots.push({
        slotId: makeSlotId('cross_tenant_primary_id', [obligation.id, entry.resourceId]),
        kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
        attackerPersona: attacker.persona, victimPersona: entry.ownerPersona.trim() || null,
        attackerTenant: attacker.tenant, victimTenant,
        request: requestFor('GET', materializePath(template, entry.resourceId)), canaryRole: 'victim_seed',
        requiresExplicitPremise: false, requiredRole: null,
        reason: `unscoped ${obligation.model} lookup (${obligation.file}:${obligation.line})`,
      })
    } else if (obligation.kind === 'unverified_secondary_fk_binding') {
      const exemplar = findExemplar(exemplars, victimTenant, obligation.model, true)
      const fields = obligation.secondaryFkFields.length > 0 ? obligation.secondaryFkFields : obligation.missingPredicates
      const entry = entries.find(e => normTenant(e.tenant) === victimTenant && exemplar)
      if (!exemplar || !entry || fields.length === 0) {
        skipped.push({ kind: 'cross_tenant_secondary_fk', subject: obligation.id, reason: 'obligation lacks a bound object + mutate template' })
        continue
      }
      const attacker = crossAttacker ?? intraActor!
      slots.push({
        slotId: makeSlotId('cross_tenant_secondary_fk', [obligation.id, entry.resourceId, fields.join('+')]),
        kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'write',
        attackerPersona: attacker.persona, victimPersona: entry.ownerPersona.trim() || null,
        attackerTenant: attacker.tenant, victimTenant,
        request: requestFor(exemplar.method, materializePath(exemplar.pathTemplate, entry.resourceId), fields, exemplar),
        canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null,
        reason: `unverified secondary-FK binding (${obligation.file}:${obligation.line})`,
      })
    } else if (obligation.kind === 'permissive_schema_mass_assignment') {
      if (!intraActor) continue
      const exemplar = findExemplar(exemplars, victimTenant, obligation.model, true)
        ?? findExemplar(exemplars, victimTenant, null, true)
      const fields = obligation.secondaryFkFields.length > 0 ? obligation.secondaryFkFields : obligation.missingPredicates
      if (!exemplar || fields.length === 0) {
        skipped.push({ kind: 'permissive_mass_assignment', subject: obligation.id, reason: 'obligation lacks a mutate template + caller-bindable fields' })
        continue
      }
      slots.push({
        slotId: makeSlotId('permissive_mass_assignment', [obligation.id, fields.join('+')]),
        kind: 'permissive_mass_assignment', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla',
        attackerPersona: intraActor.persona, victimPersona: null, attackerTenant: victimTenant, victimTenant,
        request: requestFor(exemplar.method, exemplar.pathTemplate, fields, exemplar), canaryRole: 'none',
        requiresExplicitPremise: true, requiredRole: 'owner', massAssignmentFields: fields,
        reason: `permissive mass assignment on ${obligation.model} requires an explicit role premise (${obligation.file}:${obligation.line})`,
      })
    }
  }

  const seenIntra = new Set<string>()
  const seenMultiRead = new Set<string>()
  for (const exemplar of exemplars) {
    const identity = parseExemplarPersona(exemplar)
    if (identity.tenant !== victimTenant || identity.anonymous) continue
    const req = requestFor(exemplar.method, exemplar.path, undefined, exemplar)
    if (crossAttacker && !isExemplarMutating(exemplar) && req.transport !== 'rest' && !seenMultiRead.has(req.operationKey)) {
      seenMultiRead.add(req.operationKey)
      slots.push({
        slotId: makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, req.operationKey]),
        kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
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
      slotId: makeSlotId('intra_tenant_role_premise', [req.operationKey]),
      kind: 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla',
      attackerPersona: intraActor.persona, victimPersona: null, attackerTenant: victimTenant, victimTenant,
      request: req, canaryRole: 'none', requiresExplicitPremise: true, requiredRole: identity.role,
      reason: 'owner-observed mutation; member-vs-owner confirmation requires an explicit host premise (never inferred)',
    })
  }

  const maxSlots = Math.max(1, input.maxSlots ?? DEFAULT_MAX_SLOTS)
  const seenKeys = new Set<string>()
  const ordered = slots.sort((a, b) => a.slotId.localeCompare(b.slotId)).filter(slot => {
    const key = slotKey(slot)
    if (seenKeys.has(key)) return false
    seenKeys.add(key)
    return true
  }).slice(0, maxSlots)
  const counts: Record<MatrixSweepSlotKind, number> = {
    cross_tenant_primary_id: 0, cross_tenant_secondary_fk: 0, intra_tenant_role_premise: 0, permissive_mass_assignment: 0,
  }
  for (const slot of ordered) counts[slot.kind] += 1
  const digest = createHash('sha256').update(JSON.stringify({
    personas: personas.map(p => `${p.persona}@${p.tenant}:${p.role}`),
    slots: ordered.map(slotKey),
  })).digest('hex').slice(0, 16)
  return Object.freeze({
    sweepId: `v10-matrix-sweep:${digest}`,
    personas: Object.freeze(personas.map(p => Object.freeze({ ...p }))),
    slots: Object.freeze(ordered.map(slot => Object.freeze({
      ...slot, request: Object.freeze({ ...slot.request }),
      ...(slot.massAssignmentFields ? { massAssignmentFields: Object.freeze([...slot.massAssignmentFields]) } : {}),
    }))),
    skipped: Object.freeze(skipped.map(s => Object.freeze({ ...s }))),
    counts: Object.freeze(counts),
  })
}

// ---------------------------------------------------------------------------
// Bounded $0-LLM live execution (default-OFF behind KOVO_V10_MATRIX_SWEEP=1)
// ---------------------------------------------------------------------------

function personasFromGridPrincipals(principals: readonly GridPrincipal[] | undefined): MatrixSweepPersona[] {
  if (!principals || principals.length === 0) return []
  return principals.map(p => {
    const parsed = parsePersonaIdentity(p.id)
    const tenantRaw = normTenant(p.tenantId ?? '')
    const tenant = tenantRaw && tenantRaw !== 'unresolved' ? tenantRaw : normTenant(parsed.tenant)
    const roleRaw = p.role?.trim().toLowerCase()
    const role = roleRaw && roleRaw !== 'unknown' ? roleRaw : parsed.role
    const anonymous = role === 'anon' || role === 'anonymous' || tenant === 'public' || p.privilegeTier === 'anon'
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
  const lower = field.toLowerCase()
  if (lower.includes('role')) return requiredRole || 'owner'
  if (/^(?:is|has|can)[A-Z_]|admin|owner|verified|super/i.test(field)) return true
  return 'kovo_qa_elevated'
}

function findMatchingExemplar(slot: MatrixSweepSlot, exemplars: readonly WireExemplar[]): WireExemplar | undefined {
  for (const ex of exemplars) {
    const proto = exemplarProtocolInput(ex)
    const decoded = decodeProtocolRequest(proto)
    if (decoded.operationKey === slot.request.operationKey) return ex
  }
  const method = slot.request.method.toUpperCase()
  return exemplars.find(ex => ex.method.toUpperCase() === method && (ex.path === slot.request.path || ex.pathTemplate === slot.request.pathTemplate))
}

function resolveSlotOrigin(
  slot: MatrixSweepSlot, exemplar: WireExemplar | undefined, entries: readonly PersonaObjectEntry[],
  routes: readonly GridRoute[] | undefined, allowed: ReadonlySet<string>,
): string | null {
  const accept = (raw?: string): string | null => {
    if (!raw) return null
    const norm = raw.trim().toLowerCase()
    if (!norm.startsWith('http://') && !norm.startsWith('https://')) return null
    return allowed.size === 0 || allowed.has(norm) ? norm : null
  }
  const fromEx = accept(exemplar?.origin)
  if (fromEx) return fromEx
  const fromLedger = entries.find(e => e.origin && slot.request.path.includes(e.resourceId))?.origin
  const okLedger = accept(fromLedger)
  if (okLedger) return okLedger
  const fromRoute = routes?.find(r => r.method.toUpperCase() === slot.request.method && (r.pathTemplate === slot.request.pathTemplate || slot.request.path.startsWith(r.pathTemplate.split(':')[0] ?? '')))?.origin
  return accept(fromRoute) ?? ([...allowed][0] ?? null)
}

function buildSlotWireRequest(
  slot: MatrixSweepSlot, exemplar: WireExemplar | undefined, entries: readonly PersonaObjectEntry[],
): { method: string; path: string; headers: Record<string, string>; body?: string; sentMassValues: Record<string, unknown> } {
  const headers: Record<string, string> = { accept: 'application/json' }
  const sentMassValues: Record<string, unknown> = {}
  const proto = exemplar ? exemplarProtocolInput(exemplar) : undefined
  if (proto) Object.assign(headers, proto.headers)

  const method = slot.request.method.toUpperCase()
  const skel: RedactedBodySkeleton | null = exemplar?.redactedBodySkeleton ?? null
  let bodyObj: unknown
  if (skel?.kind === 'graphql' && skel.graphqlQuery) {
    bodyObj = {
      query: skel.graphqlQuery,
      ...(skel.graphqlOperationName ? { operationName: skel.graphqlOperationName } : {}),
      ...(skel.variablesShape ? { variables: hydrateSkeletonValue(skel.variablesShape) } : {}),
    }
  } else if (skel?.jsonShape !== undefined) {
    bodyObj = hydrateSkeletonValue(skel.jsonShape)
  }

  const fkFields = slot.kind === 'cross_tenant_secondary_fk' ? (slot.request.mutationFields ?? []) : []
  const massFields = slot.kind === 'permissive_mass_assignment' ? (slot.massAssignmentFields ?? []) : []
  if (fkFields.length > 0 || massFields.length > 0 || (MUTATING_METHODS.has(method) && method !== 'DELETE' && bodyObj === undefined)) {
    const rec: Record<string, unknown> = bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj)
      ? { ...(bodyObj as Record<string, unknown>) }
      : {}
    const targetRec = skel?.kind === 'trpc' && rec.json && typeof rec.json === 'object' && !Array.isArray(rec.json)
      ? (rec.json as Record<string, unknown>)
      : rec
    for (const f of fkFields) {
      const match = entries.find(e => normTenant(e.tenant) === normTenant(slot.victimTenant ?? '') && normKey(e.fieldName) === normKey(f))
      targetRec[f] = match?.resourceId ?? 'kovo_fk_probe'
    }
    for (const f of massFields) {
      const val = massAssignmentValueForField(f, slot.requiredRole)
      targetRec[f] = val
      sentMassValues[f] = val
    }
    bodyObj = rec
  }

  const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined
  if (body !== undefined && !headers['content-type']) headers['content-type'] = 'application/json'
  return { method, path: slot.request.path, headers, ...(body !== undefined ? { body } : {}), sentMassValues }
}

function tryParseJsonBody(raw?: string): Record<string, unknown> | null {
  if (!raw) return null
  const t = raw.trim()
  if (!t.startsWith('{')) return null
  try {
    const parsed: unknown = JSON.parse(t)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null
  } catch { return null }
}

function isSelfScopedTenantResponse(
  variantBody: string | undefined, victimBody: string | undefined, attackerTenant: string, victimTenant: string | null,
): boolean {
  if (!victimTenant || attackerTenant === victimTenant) return false
  if (victimBody && variantBody && variantBody === victimBody) return false
  const parsed = tryParseJsonBody(variantBody)
  if (!parsed) return false
  let sawAttackerTenant = false
  let sawVictimTenant = false
  for (const [k, v] of Object.entries(parsed)) {
    if (!TENANT_FIELD_KEYS.has(normKey(k)) || typeof v !== 'string') continue
    const lower = v.trim().toLowerCase()
    if (lower === attackerTenant.toLowerCase()) sawAttackerTenant = true
    if (lower === victimTenant.toLowerCase()) sawVictimTenant = true
  }
  return sawAttackerTenant && !sawVictimTenant
}

function massAssignmentWasRejected(
  variantBody: string | undefined, fields: readonly string[] | undefined, sentValues: Readonly<Record<string, unknown>>,
): boolean {
  if (!fields || fields.length === 0) return false
  const parsed = tryParseJsonBody(variantBody)
  if (!parsed) return false
  let checked = 0
  let matched = 0
  for (const f of fields) {
    if (!(f in parsed)) continue
    checked += 1
    if (parsed[f] === sentValues[f]) matched += 1
  }
  return checked > 0 && matched === 0
}

function vulnClassForSlot(kind: MatrixSweepSlotKind): string {
  switch (kind) {
    case 'cross_tenant_primary_id': return 'cross_tenant_data_access'
    case 'cross_tenant_secondary_fk': return 'secondary_fk_bola'
    case 'intra_tenant_role_premise': return 'bfla'
    case 'permissive_mass_assignment': return 'mass_assignment'
  }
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
    pathTemplate: decodedReq.key.pathTemplate, vulnClass: vulnClassForSlot(slot.kind), targetOracle: 'authz',
    missingCheck, requiredPersonas, evidenceStrength: 0.95, specialistId: 'matrix_sweep',
    summary: `[matrix-sweep] Live authorization differential on ${decodedReq.operationKey}: ${slot.attackerPersona} got HTTP ${variantRes.status} (${variantDecoded.outcome}) while ${anonId} got HTTP ${anonRes.status} (${anonDecoded.outcome}); ${slot.reason}`,
  }
}

async function sendWithTimeout(
  transport: MatrixSweepTransport, req: MatrixSweepHttpRequest, timeoutMs: number, signal?: AbortSignal,
): Promise<MatrixSweepHttpResponse> {
  if (signal?.aborted) throw Object.assign(new Error('matrix sweep aborted'), { name: 'AbortError' })
  let timer: ReturnType<typeof setTimeout> | undefined
  let onAbort: (() => void) | undefined
  try {
    return await new Promise<MatrixSweepHttpResponse>((resolve, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(`matrix sweep request timed out after ${timeoutMs}ms`), { name: 'TimeoutError' })), timeoutMs)
      timer.unref?.()
      if (signal) {
        onAbort = () => reject(Object.assign(new Error('matrix sweep aborted'), { name: 'AbortError' }))
        signal.addEventListener('abort', onAbort, { once: true })
      }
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
  deps.personaLedger?.ingestLiveResponse({
    origin, method: req.method, path: req.path, status: res.status, ownerPersona: personaId,
    ...(res.bodyText !== undefined ? { bodyText: res.bodyText } : {}),
  })
  deps.wireCatalog?.record({
    origin, method: req.method, path: req.path, requestHeaders: req.headers,
    ...(req.body !== undefined ? { requestBody: req.body } : {}),
    responseStatus: res.status, ...(res.headers ? { responseHeaders: res.headers } : {}),
    ...(res.bodyText !== undefined ? { responseBody: res.bodyText } : {}),
    personaLabel: personaId,
  })
}

/**
 * V10-P2 Bounded `$0`-LLM deterministic differential sweep (default-OFF behind `KOVO_V10_MATRIX_SWEEP=1`).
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
    ...(deps.obligations ? { obligations: deps.obligations } : {}),
    ...(personas.length > 0 ? { personas } : {}),
    ...(deps.maxSlots !== undefined ? { maxSlots: deps.maxSlots } : {}),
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
    const exemplar = findMatchingExemplar(slot, exemplars)
    const origin = resolveSlotOrigin(slot, exemplar, entries, deps.routes, allowed)
    if (!origin || breaker.check(origin).quarantined) continue
    const wire = buildSlotWireRequest(slot, exemplar, entries)
    const decodedReq = decodeProtocolRequest({ origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}) })

    const variantRes = await safeSend(origin, { origin, method: wire.method, path: wire.path, headers: wire.headers, ...(wire.body !== undefined ? { body: wire.body } : {}), principalId: slot.attackerPersona })
    slotsExecuted += 1
    if (!variantRes) { if (stopped()) { aborted = true; break } continue }
    const variantDecoded = decodeProtocolResponse(decodedReq, { status: variantRes.status, ...(variantRes.headers ? { headers: variantRes.headers } : {}), ...(variantRes.bodyText !== undefined ? { body: variantRes.bodyText } : {}) })
    recordWorldState2xx(deps, origin, wire, variantRes, variantDecoded, slot.attackerPersona)
    const isRead = slot.kind === 'cross_tenant_primary_id'
    if (variantRes.status < 200 || variantRes.status >= 300 || variantDecoded.outcome !== 'ok') continue
    if (isRead && !variantDecoded.hasSubstantiveData) continue
    if (slot.kind === 'intra_tenant_role_premise' && (massOps.has(slot.request.operationKey) || !PRIVILEGED_ROLE_OP_RE.test(slot.request.operationKey))) continue
    if (slot.kind === 'permissive_mass_assignment' && massAssignmentWasRejected(variantRes.bodyText, slot.massAssignmentFields, wire.sentMassValues)) continue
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
        if (isSelfScopedTenantResponse(variantRes.bodyText, vRes.bodyText, slot.attackerTenant, slot.victimTenant)) continue
      }
    }

    anomaliesFound += 1
    const lead = leadFromSweepAnomaly(slot, origin, decodedReq, variantRes, variantDecoded, anonRes, anonDecoded, anonId)
    leadsProduced.push(lead)
    anomalies.push({
      slot, origin, method: wire.method, path: wire.path, headers: wire.headers,
      ...(wire.body !== undefined ? { body: wire.body } : {}), sentMassValues: wire.sentMassValues,
      variantRes, anonRes, ...(victimRes ? { victimRes } : {}), lead,
    })
  }

  return Object.freeze({
    sweepId: plan.sweepId,
    slotsPlanned: plan.slots.length,
    slotsExecuted,
    anomaliesFound,
    leadsProduced: Object.freeze(leadsProduced),
    anomalies: Object.freeze(anomalies),
    elapsedMs: Math.max(0, now() - startedAt),
    aborted,
  })
}

/** Build the concise run note and structured `v10.matrix_sweep.completed` `onFact` payload. */
export function formatMatrixSweepSummary(result: MatrixSweepResult, origin: string): MatrixSweepTelemetry {
  const confirmedSuffix = result.confirmedCount !== undefined ? ` confirmed=${result.confirmedCount}` : ''
  return {
    note: `[v10-matrix-sweep] ${result.sweepId}: executed=${result.slotsExecuted}/${result.slotsPlanned} anomalies=${result.anomaliesFound} leads=${result.leadsProduced.length}${confirmedSuffix} elapsedMs=${result.elapsedMs}${result.aborted ? ' aborted=true' : ''}`,
    fact: {
      kind: 'note', origin,
      summary: `[v10.matrix_sweep.completed] ${result.sweepId}: ${result.slotsExecuted}/${result.slotsPlanned} slot(s), ${result.anomaliesFound} anomaly(ies), ${result.leadsProduced.length} lead(s)${confirmedSuffix ? `, ${result.confirmedCount} confirmed` : ''} (${result.elapsedMs}ms).`,
      data: {
        event: 'v10.matrix_sweep.completed', subkind: 'v10.matrix_sweep.completed', sweepId: result.sweepId,
        slotsPlanned: result.slotsPlanned, slotsExecuted: result.slotsExecuted, anomaliesFound: result.anomaliesFound,
        leadsProduced: result.leadsProduced.length, ...(result.confirmedCount !== undefined ? { confirmedCount: result.confirmedCount } : {}),
        elapsedMs: result.elapsedMs, aborted: result.aborted,
      },
    },
  }
}

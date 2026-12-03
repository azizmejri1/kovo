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
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import type { TenancyCanaryMode } from '../kernel/oracles/tenancy-canary.ts'
import { parsePersonaIdentity, SECONDARY_FK_SLOTS, type PersonaObjectEntry, type PersonaObjectLedger } from './persona-object-ledger.ts'
import type { WireExemplar, WireTemplateCatalog } from './wire-template-catalog.ts'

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
const DEFAULT_MAX_SLOTS = 60

const DEFAULT_PERSONAS: readonly MatrixSweepPersona[] = Object.freeze([
  Object.freeze({ persona: 'org-a:owner', tenant: 'org-a', role: 'owner', anonymous: false }),
  Object.freeze({ persona: 'org-a:member', tenant: 'org-a', role: 'member', anonymous: false }),
  Object.freeze({ persona: 'org-b:owner', tenant: 'org-b', role: 'owner', anonymous: false }),
  Object.freeze({ persona: 'anon', tenant: 'public', role: 'anon', anonymous: true }),
])

/** Engine facts are host-side records; this is the subset of deps the note builder reads (nothing else is touched). */
export interface MatrixSweepNoteDeps {
  /** Explicit opt-in (`isV10MatrixSweepEnabled()`); `false` emits no note and no fact, keeping the run byte-identical. */
  readonly enabled: boolean
  /** Approved origin the evidence-bus fact is attributed to. */
  readonly origin: string
  readonly wireCatalog?: WireTemplateCatalog | null
  readonly personaLedger?: PersonaObjectLedger | null
  readonly dataAccessObligations?: readonly DataAccessObligation[]
}

/** Run note plus evidence-bus fact payload for a planned matrix sweep. */
export interface MatrixSweepPlanNote {
  readonly note: string
  readonly fact: {
    readonly kind: 'note'
    readonly origin: string
    readonly summary: string
    readonly data: { readonly sweepId: string; readonly slots: number; readonly skipped: number }
  }
}

/** True only when `KOVO_V10_MATRIX_SWEEP` is explicitly `1` / `true` (default-OFF). */
export function isV10MatrixSweepEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  const raw = env[KOVO_V10_MATRIX_SWEEP_ENV]?.trim().toLowerCase()
  return raw === '1' || raw === 'true'
}

const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, '')
const isPrimaryIdField = (field: string): boolean => PRIMARY_ID_FIELDS.has(normKey(field))
const isSecondaryFkField = (field: string): boolean => SECONDARY_FK_SLOTS.has(normKey(field))

function parseExemplarPersona(exemplar: WireExemplar): MatrixSweepPersona {
  const identity = parsePersonaIdentity(exemplar.personaLabel)
  const anonymous = identity.role === 'anon' || identity.tenant === 'public'
  return {
    persona: exemplar.personaLabel.trim() || (anonymous ? 'anon' : identity.tenant),
    tenant: identity.tenant, role: identity.role, anonymous,
  }
}

function materializePath(template: string, resourceId: string): string {
  const trimmed = template.trim() || '/'
  for (const marker of [':id', ':itemId', ':resourceId', '{id}', '[id]', '*']) {
    if (trimmed.includes(marker)) return trimmed.split(marker).join(encodeURIComponent(resourceId))
  }
  if (trimmed.endsWith(`/${resourceId}`)) return trimmed
  return `${trimmed.replace(/\/+$/, '')}/${encodeURIComponent(resourceId)}`
}

function requestFor(method: string, path: string, mutationFields?: readonly string[]): MatrixSweepRequest {
  const decoded = decodeProtocolRequest({ method, path })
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
    if (MUTATING_METHODS.has(ex.method.toUpperCase()) !== mutating) return false
    if (!entityKind) return true
    const kind = entityKind.toLowerCase()
    return ex.pathTemplate.toLowerCase().includes(kind) || ex.extractedEntityIds.some(id => id.entityKind.toLowerCase() === kind)
  })
  matches.sort((a, b) => a.pathTemplate.localeCompare(b.pathTemplate) || a.method.localeCompare(b.method))
  return matches[0]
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
    .map(p => ({ ...p, tenant: p.tenant.trim().toLowerCase(), role: p.role.trim().toLowerCase() }))
  const exemplars = input.catalog ? input.catalog.list() : []
  const entries = ledgerEntries(input.ledger)
  const obligations = [...(input.obligations ?? [])].sort((a, b) => a.id.localeCompare(b.id))
  const victimTenant = 'org-a'
  const intraActor = personas.find(p => !p.anonymous && p.tenant === victimTenant && p.role === 'member')
  const crossAttacker = personas.find(p => !p.anonymous && p.tenant !== victimTenant && p.role === 'owner')
  const slots: MatrixSweepSlot[] = []
  const skipped: MatrixSweepSkip[] = []

  for (const entry of entries) {
    if (entry.tenant.trim().toLowerCase() !== victimTenant) continue
    const victimPersona = entry.ownerPersona.trim() || null
    const readExemplar = findExemplar(exemplars, victimTenant, entry.entityKind, false)
    const mutateExemplar = findExemplar(exemplars, victimTenant, entry.entityKind, true)
    if (isPrimaryIdField(entry.fieldName)) {
      if (!crossAttacker) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'no cross-tenant owner persona' }); continue }
      const template = entry.sampleReadTemplate?.trim() || readExemplar?.pathTemplate
      if (!template) { skipped.push({ kind: 'cross_tenant_primary_id', subject: entry.resourceId, reason: 'no host-observed read template' }); continue }
      const path = materializePath(template, entry.resourceId)
      slots.push({
        slotId: makeSlotId('cross_tenant_primary_id', [crossAttacker.persona, entry.resourceId]),
        kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read',
        attackerPersona: crossAttacker.persona, victimPersona, attackerTenant: crossAttacker.tenant, victimTenant,
        request: requestFor('GET', path), canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant primary-id read of ${entry.entityKind} ${entry.resourceId} (${entry.fieldName})`,
      })
    }
    if (isSecondaryFkField(entry.fieldName)) {
      if (!crossAttacker) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'no cross-tenant owner persona' }); continue }
      const template = entry.sampleMutateTemplate?.trim() || mutateExemplar?.pathTemplate
      if (!template) { skipped.push({ kind: 'cross_tenant_secondary_fk', subject: entry.resourceId, reason: 'no host-observed mutate template' }); continue }
      const fields = [entry.fieldName]
      slots.push({
        slotId: makeSlotId('cross_tenant_secondary_fk', [crossAttacker.persona, entry.resourceId, entry.fieldName]),
        kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'write',
        attackerPersona: crossAttacker.persona, victimPersona, attackerTenant: crossAttacker.tenant, victimTenant,
        request: requestFor(mutateExemplar?.method ?? 'POST', materializePath(template, entry.resourceId), fields),
        canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant secondary-FK write binding ${entry.fieldName} on ${entry.entityKind}`,
      })
    }
  }

  for (const obligation of obligations) {
    if (!intraActor) break
    if (obligation.kind === 'unscoped_entity_lookup') {
      const entry = entries.find(e => e.tenant.trim().toLowerCase() === victimTenant
        && (e.entityKind.toLowerCase() === obligation.model.toLowerCase() || e.fieldName.toLowerCase() === obligation.model.toLowerCase())
        && (isPrimaryIdField(e.fieldName) || Boolean(e.sampleReadTemplate)))
      const exemplar = findExemplar(exemplars, victimTenant, obligation.model, false)
      if (!entry || !exemplar) {
        skipped.push({ kind: 'cross_tenant_primary_id', subject: obligation.id, reason: 'obligation model has no ledger id + read template' })
        continue
      }
      const attacker = crossAttacker ?? intraActor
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
      const entry = entries.find(e => e.tenant.trim().toLowerCase() === victimTenant && exemplar)
      if (!exemplar || !entry || fields.length === 0) {
        skipped.push({ kind: 'cross_tenant_secondary_fk', subject: obligation.id, reason: 'obligation lacks a bound object + mutate template' })
        continue
      }
      const attacker = crossAttacker ?? intraActor
      slots.push({
        slotId: makeSlotId('cross_tenant_secondary_fk', [obligation.id, entry.resourceId, fields.join('+')]),
        kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'write',
        attackerPersona: attacker.persona, victimPersona: entry.ownerPersona.trim() || null,
        attackerTenant: attacker.tenant, victimTenant,
        request: requestFor(exemplar.method, materializePath(exemplar.pathTemplate, entry.resourceId), fields),
        canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null,
        reason: `unverified secondary-FK binding (${obligation.file}:${obligation.line})`,
      })
    } else if (obligation.kind === 'permissive_schema_mass_assignment') {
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
        request: requestFor(exemplar.method, exemplar.pathTemplate, fields), canaryRole: 'none',
        requiresExplicitPremise: true, requiredRole: 'owner', massAssignmentFields: fields,
        reason: `permissive mass assignment on ${obligation.model} requires an explicit role premise (${obligation.file}:${obligation.line})`,
      })
    }
  }

  const seenIntra = new Set<string>()
  for (const exemplar of exemplars) {
    if (!intraActor) break
    const identity = parseExemplarPersona(exemplar)
    if (identity.tenant !== victimTenant || identity.anonymous || identity.role !== 'owner') continue
    if (!MUTATING_METHODS.has(exemplar.method.toUpperCase()) || SHARE_OR_GRANT_RE.test(exemplar.path)) continue
    const decoded = decodeProtocolRequest({ method: exemplar.method, path: exemplar.path })
    if (seenIntra.has(decoded.operationKey)) continue
    seenIntra.add(decoded.operationKey)
    slots.push({
      slotId: makeSlotId('intra_tenant_role_premise', [decoded.operationKey]),
      kind: 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla',
      attackerPersona: intraActor.persona, victimPersona: null, attackerTenant: victimTenant, victimTenant,
      request: requestFor(exemplar.method, exemplar.path), canaryRole: 'none',
      requiresExplicitPremise: true, requiredRole: 'owner',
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

/**
 * V10-P2: default-OFF; plan-only, deterministic, zero probes. Never flips an engine stage on its own.
 * Returns `null` when the sweep is disabled so the caller emits nothing; pure (no I/O, clock, RNG or model calls).
 */
export function buildMatrixSweepPlanNote(deps: MatrixSweepNoteDeps): MatrixSweepPlanNote | null {
  if (!deps.enabled) return null
  const plan = buildMatrixSweepPlan({
    catalog: deps.wireCatalog ?? null, ledger: deps.personaLedger ?? null,
    ...(deps.dataAccessObligations ? { obligations: deps.dataAccessObligations } : {}),
  })
  const c = plan.counts
  return {
    note: `[v10-matrix-sweep] ${plan.sweepId}: ${plan.slots.length} slot(s) primary=${c.cross_tenant_primary_id} secondary=${c.cross_tenant_secondary_fk} intra=${c.intra_tenant_role_premise} mass=${c.permissive_mass_assignment}`,
    fact: {
      kind: 'note', origin: deps.origin,
      summary: `V10 matrix sweep planned ${plan.slots.length} deterministic slot(s).`,
      data: { sweepId: plan.sweepId, slots: plan.slots.length, skipped: plan.skipped.length },
    },
  }
}

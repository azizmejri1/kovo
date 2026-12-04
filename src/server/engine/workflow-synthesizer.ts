/**
 * V10 Phase 3b — Stateful Multi-Actor Workflow Synthesizer (`WorkflowSynthesizer`).
 *
 * Pure, deterministic, protocol-agnostic planner (zero I/O, zero `Date.now()`) turning observed
 * `WireTemplateCatalog` templates and `PersonaObjectLedger` records into structured multi-step,
 * multi-actor access-control verification workflows across REST, GraphQL, tRPC, and Next-Action:
 *   1. Cross-tenant secondary-FK / association attach chains
 *   2. Intra-tenant owner-vs-member role-restriction chains (strictly gated on explicit premises)
 *   3. Lifecycle state-transition / revocation-enforcement replay chains
 */
import type { ExecutableLeadInput, LeadOracleKind } from './lead-market.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import {
  parsePersonaIdentity, PersonaObjectLedger, SECONDARY_FK_SLOTS, type PersonaHint, type PersonaObjectEntry,
} from './persona-object-ledger.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import { WireTemplateCatalog, type WireExemplar, type WireProtocolHeaders } from './wire-template-catalog.ts'

export const DEFAULT_MAX_WORKFLOW_PLANS = 40
export type WorkflowArchetype = 'cross_tenant_secondary_fk' | 'intra_tenant_role_escalation' | 'lifecycle_revocation_replay'
export type WorkflowTransport = 'rest' | 'graphql' | 'trpc' | 'next-action'
export type WorkflowStepKind = 'setup' | 'transition' | 'probe' | 'verify_readback' | 'verify_revocation'
export interface WorkflowSecondaryFkSlot {
  readonly slotPath: string; readonly fieldName: string; readonly entityKind: string; readonly isNestedConnect: boolean
}
export interface WorkflowStep {
  readonly index: number; readonly kind: WorkflowStepKind
  readonly actorPersona: string; readonly actorTenant: string; readonly actorRole: string
  readonly transport: WorkflowTransport; readonly operationKey: string; readonly method: string; readonly pathTemplate: string
  readonly protocolHeaders?: WireProtocolHeaders
  readonly targetResourceId?: string; readonly targetEntityKind?: string; readonly targetSlotPath?: string; readonly canaryMarker?: string
  readonly description: string
}
export interface WorkflowPlan {
  readonly planId: string; readonly archetype: WorkflowArchetype; readonly transport: WorkflowTransport
  readonly origin: string; readonly operationKey: string; readonly method: string; readonly pathTemplate: string
  readonly entityKind: string; readonly vulnClass: string; readonly targetOracle: LeadOracleKind
  readonly actorPersona: string; readonly victimPersona: string; readonly requiredPersonas: readonly string[]
  readonly targetResourceId?: string; readonly targetSlotPath?: string; readonly canaryMarker?: string; readonly premiseRef?: string
  readonly expectedValue: number; readonly expectedCostUsd: number; readonly evidenceStrength: number; readonly priorityScore: number
  readonly steps: readonly WorkflowStep[]; readonly rationale: string
}
/** Explicit role-restriction premise required before synthesizing intra-tenant role chains. */
export interface RoleRestrictionPremise {
  readonly operationKey?: string; readonly pathTemplate?: string; readonly operationName?: string; readonly method?: string
  readonly allowedRoles: readonly string[]; readonly deniedRoles?: readonly string[]
  readonly entityKind?: string; readonly sourceRef?: string; readonly reason?: string
}
export interface WorkflowSynthesisInput {
  readonly catalog: WireTemplateCatalog | readonly WireExemplar[]
  readonly ledger: PersonaObjectLedger | readonly PersonaObjectEntry[]
  readonly principals?: readonly (GridPrincipal | PersonaHint)[]
  readonly roleRestrictionPremises?: readonly RoleRestrictionPremise[]
  readonly allowedOrigins?: readonly string[]; readonly maxPlans?: number
}

interface PersonaRecord { readonly id: string; readonly tenant: string; readonly role: string }
interface EndpointRef {
  readonly transport: WorkflowTransport; readonly operationKey: string
  readonly method: string; readonly pathTemplate: string; readonly headers?: WireProtocolHeaders
}
interface TemplateDescriptor extends EndpointRef {
  readonly exemplar: WireExemplar; readonly operationName: string
  readonly isRead: boolean; readonly isMutation: boolean; readonly isCreateGrant: boolean; readonly isRevokeDelete: boolean
  readonly entityKinds: readonly string[]; readonly primaryEntityKind: string; readonly secondaryFkSlots: readonly WorkflowSecondaryFkSlot[]
}
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const GENERIC_SEGMENTS: ReadonlySet<string> = new Set([
  'api', 'v1', 'v2', 'v3', 'v4', 'rest', 'graphql', 'trpc', 'rpc', 'actions', 'internal', 'public',
  'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'id',
])
const WRAPPER_KEYS: ReadonlySet<string> = new Set(['data', 'input', 'variables', 'payload', 'body', 'json', 'meta', 'params', 'args', 'where', 'set', 'values'])
const NON_ENTITY_ID_KEYS: ReadonlySet<string> = new Set([
  'requestid', 'traceid', 'correlationid', 'spanid', 'sessionid', 'tokenid', 'nonceid', 'csrfid', 'xsrfid',
])
const ROLE_RANK: Readonly<Record<string, number>> = { owner: 4, admin: 3, manager: 2, editor: 2, member: 1, viewer: 0, readonly: 0, guest: 0, anon: -1 }
const SECRET_KEY_RE = /(?:password|passwd|secret|token|apikey|api_key|cookie|authorization|bearer|jwt|csrf|xsrf)/i
const FK_FIELD_RE = /^(?:[a-z][a-zA-Z0-9]{1,36}Id|[a-z][a-z0-9_]{1,36}_id)$/
const GQL_OP_RE = /\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)/i
const CREATE_GRANT_RE = /(?:^|[^a-z])(create|new|add|grant|issue|publish|share|invite|mint|generate|enable|register)(?:[^a-z]|$)/i
const REVOKE_DELETE_RE = /(?:^|[^a-z])(revoke|delete|remove|archive|disable|deactivate|expire|cancel|unpublish|unshare|invalidate|suspend)(?:[^a-z]|$)/i
const READ_VERB_RE = /^(?:get|list|find|read|fetch|search|load|viewer|me|check|lookup)/i
const VERB_ENTITY_RE = /^(?:create|add|update|patch|attach|connect|link|bind|assign|revoke|delete|remove|archive|publish|grant|get|list|find)([A-Z]\w*)$/
const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, '')
const splitWords = (raw: string): string => raw.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase()
const clamp = (n: number, lo: number, hi: number): number => Math.max(lo, Math.min(hi, n))
const rankRole = (role: string): number => ROLE_RANK[role.trim().toLowerCase()] ?? 1
const computePriority = (val: number, ev: number, cost: number): number => Math.round(((val * ev) / Math.max(0.01, cost)) * 1000) / 1000

function singularize(raw: string): string {
  const s = raw.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '')
  if (!s) return 'resource'
  if (s.endsWith('ies') && s.length > 4) return `${s.slice(0, -3)}y`
  return s.endsWith('ses') && s.length > 4 ? s.slice(0, -2) : s.endsWith('s') && !s.endsWith('ss') && s.length > 3 ? s.slice(0, -1) : s
}
function fnv1aHex(input: string): string {
  let h1 = 0x811c9dc5, h2 = 0x01000193
  for (let i = 0; i < input.length; i += 1) {
    const c = input.charCodeAt(i)
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0; h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0
  }
  return `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`
}
function entityFromKey(key: string): string | null {
  const t = key.trim()
  if (!t || WRAPPER_KEYS.has(t.toLowerCase())) return null
  if (t.toLowerCase().endsWith('_id') && t.length > 3) return singularize(t.slice(0, -3))
  if (t.endsWith('Id') && t.length > 2) return singularize(t.slice(0, -2))
  const m = VERB_ENTITY_RE.exec(t)
  if (m?.[1]) return singularize(m[1])
  return /^[a-zA-Z][a-zA-Z0-9_-]{1,36}$/.test(t) && !GENERIC_SEGMENTS.has(t.toLowerCase()) ? singularize(t) : null
}
function isFkName(field: string): boolean {
  const n = normKey(field)
  return !SECRET_KEY_RE.test(field) && !NON_ENTITY_ID_KEYS.has(n) && (SECONDARY_FK_SLOTS.has(n) || FK_FIELD_RE.test(field))
}

function extractSecondaryFkSlots(ex: WireExemplar): WorkflowSecondaryFkSlot[] {
  const slots: WorkflowSecondaryFkSlot[] = [], seen = new Set<string>()
  const push = (slotPath: string, fieldName: string, entityKind: string, isNestedConnect: boolean): void => {
    const k = `${slotPath.toLowerCase()}|${entityKind}`
    if (!seen.has(k)) { seen.add(k); slots.push({ slotPath, fieldName, entityKind, isNestedConnect }) }
  }
  const skeleton = ex.redactedBodySkeleton
  for (const f of skeleton?.formFields ?? []) if (isFkName(f)) push(f, f, entityFromKey(f) ?? 'resource', false)
  const root = skeleton?.variablesShape ?? skeleton?.jsonShape
  if (!root || typeof root !== 'object') return slots
  let visited = 0
  const walk = (node: unknown, depth: number, prefix: string, anc: readonly string[]): void => {
    if (depth > 6 || visited >= 128 || !node || typeof node !== 'object') return
    visited += 1
    if (Array.isArray(node)) { for (let i = 0; i < Math.min(node.length, 4); i += 1) walk(node[i], depth + 1, `${prefix}[${i}]`, anc); return }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (visited >= 128) break
      const lower = k.toLowerCase(), slotPath = prefix ? `${prefix}.${k}` : k
      if ((lower === 'connect' || lower === 'connectorcreate') && v && typeof v === 'object') {
        const target = Array.isArray(v) ? v[0] : v
        if (target && typeof target === 'object' && 'id' in (target as Record<string, unknown>)) {
          const parentEntity = anc.length > 0 ? entityFromKey(anc[anc.length - 1]!) : null
          push(Array.isArray(v) ? `${slotPath}[0].id` : `${slotPath}.id`, 'connect.id', parentEntity ?? 'resource', true)
        }
        continue
      }
      if (isFkName(k)) push(slotPath, k, entityFromKey(k) ?? 'resource', false)
      if (v && typeof v === 'object') walk(v, depth + 1, slotPath, WRAPPER_KEYS.has(lower) || /^\d+$/.test(k) ? anc : [...anc, k])
    }
  }
  walk(root, 0, '', [])
  return slots
}

function describeExemplar(ex: WireExemplar): TemplateDescriptor {
  const method = ex.method.trim().toUpperCase() || 'GET'
  const pathTemplate = normalizePathTemplate(ex.pathTemplate || ex.path || '/')
  const skel = ex.redactedBodySkeleton
  const transport: WorkflowTransport = (ex.protocolHeaders.nextAction || skel?.kind === 'next_action') ? 'next-action'
    : (skel?.kind === 'graphql' || pathTemplate.toLowerCase().includes('graphql')) ? 'graphql'
      : (ex.protocolHeaders.xTrpcSource || skel?.kind === 'trpc' || pathTemplate.toLowerCase().includes('/trpc/')) ? 'trpc'
        : 'rest'

  let operationName = `${method} ${pathTemplate}`, operationKey = `${method} ${pathTemplate}`
  let isRead = method === 'GET' || method === 'HEAD', isMutation = MUTATING_METHODS.has(method)
  if (transport === 'graphql') {
    const q = skel?.graphqlQuery ?? ''
    const m = GQL_OP_RE.exec(q)
    const gqlKind = m?.[1]?.toLowerCase() === 'mutation' || /^\s*mutation\b/i.test(q) ? 'mutation' : 'query'
    operationName = skel?.graphqlOperationName?.trim() || m?.[2] || 'anonymous'
    operationKey = `${method} ${pathTemplate}#gql:${gqlKind}:${operationName}`
    isRead = gqlKind === 'query' && !CREATE_GRANT_RE.test(operationName) && !REVOKE_DELETE_RE.test(operationName)
    isMutation = gqlKind === 'mutation' || !isRead
  } else if (transport === 'trpc') {
    const segs = pathTemplate.split('/').filter(Boolean), idx = segs.lastIndexOf('trpc')
    operationName = idx >= 0 && segs[idx + 1] ? segs.slice(idx + 1).join('/') : segs[segs.length - 1] ?? pathTemplate
    const leaf = operationName.split('.').pop() ?? operationName
    isRead = method === 'GET' || (READ_VERB_RE.test(leaf) && !CREATE_GRANT_RE.test(leaf) && !REVOKE_DELETE_RE.test(leaf))
    isMutation = !isRead
  } else if (transport === 'next-action') {
    operationName = ex.protocolHeaders.nextAction ?? 'unknown'
    operationKey = `${method} ${pathTemplate}#next-action:${operationName}`
    isRead = false; isMutation = true
  }

  const secondaryFkSlots = extractSecondaryFkSlots(ex)
  const kinds = new Set<string>()
  const addKind = (raw: string | null | undefined): void => {
    const k = raw ? singularize(raw) : ''
    if (k && k !== 'resource' && !GENERIC_SEGMENTS.has(k)) kinds.add(k)
  }
  if (transport !== 'rest') for (const part of operationName.split(/[./:\s]+/)) addKind(entityFromKey(part))
  for (const seg of pathTemplate.split('/').filter(Boolean)) if (!seg.startsWith(':') && !seg.startsWith('{')) addKind(entityFromKey(seg))
  for (const id of ex.extractedEntityIds) addKind(id.entityKind)
  for (const slot of secondaryFkSlots) addKind(slot.entityKind)

  const entityKinds = [...kinds], opSignal = splitWords(`${operationName} ${pathTemplate}`)
  const isRevokeDelete = isMutation && (method === 'DELETE' || REVOKE_DELETE_RE.test(opSignal))
  const isCreateGrant = isMutation && !isRevokeDelete && (
    CREATE_GRANT_RE.test(opSignal) || (transport === 'rest' && method === 'POST' && !pathTemplate.endsWith('/:id'))
  )
  return {
    exemplar: ex, transport, operationKey, operationName, method, pathTemplate, headers: ex.protocolHeaders,
    isRead, isMutation, isCreateGrant, isRevokeDelete, entityKinds,
    primaryEntityKind: entityKinds[0] ?? 'resource', secondaryFkSlots,
  }
}

function collectPersonas(input: WorkflowSynthesisInput, exemplars: readonly WireExemplar[], entries: readonly PersonaObjectEntry[]): PersonaRecord[] {
  const byId = new Map<string, PersonaRecord>()
  const register = (idRaw: string, tenantRaw?: string | null, roleRaw?: string | null): void => {
    const id = idRaw.trim(), key = id.toLowerCase()
    if (!id || (key === 'browser' && byId.size > 0) || byId.has(key)) return
    const parsed = parsePersonaIdentity(id)
    const tenant = tenantRaw?.trim() && tenantRaw.trim().toLowerCase() !== 'unresolved' ? tenantRaw.trim().toLowerCase() : parsed.tenant
    const role = roleRaw?.trim() && roleRaw.trim().toLowerCase() !== 'unknown' ? roleRaw.trim().toLowerCase() : parsed.role
    byId.set(key, { id, tenant, role })
  }
  for (const p of input.principals ?? []) register(p.id, p.tenantId, p.role)
  for (const e of entries) register(e.ownerPersona, e.tenant, e.role)
  for (const ex of exemplars) if (ex.personaLabel && ex.personaLabel.toLowerCase() !== 'browser') register(ex.personaLabel)
  return [...byId.values()].sort((a, b) => rankRole(b.role) - rankRole(a.role) || a.id.localeCompare(b.id))
}

function makeStep(
  index: number, kind: WorkflowStepKind, actor: PersonaRecord, ep: EndpointRef, description: string,
  extra: { resourceId?: string; entityKind?: string; slotPath?: string; canaryMarker?: string } = {},
): WorkflowStep {
  return {
    index, kind, actorPersona: actor.id, actorTenant: actor.tenant, actorRole: actor.role,
    transport: ep.transport, operationKey: ep.operationKey, method: ep.method, pathTemplate: ep.pathTemplate,
    ...(ep.headers ? { protocolHeaders: ep.headers } : {}), ...(extra.resourceId ? { targetResourceId: extra.resourceId } : {}),
    ...(extra.entityKind ? { targetEntityKind: extra.entityKind } : {}), ...(extra.slotPath ? { targetSlotPath: extra.slotPath } : {}),
    ...(extra.canaryMarker ? { canaryMarker: extra.canaryMarker } : {}), description,
  }
}

function buildPlan(args: {
  planId: string; archetype: WorkflowArchetype; tmpl: TemplateDescriptor; entityKind: string
  vulnClass: string; targetOracle: LeadOracleKind; actorPersona: string; victimPersona: string
  targetResourceId?: string; targetSlotPath?: string; canaryMarker?: string; premiseRef?: string
  expectedValue: number; expectedCostUsd: number; evidenceStrength: number; steps: readonly WorkflowStep[]; rationale: string
}): WorkflowPlan {
  const { tmpl, expectedValue, expectedCostUsd, evidenceStrength } = args
  return {
    planId: args.planId, archetype: args.archetype, transport: tmpl.transport, origin: tmpl.exemplar.origin,
    operationKey: tmpl.operationKey, method: tmpl.method, pathTemplate: tmpl.pathTemplate, entityKind: args.entityKind,
    vulnClass: args.vulnClass, targetOracle: args.targetOracle, actorPersona: args.actorPersona, victimPersona: args.victimPersona,
    requiredPersonas: [args.victimPersona, args.actorPersona], ...(args.targetResourceId ? { targetResourceId: args.targetResourceId } : {}),
    ...(args.targetSlotPath ? { targetSlotPath: args.targetSlotPath } : {}), ...(args.canaryMarker ? { canaryMarker: args.canaryMarker } : {}),
    ...(args.premiseRef ? { premiseRef: args.premiseRef } : {}), expectedValue, expectedCostUsd, evidenceStrength,
    priorityScore: computePriority(expectedValue, evidenceStrength, expectedCostUsd), steps: args.steps, rationale: args.rationale,
  }
}

function findReadback(templates: readonly TemplateDescriptor[], origin: string, entityKind: string, sampleRead?: string): EndpointRef {
  const exact = templates.find(t => t.isRead && t.exemplar.origin === origin && t.entityKinds.includes(entityKind))
  if (exact) return exact
  if (sampleRead) {
    const [rawMethod, rawPath] = sampleRead.trim().split(/\s+/)
    const method = (rawMethod || 'GET').toUpperCase(), pathTemplate = normalizePathTemplate(rawPath || `/${entityKind}s/:id`)
    return { transport: 'rest', operationKey: `${method} ${pathTemplate}`, method, pathTemplate }
  }
  const pathTemplate = `/api/${entityKind}s/:id`
  return { transport: 'rest', operationKey: `GET ${pathTemplate}`, method: 'GET', pathTemplate }
}
function slotMatchesEntry(slot: WorkflowSecondaryFkSlot, entry: PersonaObjectEntry, tmpl: TemplateDescriptor): boolean {
  if (slot.entityKind !== 'resource' && slot.entityKind === entry.entityKind) return true
  if (normKey(slot.fieldName) === normKey(entry.fieldName) && normKey(slot.fieldName) !== 'id') return true
  return slot.isNestedConnect && slot.entityKind === 'resource'
    && (tmpl.entityKinds.includes(entry.entityKind) || tmpl.primaryEntityKind === 'resource')
}
function premiseMatchesTemplate(premise: RoleRestrictionPremise, tmpl: TemplateDescriptor): boolean {
  if (premise.method && premise.method.trim().toUpperCase() !== tmpl.method) return false
  if (premise.operationKey) return premise.operationKey.trim().toLowerCase() === tmpl.operationKey.toLowerCase()
  if (premise.operationName) {
    const target = premise.operationName.trim().toLowerCase()
    if (tmpl.operationName.toLowerCase() === target || tmpl.operationKey.toLowerCase().endsWith(`:${target}`)) return true
  }
  return Boolean(premise.pathTemplate && normalizePathTemplate(premise.pathTemplate.trim()) === tmpl.pathTemplate)
}

function synthesizeSecondaryFkPlans(
  templates: readonly TemplateDescriptor[], entries: readonly PersonaObjectEntry[], personas: readonly PersonaRecord[],
): WorkflowPlan[] {
  const plans: WorkflowPlan[] = []
  const victimEntries = [...entries]
    .filter(e => e.role !== 'anon' && e.tenant !== 'public' && e.tenant !== 'unresolved')
    .sort((a, b) => Number(Boolean(b.canaryMarker)) - Number(Boolean(a.canaryMarker))
      || rankRole(b.role) - rankRole(a.role) || a.ownerPersona.localeCompare(b.ownerPersona) || a.resourceId.localeCompare(b.resourceId))
  const muts = templates.filter(t => t.isMutation && t.secondaryFkSlots.length > 0)
  for (const tmpl of muts) {
    for (const slot of tmpl.secondaryFkSlots) {
      const byTenant = new Map<string, PersonaObjectEntry>()
      for (const e of victimEntries) {
        if ((!e.origin || e.origin === tmpl.exemplar.origin) && slotMatchesEntry(slot, e, tmpl) && !byTenant.has(e.tenant)) byTenant.set(e.tenant, e)
      }
      for (const obj of byTenant.values()) {
        const actor = personas.find(p => p.role !== 'anon' && p.tenant !== 'public' && p.tenant !== obj.tenant)
        if (!actor) continue
        const victim: PersonaRecord = { id: obj.ownerPersona, tenant: obj.tenant, role: obj.role }
        const readback = findReadback(templates, tmpl.exemplar.origin, obj.entityKind, obj.sampleReadTemplate)
        const hasCanary = Boolean(obj.canaryMarker), mutParts = obj.sampleMutateTemplate?.split(' ')
        const hasLiveRead = templates.some(t => t.isRead && t.exemplar.origin === tmpl.exemplar.origin && t.entityKinds.includes(obj.entityKind))
        const setupEp: EndpointRef = mutParts ? {
          transport: readback.transport, operationKey: obj.sampleMutateTemplate!, method: mutParts[0] ?? readback.method,
          pathTemplate: normalizePathTemplate(mutParts[1] ?? readback.pathTemplate),
        } : readback
        const meta = { resourceId: obj.resourceId, entityKind: obj.entityKind, canaryMarker: obj.canaryMarker }
        const hashKey = ['fk', tmpl.exemplar.origin, tmpl.operationKey, slot.slotPath, obj.entityKind, actor.id, victim.id].join('|')
        plans.push(buildPlan({
          planId: `wf_fk_${fnv1aHex(hashKey)}`, archetype: 'cross_tenant_secondary_fk', tmpl, entityKind: obj.entityKind,
          vulnClass: 'secondary_fk_bola', targetOracle: 'authz', actorPersona: actor.id, victimPersona: victim.id,
          targetResourceId: obj.resourceId, targetSlotPath: slot.slotPath, canaryMarker: obj.canaryMarker,
          expectedValue: 9.5 + (hasCanary ? 0.5 : 0) + (hasLiveRead ? 0.4 : 0), expectedCostUsd: 0.12,
          evidenceStrength: clamp(0.74 + (hasCanary ? 0.12 : 0) + (slot.isNestedConnect ? 0.05 : 0.04), 0.55, 0.96),
          steps: [
            makeStep(1, 'setup', victim, setupEp, `Hold private ${obj.entityKind} (${obj.resourceId}) owned by ${victim.id}`, meta),
            makeStep(2, 'probe', actor, tmpl, `Invoke ${tmpl.operationKey} as ${actor.id} binding ${obj.entityKind} into ${slot.slotPath}`,
              { resourceId: obj.resourceId, entityKind: obj.entityKind, slotPath: slot.slotPath }),
            makeStep(3, 'verify_readback', victim, readback, `Read back ${obj.entityKind} as ${victim.id} to verify tenant isolation`, meta),
          ],
          rationale: `Cross-tenant secondary-FK verification on ${tmpl.operationKey} slot ${slot.slotPath} (${obj.entityKind})`,
        }))
      }
    }
  }
  return plans
}

function synthesizeIntraTenantRolePlans(
  templates: readonly TemplateDescriptor[], entries: readonly PersonaObjectEntry[],
  personas: readonly PersonaRecord[], premises: readonly RoleRestrictionPremise[],
): WorkflowPlan[] {
  if (premises.length === 0) return []
  const plans: WorkflowPlan[] = []
  for (const premise of premises) {
    const allowed = new Set(premise.allowedRoles.map(r => r.trim().toLowerCase()).filter(Boolean))
    if (allowed.size === 0) continue
    const denied = new Set((premise.deniedRoles ?? []).map(r => r.trim().toLowerCase()).filter(Boolean))
    for (const tmpl of templates.filter(t => t.isMutation && premiseMatchesTemplate(premise, t))) {
      const entityKind = premise.entityKind ? singularize(premise.entityKind) : tmpl.primaryEntityKind
      const owner = personas.find(p => p.role !== 'anon' && p.tenant !== 'public' && p.tenant !== 'unresolved' && allowed.has(p.role)
        && personas.some(m => m.id !== p.id && m.tenant === p.tenant && m.role !== 'anon' && !allowed.has(m.role) && (!denied.size || denied.has(m.role))))
      if (!owner) continue
      const member = personas.find(m => m.id !== owner.id && m.tenant === owner.tenant && m.role !== 'anon'
        && !allowed.has(m.role) && (!denied.size || denied.has(m.role)))!
      const obj = entries.find(e => e.tenant === owner.tenant && (!e.origin || e.origin === tmpl.exemplar.origin)
        && (e.entityKind === entityKind || entityKind === 'resource'))
      const readback = findReadback(templates, tmpl.exemplar.origin, entityKind, obj?.sampleReadTemplate)
      const meta = { resourceId: obj?.resourceId, entityKind, canaryMarker: obj?.canaryMarker }
      const hashKey = ['rbac', tmpl.exemplar.origin, tmpl.operationKey, owner.id, member.id, entityKind].join('|')
      plans.push(buildPlan({
        planId: `wf_rbac_${fnv1aHex(hashKey)}`, archetype: 'intra_tenant_role_escalation', tmpl, entityKind,
        vulnClass: 'bfla', targetOracle: 'authz', actorPersona: member.id, victimPersona: owner.id,
        targetResourceId: obj?.resourceId, canaryMarker: obj?.canaryMarker,
        premiseRef: premise.sourceRef ?? `allowed:${[...allowed].sort().join(',')}`,
        expectedValue: 9.0 + (premise.sourceRef ? 0.5 : 0) + (obj?.canaryMarker ? 0.3 : 0), expectedCostUsd: 0.11,
        evidenceStrength: clamp(0.8 + (premise.sourceRef ? 0.1 : 0), 0.55, 0.96),
        steps: [
          makeStep(1, 'setup', owner, tmpl, `Establish control for ${tmpl.operationKey} as permitted ${owner.role} (${owner.id})`, meta),
          makeStep(2, 'probe', member, tmpl, `Invoke restricted ${tmpl.operationKey} as same-tenant ${member.role} (${member.id})`, meta),
          makeStep(3, 'verify_readback', owner, readback, `Read back ${entityKind} as ${owner.id} to verify role restriction`, meta),
        ],
        rationale: `Intra-tenant role-restriction verification on ${tmpl.operationKey} (${member.role} vs allowed ${[...allowed].join('/')})`,
      }))
    }
  }
  return plans
}

function synthesizeLifecycleRevocationPlans(
  templates: readonly TemplateDescriptor[], entries: readonly PersonaObjectEntry[], personas: readonly PersonaRecord[],
): WorkflowPlan[] {
  const plans: WorkflowPlan[] = []
  for (const revTmpl of templates.filter(t => t.isRevokeDelete)) {
    const entityKind = revTmpl.primaryEntityKind
    const createTmpl = templates.find(t => t.isCreateGrant && t.exemplar.origin === revTmpl.exemplar.origin
      && (t.entityKinds.includes(entityKind) || (entityKind !== 'resource' && t.primaryEntityKind === entityKind)))
    const obj = entries.find(e => e.role !== 'anon' && e.tenant !== 'public'
      && (!e.origin || e.origin === revTmpl.exemplar.origin) && (e.entityKind === entityKind || entityKind === 'resource'))
    if (!createTmpl && !obj) continue
    const labelOwner = revTmpl.exemplar.personaLabel !== 'browser'
      ? personas.find(p => p.id.toLowerCase() === revTmpl.exemplar.personaLabel.toLowerCase()) : undefined
    const owner: PersonaRecord | undefined = obj
      ? { id: obj.ownerPersona, tenant: obj.tenant, role: obj.role }
      : (labelOwner ?? personas.find(p => p.role !== 'anon' && p.tenant !== 'public'))
    if (!owner) continue
    const replayActor: PersonaRecord = personas.find(p => p.role !== 'anon' && p.tenant !== 'public' && p.tenant !== owner.tenant)
      ?? personas.find(p => p.role === 'anon') ?? { id: 'anon', tenant: 'public', role: 'anon' }
    const replayTarget = findReadback(templates, revTmpl.exemplar.origin, entityKind, obj?.sampleReadTemplate)
    const meta = { resourceId: obj?.resourceId, entityKind, canaryMarker: obj?.canaryMarker }
    const setupStep = createTmpl
      ? makeStep(1, 'setup', owner, createTmpl, `Create/publish ${entityKind} via ${createTmpl.operationKey} as ${owner.id}`, meta)
      : makeStep(1, 'setup', owner, replayTarget, `Record active ${entityKind} handle (${obj?.resourceId ?? 'active'}) owned by ${owner.id}`, meta)
    const hashKey = ['life', revTmpl.exemplar.origin, revTmpl.operationKey, replayTarget.operationKey, entityKind, owner.id, replayActor.id].join('|')
    plans.push(buildPlan({
      planId: `wf_life_${fnv1aHex(hashKey)}`, archetype: 'lifecycle_revocation_replay', tmpl: revTmpl, entityKind,
      vulnClass: 'state_machine_bypass', targetOracle: 'state_conservation', actorPersona: replayActor.id, victimPersona: owner.id,
      targetResourceId: obj?.resourceId, canaryMarker: obj?.canaryMarker,
      expectedValue: 8.5 + (createTmpl ? 0.5 : 0) + (obj?.canaryMarker ? 0.4 : 0), expectedCostUsd: 0.14,
      evidenceStrength: clamp(0.7 + (createTmpl ? 0.12 : 0) + (obj ? 0.06 : 0), 0.55, 0.94),
      steps: [
        setupStep,
        makeStep(2, 'transition', owner, revTmpl, `Revoke/archive ${entityKind} via ${revTmpl.operationKey} as ${owner.id}`, meta),
        makeStep(3, 'verify_revocation', replayActor, replayTarget, `Replay ${replayTarget.operationKey} as ${replayActor.id} to verify revocation`, meta),
      ],
      rationale: `Lifecycle revocation replay via ${revTmpl.operationKey} -> ${replayTarget.operationKey} (${entityKind})`,
    }))
  }
  return plans
}

/** Synthesize deterministic, deduplicated, capped multi-actor workflow verification plans. */
export function synthesizeWorkflowPlans(input: WorkflowSynthesisInput): WorkflowPlan[] {
  const rawExemplars = input.catalog instanceof WireTemplateCatalog ? input.catalog.snapshot() : [...input.catalog]
  const rawEntries = input.ledger instanceof PersonaObjectLedger ? input.ledger.list() : [...input.ledger]
  const originAllow = input.allowedOrigins?.length ? new Set(input.allowedOrigins.map(o => o.trim().toLowerCase())) : null
  const exemplars = rawExemplars.filter(ex => !originAllow || originAllow.has(ex.origin.toLowerCase())).sort((a, b) =>
    a.origin.localeCompare(b.origin) || a.method.localeCompare(b.method) || a.pathTemplate.localeCompare(b.pathTemplate)
    || (a.redactedBodySkeleton?.graphqlOperationName ?? '').localeCompare(b.redactedBodySkeleton?.graphqlOperationName ?? '')
    || (a.protocolHeaders.nextAction ?? '').localeCompare(b.protocolHeaders.nextAction ?? ''))
  const entries = rawEntries.filter(e => !originAllow || !e.origin || originAllow.has(e.origin.toLowerCase()))
  const templates = exemplars.map(describeExemplar), personas = collectPersonas(input, exemplars, entries)
  const deduped = new Map<string, WorkflowPlan>()
  for (const plan of [
    ...synthesizeSecondaryFkPlans(templates, entries, personas),
    ...synthesizeIntraTenantRolePlans(templates, entries, personas, input.roleRestrictionPremises ?? []),
    ...synthesizeLifecycleRevocationPlans(templates, entries, personas),
  ]) { const prev = deduped.get(plan.planId); if (!prev || plan.priorityScore > prev.priorityScore) deduped.set(plan.planId, plan) }
  const maxPlans = typeof input.maxPlans === 'number' && Number.isFinite(input.maxPlans) && input.maxPlans > 0
    ? Math.min(200, Math.floor(input.maxPlans)) : DEFAULT_MAX_WORKFLOW_PLANS
  return [...deduped.values()]
    .sort((a, b) => b.priorityScore - a.priorityScore || b.expectedValue - a.expectedValue || a.planId.localeCompare(b.planId))
    .slice(0, maxPlans)
}

/** Convert a synthesized `WorkflowPlan` into a prioritized `LeadMarket` enqueue input. */
export function workflowPlanToLeadInput(plan: WorkflowPlan): ExecutableLeadInput {
  const missingCheck = plan.archetype === 'cross_tenant_secondary_fk'
    ? `verify secondary FK ${plan.targetSlotPath ?? plan.entityKind} belongs to caller tenant`
    : plan.archetype === 'intra_tenant_role_escalation'
      ? `enforce role restriction (${plan.premiseRef ?? 'explicit premise'})`
      : `enforce post-revocation state check on ${plan.entityKind}`
  return {
    id: plan.planId, operationKey: plan.operationKey, origin: plan.origin, method: plan.method, pathTemplate: plan.pathTemplate,
    vulnClass: plan.vulnClass, targetOracle: plan.targetOracle, obligationKind: plan.archetype, missingCheck,
    requiredPersonas: [...plan.requiredPersonas], expectedCostUsd: plan.expectedCostUsd, severityWeight: plan.expectedValue,
    evidenceStrength: plan.evidenceStrength, specialistId: 'workflow_synthesizer', summary: plan.rationale,
  }
}

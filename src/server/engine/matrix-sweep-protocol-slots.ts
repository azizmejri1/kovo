/**
 * V10-W4/V11 Multi-Protocol Matrix Sweep Slot Planner, Materializer & ID Substitutor (`layer: v9`).
 * Pure, deterministic helpers (zero I/O, static regexes only) across GraphQL, tRPC, REST, and Next.js Server Actions.
 */
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../protocol/operation-ir.ts'
import type { MatrixSweepHttpResponse, MatrixSweepIdSlot, MatrixSweepPersona, MatrixSweepRequest, MatrixSweepSlot } from './matrix-sweep.ts'
import { getDiscoveredServerActions, getServerActionShapes, hydrateServerActionBody, isMutatingActionName, mergeServerActions, resolveNextActionPagePath, synthesizeBlackBoxActionShape, type ServerActionParamShape } from './next-action-hydrate.ts'
import type { PersonaObjectEntry, PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'
import type { WireExemplar } from './wire-template-catalog.ts'
export { withSuffixGraphqlOperations } from './matrix-sweep-graphql-ops.ts'

export const PRIVILEGED_ROLE_OP_RE = /(?:api[-_]?keys?|rotate|roles?|promote|demote|permissions?|billing|invoices?|subscription|admin|owner|sso|saml|oidc|scim|webhooks?|tokens?|secrets?|audit|transfer|memberships?|member|invite|settings?|delete|remove|destroy)/i
export const POLICY_DOMAIN_MUTATION_RE = /(?:environments?|organizations?|organisations?|teams?|projects?|documents?|surveys?|workspaces?|members?|roles?|billing|settings?|webhooks?|api[-_]?keys?)/i

const PLAUSIBLE_EMAIL_OP_RE = /(?:invite|member|user|collaborator|recipient|signer|account)/i, PLAUSIBLE_ROLE_OP_RE = /(?:role|permission|promote|demote|member|invite)/i, PLAUSIBLE_WEBHOOK_OP_RE = /webhook/i, PLAUSIBLE_KEY_OP_RE = /(?:api[-_]?key|token|secret)/i, PLAUSIBLE_TITLE_OP_RE = /(?:survey|document|template|folder|task|note|ticket|item|post|issue|card)/i
const PLAUSIBLE_LEDGER_FK_ENTITIES: ReadonlyArray<readonly [RegExp, string, string]> = [[/environment/i, 'environment', 'environmentId'], [/organi[sz]ation|\borgs?\b/i, 'organization', 'organizationId'], [/workspace/i, 'workspace', 'workspaceId'], [/project/i, 'project', 'projectId'], [/team/i, 'team', 'teamId'], [/survey/i, 'survey', 'surveyId'], [/document/i, 'document', 'documentId'], [/member/i, 'member', 'memberId'], [/folder/i, 'folder', 'folderId']]
const LEADING_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/.*)$/i, PARAM_TOKEN_RE = /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[(?:\.\.\.)?[A-Za-z_][A-Za-z0-9_]*\])/, PARAM_TOKEN_GLOBAL_RE = /(?::([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\}|\[(?:\.\.\.)?([A-Za-z_][A-Za-z0-9_]*)\])/g
const TRPC_PREFIX_RE = /^\/(?:api\/)?trpc\//i, TRPC_ROUTE_RE = /^(\/(?:api\/)?trpc)\/([A-Za-z_$][\w$-]*(?:\.[A-Za-z_$][\w$-]*)*)$/i
const GQL_PATH_RE = /^\/(?:api\/)?(?:graphql|gql|graphiql|graphql-api)$/i, GQL_METADATA_PATH_RE = /^\/(?:api\/)?metadata$/i, GQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/, GQL_GENERIC_LOOKUP_RE = /^(?:node|record|entity|object|item)$/i
const GQL_BY_ID_NAME_RE = /^(?:get|findOne|findBy|fetch|load|read)[A-Z]|(?:ById|ByUuid|BySlug|One)$/, GQL_VIEWER_RE = /^(?:me|viewer|self|whoami|currentUser|currentWorkspace|currentWorkspaceMember|myProfile|profile|session|account)$/i, GQL_LIST_PREFIX_RE = /^(?:list|findMany|getAll|getMany|all)[A-Z]/
const GQL_NON_PLURAL_S_RE = /(?:status|address|settings|access|auth|metrics|health|progress|alias|basis|exists|success|anonymous)$/i
const AUTH_OP_SKIP_RE = /(?:^|[._/-])(?:login|logout|signin|signout|signup|register|resetpassword|forgotpassword|verifyemail|refresh|oauth|callback|health|ping|version|csrf|public)(?:$|[._/-])/i
const TRPC_BY_ID_READ_RE = /^(?:get|find|fetch|load|read|show|detail|details|lookup|view|retrieve|byId|byToken|bySlug)/i, TRPC_LIST_ONLY_RE = /^(?:list|listAll|getAll|findAll|findMany|find|search|all|index|me|viewer|whoami|session|currentUser|profile|health|ping)$/i
const TRPC_MUTATE_ACTION_RE = /^(?:create|new|add|insert|update|edit|patch|set|upsert|delete|remove|destroy|archive|restore|invite|revoke|rotate|promote|demote|transfer|enable|disable|toggle|send|sign|publish|unpublish|share|unshare|grant|cancel|submit)/i
const SEED_NESTED_API_RE = /^\/(?:api|v\d+|rest)(?:\/|$)/i, SEED_NESTED_SKIP_RE = /(?:^\/(?:_next|assets|static|favicon|login|logout|signin|signout|signup|auth\/)|\.(?:js|mjs|cjs|css|map|png|jpg|jpeg|gif|svg|ico|webp)$)/i, GENERIC_SEG_RE = /^(?:api|v\d+|trpc|graphql|rest)$/i
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']), PRIMARY_ID_KEYS: ReadonlySet<string> = new Set(['id', '_id', 'uuid', 'guid', 'uid', 'cuid', 'ulid'])
const GENERIC_PARAM_KEYS: ReadonlySet<string> = new Set(['id', 'uuid', 'guid', 'uid', 'itemid', 'resourceid', 'objectid', 'recordid', 'entityid', 'slug', 'key'])
const ENTITY_ALIASES: Readonly<Record<string, string>> = { org: 'organization', organisation: 'organization', env: 'environment', proj: 'project', prj: 'project', doc: 'document', ws: 'workspace', usr: 'user', acct: 'account', seg: 'segment', srv: 'survey', surv: 'survey', cmp: 'company', tm: 'team', fld: 'folder', tpl: 'template', wh: 'webhook' }
const CREATE_ROUTE_ACTION_RE = /^(?:create|new|add|insert)[A-Z0-9_]*$/i, REST_CREATE_SKIP_RE = /(?:^|\/)(?:auth|login|logout|signin|signout|signup|register|oauth|callback|graphql|metadata|trpc|rpc|webhook|health|ping|rotate|promote|demote|invite|share|unshare|publish|unpublish|verify|reset|refresh|session|delete|remove|destroy|revoke|transfer|ban|suspend)(?:\/|$)/i, NEXT_ACTION_HINT_RE = /^(?:(?:GET|POST|PUT|PATCH|DELETE|ANY)\s+)?(\/[^\s#?]*)#next-action:([^\s#?]+)$/i
const SECONDARY_FK_PARENT_PRIORITY: ReadonlyArray<readonly [string, string]> = [['project', 'projectId'], ['team', 'teamId'], ['folder', 'folderId'], ['environment', 'environmentId'], ['workspace', 'workspaceId'], ['document', 'documentId'], ['organization', 'organizationId']]
const SECONDARY_FK_ALLOWED_NORM: ReadonlySet<string> = new Set(['projectid', 'teamid', 'organizationid', 'orgid', 'workspaceid', 'environmentid', 'folderid', 'documentid'])
const TENANT_SCOPE_KEYS: ReadonlySet<string> = new Set(['tenant', 'tenantid', 'org', 'orgid', 'organizationid', 'workspaceid']), SNAKE_CASE_LANG_RE = /^(?:ruby|python|php)$/i
const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, ''), normOrigin = (raw: string): string => raw.trim().toLowerCase()
export function normalizeSecondaryFkField(raw: string, opts?: { readonly language?: string; readonly isTrpc?: boolean; readonly existingKeys?: Iterable<string> }): string {
  const f = raw.trim(); if (!f || PRIMARY_ID_KEYS.has(normKey(f)) || /(?:Id|_id)$/.test(f)) return f
  if (opts?.existingKeys) { const want = `${normKey(f)}id`; for (const k of opts.existingKeys) if (normKey(k) === want && /(?:Id|_id)$/.test(k)) return k }
  return !opts?.isTrpc && ((opts?.language && SNAKE_CASE_LANG_RE.test(opts.language)) || f.includes('_')) ? `${f}_id` : `${f}Id`
}
function singularize(raw: string): string {
  const s = raw.trim().toLowerCase().replace(/[^a-z0-9]/g, ''); if (!s) return ''; if (s === 'people') return 'person'
  if (s.endsWith('ies') && s.length > 4) return `${s.slice(0, -3)}y`; if (s.endsWith('ses') && s.length > 4) return s.slice(0, -2)
  return s.endsWith('s') && !s.endsWith('ss') && s.length > 3 ? s.slice(0, -1) : s
}
const canonicalEntity = (raw: string): string => { const b = singularize(raw); return ENTITY_ALIASES[b] ?? b }
const stripLeadingMethod = (template: string): string => { const t = template.trim(), m = LEADING_METHOD_RE.exec(t); return m ? m[2]!.trim() : (t || '/') }
export function isTrpcPath(path: string): boolean { return TRPC_PREFIX_RE.test(stripLeadingMethod(path).split('?')[0] ?? '') }
export function isBaselineSeedOnlyExemplar(exemplar: WireExemplar, req?: MatrixSweepRequest): boolean {
  const path = req?.pathTemplate ?? exemplar.pathTemplate
  if (req?.transport === 'trpc' || isTrpcPath(path)) { const parsed = parseTrpcRoute(path); return Boolean(parsed && TRPC_LIST_ONLY_RE.test(parsed.action)) }
  const skel = exemplar.redactedBodySkeleton
  if (skel?.kind === 'graphql') {
    if (skel.graphqlOperationName?.startsWith('MatrixSeed_')) return true
    if (skel.graphqlQuery && !skel.graphqlQuery.includes('(')) {
      const hashIdx = (req?.operationKey ?? '').indexOf('#gql:query:'), field = hashIdx >= 0 ? (req!.operationKey.slice(hashIdx + 11).split(',')[0] ?? '') : ''
      if (!field || classifyGraphqlQuery(field) === 'viewer' || classifyGraphqlQuery(field) === 'list') return true
    }
  }
  return false
}
/** `<singular router>Id` input key for by-id procedures (`envelope.get` -> `envelopeId`); every copy carries the same id, so substitution rewrites both. */
const trpcRouterIdKey = (router: string, id: string): Record<string, string> => { const r = router.replace(/ies$/, 'y').replace(/s$/, ''); return GQL_IDENT_RE.test(r) && !PRIMARY_ID_KEYS.has(normKey(`${r}Id`)) ? { [`${r}Id`]: id } : {} }
function parseTrpcRoute(pathTemplate: string): { prefix: string; procedure: string; router: string; action: string } | null {
  const m = TRPC_ROUTE_RE.exec(stripLeadingMethod(pathTemplate).split('?')[0]?.trim() ?? '')
  if (!m || AUTH_OP_SKIP_RE.test(m[2]!)) return null
  const parts = m[2]!.split('.').filter(Boolean), action = parts[parts.length - 1] ?? ''
  return action ? { prefix: m[1]!, procedure: m[2]!, router: parts.length > 1 ? parts[parts.length - 2]! : '', action } : null
}
function paramTargetEntity(paramName: string, prevStaticSeg: string | null): { paramNorm: string; isGeneric: boolean; targetEntity: string } {
  const paramNorm = normKey(paramName), isGeneric = GENERIC_PARAM_KEYS.has(paramNorm)
  if (isGeneric) return { paramNorm, isGeneric, targetEntity: prevStaticSeg && !GENERIC_SEG_RE.test(prevStaticSeg) ? canonicalEntity(prevStaticSeg) : '' }
  return { paramNorm, isGeneric, targetEntity: canonicalEntity(paramNorm.replace(/(?:id|uuid|guid|slug|key)$/, '') || paramNorm) }
}
function entryMatchesTarget(entry: PersonaObjectEntry, paramNorm: string, isGeneric: boolean, targetEntity: string): boolean {
  const fieldNorm = normKey(entry.fieldName)
  if (!isGeneric && fieldNorm === paramNorm) return true
  if (!targetEntity) return false
  if (canonicalEntity(entry.entityKind) === targetEntity) return true
  const fieldEntity = canonicalEntity(fieldNorm.replace(/id$/, ''))
  return fieldEntity.length > 1 && fieldEntity === targetEntity
}
function findLedgerEntryForParam(paramName: string, prevStaticSeg: string | null, entries: readonly PersonaObjectEntry[]): PersonaObjectEntry | undefined {
  if (entries.length === 0) return undefined
  const { paramNorm, isGeneric, targetEntity } = paramTargetEntity(paramName, prevStaticSeg)
  if (!isGeneric) { const exactField = entries.find(e => normKey(e.fieldName) === paramNorm); if (exactField) return exactField }
  if (!targetEntity) return undefined
  const hit = entries.find(e => canonicalEntity(e.entityKind) === targetEntity && PRIMARY_ID_KEYS.has(normKey(e.fieldName))) ?? entries.find(e => entryMatchesTarget(e, paramNorm, isGeneric, targetEntity))
  if (hit || (targetEntity !== 'member' && targetEntity !== 'membership')) return hit
  const alt = targetEntity === 'member' ? 'membership' : 'member'
  return entries.find(e => canonicalEntity(e.entityKind) === alt && PRIMARY_ID_KEYS.has(normKey(e.fieldName))) ?? entries.find(e => entryMatchesTarget(e, paramNorm, isGeneric, alt))
}
export function findLeafRouteEntry(pathTemplate: string, entries: readonly PersonaObjectEntry[]): PersonaObjectEntry | undefined {
  if (entries.length === 0) return undefined
  const segs = (stripLeadingMethod(pathTemplate).split('?')[0] ?? '').split('/').filter(Boolean)
  for (let i = segs.length - 1; i >= 0; i -= 1) {
    PARAM_TOKEN_GLOBAL_RE.lastIndex = 0; const m = PARAM_TOKEN_GLOBAL_RE.exec(segs[i]!); if (!m) continue
    const prev = i > 0 && !PARAM_TOKEN_RE.test(segs[i - 1]!) ? segs[i - 1]! : null
    const hit = findLedgerEntryForParam(m[1] ?? m[2] ?? m[3] ?? '', prev, entries); if (hit) return hit
  }
  for (let i = segs.length - 1; i >= 0; i -= 1) {
    if (PARAM_TOKEN_RE.test(segs[i]!) || GENERIC_SEG_RE.test(segs[i]!)) continue
    const target = canonicalEntity(segs[i]!)
    const hit = entries.find(e => canonicalEntity(e.entityKind) === target || canonicalEntity(normKey(e.fieldName).replace(/id$/, '')) === target); if (hit) return hit
  }
  return undefined
}

/**
 * Replace ALL `:param`, `[param]`, `{param}` segments globally against `PersonaObjectLedger` entries.
 * Intermediate params MUST resolve from the ledger (returns `null` if missing — never leaks literal `[param]`).
 */
export function materializeMultiParamPath(template: string, primaryId: string | null, ledgerEntries: readonly PersonaObjectEntry[]): string | null {
  const full = stripLeadingMethod(template), qIdx = full.indexOf('?')
  const pathOnly = qIdx >= 0 ? full.slice(0, qIdx) : full, qs = qIdx >= 0 ? full.slice(qIdx) : ''
  if (TRPC_PREFIX_RE.test(pathOnly)) {
    const parsed = parseTrpcRoute(pathOnly)
    if (!parsed || TRPC_LIST_ONLY_RE.test(parsed.action) || TRPC_MUTATE_ACTION_RE.test(parsed.action)) return null
    if (qs.includes('input=')) return `${pathOnly}${qs}`
    return primaryId ? `${pathOnly}?input=${encodeURIComponent(JSON.stringify({ json: { id: primaryId } }))}` : null
  }
  PARAM_TOKEN_GLOBAL_RE.lastIndex = 0
  const matches: Array<{ index: number; raw: string; paramName: string }> = []
  for (let m = PARAM_TOKEN_GLOBAL_RE.exec(pathOnly); m; m = PARAM_TOKEN_GLOBAL_RE.exec(pathOnly)) {
    matches.push({ index: m.index, raw: m[0]!, paramName: m[1] ?? m[2] ?? m[3] ?? '' })
  }
  if (matches.length === 0) {
    if (pathOnly.includes('*')) return primaryId ? `${pathOnly.split('*').join(encodeURIComponent(primaryId))}${qs}` : null
    if (!primaryId) return `${pathOnly}${qs}`
    return pathOnly.endsWith(`/${primaryId}`) ? `${pathOnly}${qs}` : `${pathOnly.replace(/\/+$/, '')}/${encodeURIComponent(primaryId)}${qs}`
  }

  const usedIds = new Set<string>(); let cursor = 0, out = ''
  for (let i = 0; i < matches.length; i += 1) {
    const match = matches[i]!, isLeaf = i === matches.length - 1; out += pathOnly.slice(cursor, match.index); cursor = match.index + match.raw.length
    const beforeSegs = pathOnly.slice(0, match.index).split('/').filter(Boolean), prevRaw = beforeSegs[beforeSegs.length - 1] ?? null
    const prevStatic = prevRaw && !PARAM_TOKEN_RE.test(prevRaw) ? prevRaw : null, ledgerHit = findLedgerEntryForParam(match.paramName, prevStatic, ledgerEntries)
    let resolvedId: string | null = null
    if (!isLeaf) { if (!ledgerHit) return null; resolvedId = ledgerHit.resourceId; usedIds.add(resolvedId) }
    else if (primaryId !== null) {
      if (matches.length > 1 && usedIds.has(primaryId)) resolvedId = ledgerHit && ledgerHit.resourceId !== primaryId ? ledgerHit.resourceId : null
      else {
        const { paramNorm, isGeneric, targetEntity } = paramTargetEntity(match.paramName, prevStatic), primaryEntry = ledgerEntries.find(e => e.resourceId === primaryId)
        resolvedId = (!primaryEntry || isGeneric || entryMatchesTarget(primaryEntry, paramNorm, isGeneric, targetEntity)) ? primaryId : (ledgerHit?.resourceId ?? primaryId)
      }
    } else resolvedId = ledgerHit?.resourceId ?? null
    if (!resolvedId) return null; out += encodeURIComponent(resolvedId)
  }
  out += pathOnly.slice(cursor); return PARAM_TOKEN_RE.test(out) ? null : `${out}${qs}`
}
export function materializeMutatePath(template: string, ledgerEntries: readonly PersonaObjectEntry[]): string | null {
  const pathOnly = (stripLeadingMethod(template).split('?')[0] ?? '').split('#')[0]?.trim() ?? ''
  if (!pathOnly.startsWith('/')) return null
  return TRPC_PREFIX_RE.test(pathOnly) ? pathOnly : PARAM_TOKEN_RE.test(pathOnly) ? materializeMultiParamPath(pathOnly, null, ledgerEntries) : pathOnly
}
export function parseNextActionRouteHint(routeHint?: string, nextActionId?: string): { readonly pagePath: string; readonly actionId: string } | null {
  const raw = routeHint?.trim() ?? '', m = NEXT_ACTION_HINT_RE.exec(raw)
  if (m) return { pagePath: m[1]! || '/', actionId: (nextActionId?.trim() || m[2]!).trim() }
  if (nextActionId?.trim()) { const clean = (stripLeadingMethod(raw).split(/[?#]/, 1)[0] ?? '').trim(); return { pagePath: clean.startsWith('/') ? clean : '/', actionId: nextActionId.trim() } }
  return null
}
export const buildNextActionHeaders = (actionId: string): Readonly<Record<string, string>> => ({ 'Next-Action': actionId, Accept: 'text/x-component', 'Content-Type': 'text/plain;charset=UTF-8' })
export function resolveSecondaryFkValue(fieldName: string, victimEntries: readonly PersonaObjectEntry[]): PersonaObjectEntry | undefined {
  if (victimEntries.length === 0) return undefined
  const fNorm = normKey(fieldName), exact = victimEntries.find(e => normKey(e.fieldName) === fNorm); if (exact) return exact
  const entity = canonicalEntity(fieldName.replace(/_?id$/i, '')); return entity ? pickVictimEntry(entity, victimEntries, false) : undefined
}
export function secondaryFkWasRejected(variantBody: string | undefined, fkFields: readonly string[] | undefined, sentFkValues: Readonly<Record<string, string>>, attackerTenant: string, victimTenant: string | null): boolean {
  if (!variantBody || !fkFields?.length) return false
  const t = variantBody.trim(); if (!t.startsWith('{') && !t.startsWith('[')) return false
  let root: unknown; try { root = JSON.parse(t) } catch { return false }
  const sentVals = fkFields.map(f => sentFkValues[f]).filter((v): v is string => Boolean(v)), fkNorms = new Set(fkFields.map(normKey)); if (sentVals.length === 0) return false
  let sawFkKey = false, sawMatchedFk = false, sawAttackerTenant = false, sawVictimTenant = false
  const walk = (node: unknown, depth: number): void => {
    if (depth > 8 || !node || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const x of node) walk(x, depth + 1); return }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const nk = normKey(k)
      if (typeof v === 'string' || typeof v === 'number') {
        const s = String(v).trim()
        if (fkNorms.has(nk)) { sawFkKey = true; if (sentVals.includes(s)) sawMatchedFk = true }
        if (TENANT_SCOPE_KEYS.has(nk)) { if (s.toLowerCase() === attackerTenant.toLowerCase()) sawAttackerTenant = true; if (victimTenant && s.toLowerCase() === victimTenant.toLowerCase()) sawVictimTenant = true }
      } else walk(v, depth + 1)
    }
  }
  walk(root, 0); return sawMatchedFk ? false : (sawFkKey || (sawAttackerTenant && !sawVictimTenant && !sentVals.some(v => t.includes(v))))
}
function classifyGraphqlQuery(field: string): 'generic_id' | 'explicit_id' | 'viewer' | 'list' | 'singular' | 'skip' {
  if (!GQL_IDENT_RE.test(field) || field.startsWith('__') || AUTH_OP_SKIP_RE.test(field)) return 'skip'
  if (GQL_VIEWER_RE.test(field)) return 'viewer'
  if (GQL_LIST_PREFIX_RE.test(field) || field === 'people' || field === 'children') return 'list'
  if (GQL_GENERIC_LOOKUP_RE.test(field)) return 'generic_id'
  if (GQL_BY_ID_NAME_RE.test(field)) return 'explicit_id'
  return field.endsWith('s') && field.length > 3 && !GQL_NON_PLURAL_S_RE.test(field) ? 'list' : 'singular'
}
const graphqlEntityFromField = (field: string): string => canonicalEntity(field.replace(/^(?:get|findOne|findMany|findBy|find|fetch|load|read|list|delete|remove|update|create|invite|revoke)/, '').replace(/(?:ById|ByUuid|BySlug|One|Settings|Role|Member|Members)$/, '') || field)
function resolveGraphqlPath(op: GraphqlSdlOperation, routes: readonly GridRoute[]): string {
  let primary: string | null = null, metadata: string | null = null
  for (const r of routes) { if (r.isAuthInfra) continue; const clean = r.pathTemplate.split('?')[0]?.trim() ?? ''; if (!primary && GQL_PATH_RE.test(clean)) primary = clean; if (!metadata && GQL_METADATA_PATH_RE.test(clean)) metadata = clean }
  return op.file.toLowerCase().includes('metadata') && metadata ? metadata : (primary ?? metadata ?? '/graphql')
}
const buildGraphqlReadBody = (field: string, victimId: string): Record<string, unknown> => ({ query: `query MatrixRead_${field}($id: ID!) { ${field}(id: $id) { ${GQL_GENERIC_LOOKUP_RE.test(field) ? '__typename id' : 'id'} } }`, operationName: `MatrixRead_${field}`, variables: { id: victimId } })
const buildGraphqlMutationBody = (field: string, victimId?: string): Record<string, unknown> => (victimId ? { query: `mutation MatrixMut_${field}($id: ID!) { ${field}(id: $id) { id } }`, operationName: `MatrixMut_${field}`, variables: { id: victimId } } : { query: `mutation MatrixMut_${field} { ${field} { id } }`, operationName: `MatrixMut_${field}`, variables: {} })
function pickVictimEntry(entity: string, entries: readonly PersonaObjectEntry[], allowFallback: boolean): PersonaObjectEntry | undefined {
  if (entries.length === 0) return undefined
  if (entity) {
    const exact = entries.find(e => canonicalEntity(e.entityKind) === entity && PRIMARY_ID_KEYS.has(normKey(e.fieldName))) ?? entries.find(e => canonicalEntity(e.entityKind) === entity || canonicalEntity(normKey(e.fieldName).replace(/id$/, '')) === entity)
    if (exact) return exact
  }
  return allowFallback ? (entries.find(e => PRIMARY_ID_KEYS.has(normKey(e.fieldName))) ?? entries[0]) : undefined
}

export interface PlanProtocolMatrixSlotsInput {
  readonly sdlOperations: readonly GraphqlSdlOperation[]; readonly routes: readonly GridRoute[]; readonly victimEntries: readonly PersonaObjectEntry[]; readonly victimTenant: string
  readonly crossAttacker: MatrixSweepPersona | undefined; readonly intraActor: MatrixSweepPersona | undefined; readonly policyLeads?: readonly MissingRoleGuardLead[]; readonly obligations?: readonly DataAccessObligation[]
  readonly exemplars?: readonly WireExemplar[]; readonly runtimeServerActions?: readonly RuntimeServerAction[]; readonly discoveredServerActions?: readonly RuntimeServerAction[]
  readonly serverActionShapes?: readonly ServerActionParamShape[]; readonly attackerEntries?: readonly PersonaObjectEntry[]
  readonly slots: MatrixSweepSlot[]; readonly slotScores?: Map<string, number> // out: structural score per pushed slotId (plan-level stratified order)
}
export type ProtocolSlotSurfaceInput = Omit<PlanProtocolMatrixSlotsInput, 'slots' | 'slotScores'>
/** One structurally ranked protocol slot; `stratum` = `(transport, effectKind)` equivalence class. */
export interface ProtocolSlotCandidate { readonly slot: MatrixSweepSlot; readonly score: number; readonly stratum: string }
interface SlotFeatures { readonly ledgerMatch?: boolean; readonly idEvidence?: boolean; readonly premise?: boolean; readonly fanIn?: number }
export interface SlotRankKey { readonly tier: number; readonly stratum: string; readonly score: number; readonly tieKey: string }
const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
export const slotEffectKind = (s: MatrixSweepSlot): 'mutate' | 'param_read' | 'read' => (s.request.transport === 'graphql' ? s.request.operationKey.includes('#gql:mutation:') : s.request.transport === 'next-action' || MUTATING_METHODS.has(s.request.method.toUpperCase())) ? 'mutate' : (s.request.idSlot || s.kind === 'cross_tenant_primary_id') ? 'param_read' : 'read'
export const slotStratum = (s: MatrixSweepSlot): string => `${s.request.transport}|${slotEffectKind(s)}`
/** Structural priority (zero domain nouns): mutating op > parameterized read > parameterless read, + id/FK carriage, live ledger entity, explicit premise; x model/guard fan-in blast radius `1 + 0.2 log2(1 + fanIn)`. */
export function structuralSlotScore(s: MatrixSweepSlot, f: SlotFeatures = {}): number {
  const eff = slotEffectKind(s), base = (eff === 'mutate' ? 3 : eff === 'param_read' ? 2 : 1) + ((f.idEvidence ?? Boolean(s.request.idSlot || s.request.mutationFields?.length)) ? 1 : 0)
    + ((f.ledgerMatch ?? Boolean(s.victimPersona)) ? 1 : 0) + ((f.premise ?? s.reason.startsWith('white-box policy lead ')) ? 1 : 0)
  return base * (1 + 0.2 * Math.log2(1 + Math.max(0, f.fanIn ?? 0)))
}
/** Lossless stratified order: tiers ascending; per tier, score-sorted strata (stable `tieKey`) interleave by `score * (1 + taken)^-0.5` so no protocol starves. Yields every item once. */
export function* stratifiedSlotOrder<T>(items: readonly T[], keyOf: (item: T) => SlotRankKey): Generator<T> {
  const keyed = items.map(item => ({ item, k: keyOf(item) }))
  for (const tier of [...new Set(keyed.map(e => e.k.tier))].sort((a, b) => a - b)) {
    const strata = new Map<string, Array<{ item: T; k: SlotRankKey }>>()
    for (const e of keyed) if (e.k.tier === tier) { const q = strata.get(e.k.stratum); if (q) q.push(e); else strata.set(e.k.stratum, [e]) }
    const queues = [...strata.entries()].sort(([a], [b]) => cmpStr(a, b)).map(([, q]) => ({ q: q.sort((a, b) => b.k.score - a.k.score || cmpStr(a.k.tieKey, b.k.tieKey)), i: 0 }))
    for (let left = queues.reduce((n, s) => n + s.q.length, 0); left > 0; left -= 1) {
      let best = 0, bestVal = -Infinity
      for (let j = 0; j < queues.length; j += 1) { const s = queues[j]!; if (s.i < s.q.length && s.q[s.i]!.k.score / Math.sqrt(1 + s.i) > bestVal) { best = j; bestVal = s.q[s.i]!.k.score / Math.sqrt(1 + s.i) } }
      const s = queues[best]!; yield s.q[s.i++]!.item
    }
  }
}
/** Lossless streaming generator: yields 100% of eligible GraphQL / tRPC / Next-Action / REST+tRPC FK-create slots (with structural score + stratum) in priority order; zero count caps. */
export function* generateProtocolMatrixSlots(input: ProtocolSlotSurfaceInput): Generator<ProtocolSlotCandidate> {
  yield* stratifiedSlotOrder(collectProtocolSlotCandidates(input), c => ({ tier: 0, stratum: c.stratum, score: c.score, tieKey: `${c.slot.request.operationKey}\u0000${c.slot.slotId}` }))
}
/** Plan every eligible protocol slot (GraphQL SDL, tRPC `/api/trpc/` + `/trpc/`, Next.js Server Actions, FK creates) in structural priority order; never drops. */
export function planProtocolMatrixSlots(input: PlanProtocolMatrixSlotsInput): void { for (const c of generateProtocolMatrixSlots(input)) { input.slots.push(c.slot); input.slotScores?.set(c.slot.slotId, c.score) } }
function collectProtocolSlotCandidates(input: ProtocolSlotSurfaceInput): ProtocolSlotCandidate[] {
  const { routes, victimEntries, victimTenant, crossAttacker, intraActor } = input, out: ProtocolSlotCandidate[] = []
  const add = (slot: MatrixSweepSlot, f: SlotFeatures): void => { out.push({ slot, score: structuralSlotScore(slot, f), stratum: slotStratum(slot) }) }
  const pushIntra = (slotId: string, request: MatrixSweepRequest, requiredRole: string, reason: string, f: SlotFeatures): void => add({ slotId, kind: 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla', attackerPersona: intraActor!.persona, victimPersona: null, attackerTenant: victimTenant, victimTenant, request, canaryRole: 'none', requiresExplicitPremise: true, requiredRole, reason }, f)
  const pushRead = (slotId: string, entry: PersonaObjectEntry, request: MatrixSweepRequest, reason: string, f: SlotFeatures): void => add({ slotId, kind: 'cross_tenant_primary_id', oracleId: 'tenancy_canary', mode: 'read', attackerPersona: crossAttacker!.persona, victimPersona: entry.ownerPersona.trim() || null, attackerTenant: crossAttacker!.tenant, victimTenant, request, canaryRole: 'victim_seed', requiresExplicitPremise: false, requiredRole: null, reason }, f)
  const sdlUnique = new Map<string, GraphqlSdlOperation>() // deterministic first-wins on (type, field, file, line): permutation-invariant
  for (const op of [...input.sdlOperations].sort((a, b) => cmpStr(`${a.type}:${a.field}\u0000${a.file}`, `${b.type}:${b.field}\u0000${b.file}`) || a.line - b.line)) { const k = `${op.type}:${op.field}`; if (!sdlUnique.has(k)) sdlUnique.set(k, op) }
  const sortedSdl = [...sdlUnique.values()], fanSets = new Map<string, Set<string>>()
  const noteFan = (entity: string, opKey: string): void => { if (entity) { const s = fanSets.get(entity) ?? new Set<string>(); s.add(opKey); fanSets.set(entity, s) } }
  for (const op of sortedSdl) noteFan(graphqlEntityFromField(op.field), `gql:${op.type}:${op.field}`)
  for (const r of routes) if (!r.isAuthInfra) noteFan(leafEntityOfPath(r.pathTemplate), `${r.method.toUpperCase()} ${r.pathTemplate}`)
  for (const o of input.obligations ?? []) noteFan(canonicalEntity(o.model), `obl:${o.id}`)
  const fanOf = (entity: string): number => Math.max(0, (fanSets.get(entity)?.size ?? 0) - 1) // model fan-in: OTHER operations touching the same entity
  if (crossAttacker && victimEntries.length > 0) {
    for (const op of sortedSdl) {
      const cls = op.type === 'Query' ? classifyGraphqlQuery(op.field) : 'skip'; if (cls === 'skip' || cls === 'viewer' || cls === 'list') continue
      const entity = graphqlEntityFromField(op.field), matched = cls === 'generic_id' ? undefined : pickVictimEntry(entity, victimEntries, false), entry = matched ?? pickVictimEntry('', victimEntries, true); if (!entry) continue
      const gqlPath = resolveGraphqlPath(op, routes), bodyObj = buildGraphqlReadBody(op.field, entry.resourceId)
      const dec = decodeProtocolRequest({ method: 'POST', path: gqlPath, headers: { 'content-type': 'application/json' }, body: bodyObj })
      pushRead(`cross_tenant_primary_id:gql:${crossAttacker.persona}:${op.field}:${entry.resourceId}`, entry, { transport: dec.transport, method: 'POST', path: gqlPath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, body: JSON.stringify(bodyObj), idSlot: { transport: 'graphql', location: 'body', fieldName: 'id', originalValue: entry.resourceId } }, `GraphQL SDL Query ${op.field} on ${gqlPath} with ${victimTenant} ${entry.entityKind} ${entry.resourceId}`, { ledgerMatch: Boolean(matched), idEvidence: cls === 'generic_id' || cls === 'explicit_id', fanIn: fanOf(entity) })
    }
  }
  if (intraActor) {
    for (const op of sortedSdl) {
      if (op.type !== 'Mutation' || !GQL_IDENT_RE.test(op.field) || AUTH_OP_SKIP_RE.test(op.field) || !PRIVILEGED_ROLE_OP_RE.test(op.field)) continue
      const entity = graphqlEntityFromField(op.field), matched = pickVictimEntry(entity, victimEntries, false), entry = matched ?? pickVictimEntry('', victimEntries, true), gqlPath = resolveGraphqlPath(op, routes), bodyObj = buildGraphqlMutationBody(op.field, entry?.resourceId)
      const dec = decodeProtocolRequest({ method: 'POST', path: gqlPath, headers: { 'content-type': 'application/json' }, body: bodyObj })
      pushIntra(`intra_tenant_role_premise:gql:${op.field}`, { transport: dec.transport, method: 'POST', path: gqlPath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, body: JSON.stringify(bodyObj) }, 'owner', `GraphQL SDL privileged Mutation ${op.field} on ${gqlPath}`, { ledgerMatch: Boolean(matched), idEvidence: Boolean(entry), fanIn: fanOf(entity) })
    }
  }
  const sortedRoutes = [...routes].sort((a, b) => cmpStr(a.pathTemplate, b.pathTemplate) || cmpStr(a.method, b.method) || cmpStr(a.origin, b.origin)) // determinism only (never sliced)
  for (const r of sortedRoutes) {
    if (r.isAuthInfra) continue
    const parsed = parseTrpcRoute(r.pathTemplate); if (!parsed) continue
    const isMut = MUTATING_METHODS.has(r.method.toUpperCase()) || TRPC_MUTATE_ACTION_RE.test(parsed.action), entity = canonicalEntity(parsed.router || graphqlEntityFromField(parsed.action)), matched = pickVictimEntry(entity, victimEntries, false)
    if (!isMut && crossAttacker && victimEntries.length > 0) {
      if (TRPC_LIST_ONLY_RE.test(parsed.action) || !TRPC_BY_ID_READ_RE.test(parsed.action)) continue
      const entry = matched ?? pickVictimEntry('', victimEntries, true); if (!entry) continue
      const payload: Record<string, unknown> = { id: entry.resourceId, ...(!PRIMARY_ID_KEYS.has(normKey(entry.fieldName)) ? { [entry.fieldName]: entry.resourceId } : {}), ...trpcRouterIdKey(parsed.router, entry.resourceId) } // `envelope.get({ envelopeId })`
      const wirePath = `${parsed.prefix}/${parsed.procedure}?input=${encodeURIComponent(JSON.stringify({ json: payload }))}`, dec = decodeProtocolRequest({ method: 'GET', path: wirePath })
      pushRead(`cross_tenant_primary_id:trpc:${crossAttacker.persona}:${parsed.procedure}:${entry.resourceId}`, entry, { transport: dec.transport, method: 'GET', path: wirePath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, idSlot: { transport: 'trpc', location: 'query', fieldName: 'id', originalValue: entry.resourceId, superjson: true } }, `tRPC read procedure ${parsed.procedure} with ${victimTenant} ${entry.entityKind} ${entry.resourceId}`, { ledgerMatch: Boolean(matched), idEvidence: true, fanIn: fanOf(entity) })
    } else if (isMut && intraActor && PRIVILEGED_ROLE_OP_RE.test(parsed.procedure)) {
      const payload = buildPlausibleMutationFields(`${parsed.prefix}/${parsed.procedure}`, `POST ${parsed.prefix}/${parsed.procedure}`, victimEntries, { requiredRole: 'owner', leafEntity: entity, includeId: true, includeFallbackId: true })
      const bodyObj = { json: payload }, wirePath = `${parsed.prefix}/${parsed.procedure}`, dec = decodeProtocolRequest({ method: 'POST', path: wirePath, headers: { 'content-type': 'application/json' }, body: bodyObj })
      pushIntra(`intra_tenant_role_premise:trpc:${parsed.procedure}`, { transport: dec.transport, method: 'POST', path: wirePath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, body: JSON.stringify(bodyObj) }, 'owner', `tRPC privileged mutation ${parsed.procedure}`, { ledgerMatch: Boolean(matched), idEvidence: victimEntries.length > 0, fanIn: fanOf(entity) })
    }
  }

  // Next.js Server Actions (`POST <pageRoute>` with `Next-Action: <id>` and `Accept: text/x-component`).
  const mergedServerActions = mergeServerActions(input.runtimeServerActions, input.discoveredServerActions, getDiscoveredServerActions(routes))
  const shapeByName = new Map<string, ServerActionParamShape>((input.serverActionShapes ?? getServerActionShapes(routes)).map(s => [s.actionName.toLowerCase(), s]))
  const attackerEntries = input.attackerEntries ?? []
  const actionNameById = new Map<string, string>(mergedServerActions.filter(a => a.exportName?.trim()).map(a => [a.actionId.trim().toLowerCase(), a.exportName!.trim()]))
  const leadByActionKey = new Map<string, MissingRoleGuardLead>()
  for (const lead of input.policyLeads ?? []) {
    if (lead.nextActionId?.trim()) leadByActionKey.set(lead.nextActionId.trim().toLowerCase(), lead)
    if (lead.enclosingSymbol?.trim()) leadByActionKey.set(lead.enclosingSymbol.trim().toLowerCase(), lead)
  }
  if (intraActor) {
    const seenNa = new Set<string>()
    const addNextAction = (pagePath: string, actionId: string, label: string, requiredRole: string, reason: string, shape: ServerActionParamShape | undefined, lead: MissingRoleGuardLead | undefined): void => {
      const k = `${pagePath}|${actionId.toLowerCase()}`; if (seenNa.has(k)) return; seenNa.add(k)
      const headers = buildNextActionHeaders(actionId), body = hydrateServerActionBody(shape, victimEntries, attackerEntries, { mode: 'intra_rbac' }).body
      const dec = decodeProtocolRequest({ method: 'POST', path: pagePath, headers, body })
      pushIntra(`intra_tenant_role_premise:next-action:${label}:${actionId.slice(0, 12).toLowerCase()}`, { transport: dec.transport, method: 'POST', path: pagePath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, headers, body }, requiredRole, reason, { premise: Boolean(lead), idEvidence: Boolean(shape?.fkFields.length), fanIn: lead?.guardedSiblings.length ?? 0 })
    }
    for (const lead of [...(input.policyLeads ?? [])].sort((a, b) => cmpStr(a.id, b.id))) {
      const parsed = parseNextActionRouteHint(lead.routeHint, lead.nextActionId); if (!parsed) continue
      const actionLabel = actionNameById.get(parsed.actionId.toLowerCase()) ?? lead.enclosingSymbol
      addNextAction(parsed.pagePath, parsed.actionId, lead.enclosingSymbol, lead.requiredRoles[0] ?? 'owner', `white-box policy lead ${lead.id} (${lead.file}:${lead.line})`, shapeByName.get(actionLabel.toLowerCase()) ?? shapeByName.get(lead.enclosingSymbol.toLowerCase()), lead)
    }
    for (const a of [...mergedServerActions].sort((a, b) => cmpStr(a.actionId, b.actionId) || cmpStr(a.pagePath ?? '', b.pagePath ?? ''))) {
      const name = a.exportName?.trim() ?? '', id = a.actionId.trim(); if (!name || !id) continue
      const matchedLead = leadByActionKey.get(id.toLowerCase()) ?? leadByActionKey.get(name.toLowerCase())
      if (!matchedLead && !PRIVILEGED_ROLE_OP_RE.test(name)) continue
      const shape = shapeByName.get(name.toLowerCase()), pagePath = resolveNextActionPagePath(a, shape, routes)
      addNextAction(pagePath, id, name, matchedLead?.requiredRoles[0] ?? 'owner', matchedLead ? `white-box policy lead ${matchedLead.id} (${matchedLead.file}:${matchedLead.line})` : `Next.js Server Action ${name} (${pagePath})`, shape, matchedLead)
    }
  }
  if (crossAttacker && victimEntries.length > 0 && mergedServerActions.length > 0) {
    const seenNaFk = new Set<string>()
    for (const a of [...mergedServerActions].sort((a, b) => cmpStr(a.actionId, b.actionId) || cmpStr(a.pagePath ?? '', b.pagePath ?? ''))) {
      const name = a.exportName?.trim() ?? '', id = a.actionId.trim(); if (!name || !id) continue
      const repoShape = shapeByName.get(name.toLowerCase())
      if (!(repoShape ? repoShape.isMutating : isMutatingActionName(name))) continue
      const effectiveShape = repoShape ?? synthesizeBlackBoxActionShape(name, victimEntries); if (!effectiveShape || effectiveShape.fkFields.length === 0) continue
      const hydrated = hydrateServerActionBody(effectiveShape, victimEntries, attackerEntries, { mode: 'secondary_fk' })
      if (!hydrated.secondaryFkField || !hydrated.victimFkId) continue
      const fkEntry = resolveSecondaryFkValue(hydrated.secondaryFkField, victimEntries), pagePath = resolveNextActionPagePath(a, repoShape, routes)
      const dedupKey = `${pagePath}|${id.toLowerCase()}|${hydrated.secondaryFkField.toLowerCase()}`; if (seenNaFk.has(dedupKey)) continue; seenNaFk.add(dedupKey)
      const headers = buildNextActionHeaders(id), dec = decodeProtocolRequest({ method: 'POST', path: pagePath, headers, body: hydrated.body })
      add({
        slotId: `cross_tenant_secondary_fk:next-action:${crossAttacker.persona}:${name}:${hydrated.secondaryFkField}:${hydrated.victimFkId}`,
        kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'secondary_fk_write',
        attackerPersona: crossAttacker.persona, victimPersona: fkEntry?.ownerPersona.trim() || null, attackerTenant: crossAttacker.tenant, victimTenant,
        request: { transport: dec.transport, method: 'POST', path: pagePath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, headers, body: hydrated.body },
        canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant secondary-FK Next.js Server Action ${name} (secondaryFkField=${hydrated.secondaryFkField}, victimEntityKind=${hydrated.victimEntityKind ?? fkEntry?.entityKind ?? 'entity'}, victimFkId=${hydrated.victimFkId}) on POST ${pagePath}`,
      }, { ledgerMatch: Boolean(fkEntry), idEvidence: true, fanIn: fanOf(canonicalEntity(fkEntry?.entityKind ?? '')) })
    }
  }

  // REST & tRPC create mutations referencing a secondary FK (`projectId`, `team_id`, `teamId`, `organizationId`, etc.).
  if (crossAttacker && victimEntries.length > 0) {
    for (const r of sortedRoutes) {
      if (r.isAuthInfra) continue
      const clean = (r.pathTemplate.split('?')[0] ?? '').split('#')[0]?.trim() ?? ''; if (!clean.startsWith('/')) continue
      const parsedTrpc = parseTrpcRoute(clean)
      let wirePath: string | null = null, routeEntity = '', isApiTrpc = false, isTrpcCreate = false
      if (parsedTrpc) {
        if (!CREATE_ROUTE_ACTION_RE.test(parsedTrpc.action)) continue
        wirePath = `${parsedTrpc.prefix}/${parsedTrpc.procedure}`; isTrpcCreate = true; isApiTrpc = /^\/api\/trpc\//i.test(wirePath)
        routeEntity = canonicalEntity(parsedTrpc.router || graphqlEntityFromField(parsedTrpc.action))
      } else {
        if (r.method.toUpperCase() !== 'POST' || REST_CREATE_SKIP_RE.test(clean)) continue
        const segs = clean.split('/').filter(Boolean), last = segs[segs.length - 1] ?? ''
        if (!last || PARAM_TOKEN_RE.test(last) || GENERIC_SEG_RE.test(last)) continue
        wirePath = materializeMutatePath(clean, victimEntries); if (!wirePath) continue; routeEntity = canonicalEntity(last)
      }
      const fkPairs: Array<{ field: string; entry: PersonaObjectEntry }> = [], ledgerKeys = victimEntries.map(e => e.fieldName)
      const pushFk = (field: string): void => { const hit = !fkPairs.some(p => normKey(p.field) === normKey(field)) ? resolveSecondaryFkValue(field, victimEntries) : undefined; if (hit) fkPairs.push({ field, entry: hit }) }
      for (const o of input.obligations ?? []) if (o.kind === 'unverified_secondary_fk_binding' && (isTrpcCreate ? o.language === 'typescript' : !/\btrpc\b/i.test(o.file)) && canonicalEntity(o.model) === routeEntity) for (const f of o.secondaryFkFields) pushFk(normalizeSecondaryFkField(f, { language: o.language, isTrpc: isTrpcCreate, existingKeys: ledgerKeys }))
      let sawPostEx = false
      for (const ex of input.exemplars ?? []) {
        if (ex.method.toUpperCase() !== 'POST' || ex.pathTemplate !== clean) continue
        sawPostEx = true
        const s = ex.redactedBodySkeleton?.jsonShape, rec = s && typeof s === 'object' && !Array.isArray(s) ? (s as Record<string, unknown>) : null
        const inner = rec?.json && typeof rec.json === 'object' && !Array.isArray(rec.json) ? (rec.json as Record<string, unknown>) : rec
        if (inner) for (const k of Object.keys(inner)) if (SECONDARY_FK_ALLOWED_NORM.has(normKey(k))) pushFk(k)
      }
      const evidenced = fkPairs.length > 0 // obligation / observed-exemplar FK (structural premise) vs. parent-entity guess
      if (fkPairs.length === 0 && !sawPostEx) {
        const cleanLower = clean.toLowerCase()
        const orderedParents = [...SECONDARY_FK_PARENT_PRIORITY].sort(([a], [b]) =>
          (cleanLower.includes(b) ? 1 : 0) - (cleanLower.includes(a) ? 1 : 0))
        for (const [parentEntity, defaultField] of orderedParents) {
          if (parentEntity === routeEntity) continue
          const fkEntry = victimEntries.find(e => SECONDARY_FK_ALLOWED_NORM.has(normKey(e.fieldName)) && canonicalEntity(e.fieldName.replace(/_?id$/i, '')) === parentEntity)
          if (fkEntry) { fkPairs.push({ field: fkEntry.fieldName, entry: fkEntry }); break }
          const pHit = pickVictimEntry(parentEntity, victimEntries, false)
          if (pHit) { fkPairs.push({ field: defaultField, entry: pHit }); break }
        }
      }
      const chosen = fkPairs[0]; if (!chosen) continue
      const payload = buildPlausibleMutationFields(wirePath, `POST ${clean}`, victimEntries, { mutationFields: [chosen.field] })
      payload[chosen.field] = chosen.entry.resourceId
      const bodyObj = isApiTrpc ? { json: payload } : payload, dec = decodeProtocolRequest({ method: 'POST', path: wirePath, headers: { 'content-type': 'application/json' }, body: bodyObj })
      add({
        slotId: `cross_tenant_secondary_fk:create:${crossAttacker.persona}:${wirePath}:${chosen.field}:${chosen.entry.resourceId}`,
        kind: 'cross_tenant_secondary_fk', oracleId: 'tenancy_canary', mode: 'write',
        attackerPersona: crossAttacker.persona, victimPersona: chosen.entry.ownerPersona.trim() || null, attackerTenant: crossAttacker.tenant, victimTenant,
        request: { transport: dec.transport, method: 'POST', path: wirePath, pathTemplate: dec.key.pathTemplate, operationKey: dec.operationKey, mutationFields: [chosen.field], body: JSON.stringify(bodyObj) },
        canaryRole: 'attacker_mutation', requiresExplicitPremise: false, requiredRole: null,
        reason: `cross-tenant secondary-FK ${isTrpcCreate ? 'tRPC' : 'REST'} create (${chosen.field}=${chosen.entry.resourceId}) on POST ${wirePath}`,
      }, { ledgerMatch: true, idEvidence: true, premise: evidenced, fanIn: fanOf(routeEntity) })
    }
  }
  return out
}

function leafEntityOfPath(pathTemplate: string): string {
  const parsedTrpc = parseTrpcRoute(pathTemplate)
  if (parsedTrpc) return canonicalEntity(parsedTrpc.router || graphqlEntityFromField(parsedTrpc.action))
  const segs = (stripLeadingMethod(pathTemplate).split('?')[0] ?? '').split('/').filter(Boolean)
  for (let i = segs.length - 1; i >= 0; i -= 1) {
    const seg = segs[i]!
    if (PARAM_TOKEN_RE.test(seg) || GENERIC_SEG_RE.test(seg) || /^[0-9]+$|^[0-9a-f]{8,}|(?:_|-)org(?:_|-)/i.test(seg)) continue
    return canonicalEntity(seg)
  }
  return ''
}
function buildPlausibleMutationFields(
  path: string, hint: string, victimEntries: readonly PersonaObjectEntry[],
  opts: { readonly requiredRole?: string | null; readonly mutationFields?: readonly string[]; readonly leafEntity?: string; readonly includeId?: boolean; readonly includeFallbackId?: boolean } = {},
): Record<string, unknown> {
  const body: Record<string, unknown> = {}, leafEntity = opts.leafEntity ?? leafEntityOfPath(path)
  if (opts.includeId && victimEntries.length > 0) {
    const hit = pickVictimEntry(leafEntity, victimEntries, opts.includeFallbackId === true)
    if (hit) { body.id = hit.resourceId; if (!PRIMARY_ID_KEYS.has(normKey(hit.fieldName))) body[hit.fieldName] = hit.resourceId }
  }
  for (const [re, entity, field] of PLAUSIBLE_LEDGER_FK_ENTITIES) { if (re.test(hint) && !(field in body)) { const hit = victimEntries.find(e => normKey(e.fieldName) === normKey(field)) ?? pickVictimEntry(entity, victimEntries, false); if (hit) body[field] = hit.resourceId } }
  for (const f of opts.mutationFields ?? []) { if (!(f in body)) { const hit = victimEntries.find(e => normKey(e.fieldName) === normKey(f)) ?? pickVictimEntry(canonicalEntity(f.replace(/id$/i, '')), victimEntries, false); if (hit) body[f] = hit.resourceId } }
  body.name = 'kovo_qa_probe'; let addedSpecific = false
  if (PLAUSIBLE_TITLE_OP_RE.test(hint)) { body.title = 'kovo_qa_probe'; addedSpecific = true }
  if (PLAUSIBLE_EMAIL_OP_RE.test(hint)) { body.email = 'kovo-qa-probe@example.test'; addedSpecific = true }
  if (PLAUSIBLE_ROLE_OP_RE.test(hint)) { body.role = opts.requiredRole || 'member'; addedSpecific = true }
  if (PLAUSIBLE_WEBHOOK_OP_RE.test(hint)) { body.url = 'https://kovo-qa.example.test/webhook'; addedSpecific = true }
  if (PLAUSIBLE_KEY_OP_RE.test(hint)) { body.label = 'kovo_qa_key'; addedSpecific = true }
  if (!addedSpecific) body.title = 'kovo_qa_probe'
  return body
}
export function buildPlausibleMutationBody(slot: MatrixSweepSlot, entries: readonly PersonaObjectEntry[]): Record<string, unknown> {
  const victimTenant = (slot.victimTenant ?? '').trim().toLowerCase().replace(/_/g, '-'), victimEntries = victimTenant ? entries.filter(e => e.tenant.trim().toLowerCase().replace(/_/g, '-') === victimTenant) : entries
  const method = slot.request.method.toUpperCase(), isTrpc = slot.request.transport === 'trpc' || isTrpcPath(slot.request.path), hint = `${slot.request.pathTemplate} ${slot.request.operationKey} ${slot.reason}`
  const leafEntity = leafEntityOfPath(slot.request.pathTemplate), leafHit = leafEntity ? pickVictimEntry(leafEntity, victimEntries, false) : undefined
  const includeId = isTrpc || method === 'PATCH' || method === 'PUT' || Boolean(leafHit && slot.request.path.includes(leafHit.resourceId))
  return buildPlausibleMutationFields(slot.request.pathTemplate, hint, victimEntries, { requiredRole: slot.requiredRole, ...(slot.request.mutationFields ? { mutationFields: slot.request.mutationFields } : {}), leafEntity, includeId, includeFallbackId: isTrpc })
}
function routeHintMatchesSlot(routeHint: string, slot: MatrixSweepSlot): boolean {
  const trimmed = routeHint.trim(), m = LEADING_METHOD_RE.exec(trimmed); if (m && m[1]!.toUpperCase() !== slot.request.method.toUpperCase()) return false
  const hintSegs = ((m ? m[2]!.trim() : trimmed).split('?')[0] ?? '').split('/').filter(Boolean), slotSegs = (slot.request.pathTemplate.split('?')[0] ?? '').trim().split('/').filter(Boolean)
  return hintSegs.length > 0 && hintSegs.length === slotSegs.length && hintSegs.every((seg, i) => PARAM_TOKEN_RE.test(seg) || PARAM_TOKEN_RE.test(slotSegs[i]!) || seg.toLowerCase() === slotSegs[i]!.toLowerCase())
}
export function isPolicyBackedDomainMutationSlot(slot: MatrixSweepSlot, policyLeads: readonly MissingRoleGuardLead[] | undefined): boolean {
  if (slot.request.transport === 'next-action' && (slot.reason.startsWith('white-box policy lead ') || PRIVILEGED_ROLE_OP_RE.test(slot.reason))) return true
  if (!POLICY_DOMAIN_MUTATION_RE.test(slot.request.operationKey)) return false
  if (slot.reason.startsWith('white-box policy lead ')) return true
  if (!policyLeads || policyLeads.length === 0) return false
  const slotSegs = (slot.request.pathTemplate.split('?')[0] ?? '').split('/').filter(Boolean)
  return policyLeads.some(lead => lead.routeHint ? routeHintMatchesSlot(lead.routeHint, slot) : canonicalEntity(lead.resource).length >= 3 && slotSegs.some(seg => canonicalEntity(seg) === canonicalEntity(lead.resource)))
}
export function buildProtocolSlotWireFallback(slot: MatrixSweepSlot, entries: readonly PersonaObjectEntry[]): { path: string; bodyObj?: unknown } {
  const method = slot.request.method.toUpperCase(); let path = slot.request.path
  if (slot.request.body !== undefined) { try { return { path, bodyObj: JSON.parse(slot.request.body) } } catch { return { path, bodyObj: slot.request.body } } }
  const victimTenant = (slot.victimTenant ?? '').trim().toLowerCase().replace(/_/g, '-'), victimEntries = victimTenant ? entries.filter(e => e.tenant.trim().toLowerCase().replace(/_/g, '-') === victimTenant) : entries
  const firstId = victimEntries.find(e => PRIMARY_ID_KEYS.has(normKey(e.fieldName)))?.resourceId ?? victimEntries[0]?.resourceId
  if (slot.request.transport === 'trpc' || isTrpcPath(path)) {
    if (method === 'GET') {
      const payload: Record<string, unknown> = firstId ? { id: firstId } : {}
      if (!path.includes('input=')) path = `${path}${path.includes('?') ? '&' : '?'}input=${encodeURIComponent(JSON.stringify({ json: payload }))}`
      return { path }
    }
    return { path, bodyObj: /^\/api\/trpc\//i.test(path) ? { json: buildPlausibleMutationBody(slot, entries) } : buildPlausibleMutationBody(slot, entries) }
  }
  if (slot.request.transport === 'graphql') {
    const hashIdx = slot.request.operationKey.indexOf('#gql:'), parts = hashIdx >= 0 ? slot.request.operationKey.slice(hashIdx + 5).split(':') : [], field = parts[1]?.split(',')[0] ?? ''
    if (GQL_IDENT_RE.test(field)) return { path, bodyObj: parts[0] === 'mutation' ? buildGraphqlMutationBody(field, firstId) : buildGraphqlReadBody(field, firstId ?? 'kovo_gql_id') }
  }
  return MUTATING_METHODS.has(method) && method !== 'DELETE' ? { path, bodyObj: buildPlausibleMutationBody(slot, entries) } : { path }
}

export interface GraphqlBaselineSeedSpec {
  readonly origin: string; readonly path: string; readonly field: string
  readonly operationKey: string; readonly body: string; readonly connectionRetryBody?: string; readonly prio: number
}

export function buildGraphqlBaselineSeedSpecs(sdlOperations: readonly GraphqlSdlOperation[], routes: readonly GridRoute[], allowedOrigins: ReadonlySet<string>): readonly GraphqlBaselineSeedSpec[] {
  if (sdlOperations.length === 0 || allowedOrigins.size === 0) return []
  const primaryByOrigin = new Map<string, string>(), metaByOrigin = new Map<string, string>()
  for (const r of routes) {
    const o = normOrigin(r.origin); if (!allowedOrigins.has(o) || r.isAuthInfra) continue
    const clean = r.pathTemplate.split('?')[0]?.trim() ?? ''
    if (!primaryByOrigin.has(o) && GQL_PATH_RE.test(clean)) primaryByOrigin.set(o, clean)
    if (!metaByOrigin.has(o) && GQL_METADATA_PATH_RE.test(clean)) metaByOrigin.set(o, clean)
  }
  const origins = primaryByOrigin.size > 0 || metaByOrigin.size > 0 ? [...new Set([...primaryByOrigin.keys(), ...metaByOrigin.keys()])].sort() : [[...allowedOrigins].sort()[0]!]
  const specs: GraphqlBaselineSeedSpec[] = [], seen = new Set<string>(), fan = new Map<string, Set<string>>() // model fan-in: SDL ops sharing the list's entity
  for (const op of sdlOperations) { const e = graphqlEntityFromField(op.field), f = fan.get(e) ?? new Set<string>(); f.add(`${op.type}:${op.field}`); fan.set(e, f) }
  for (const op of [...sdlOperations].sort((a, b) => cmpStr(a.field, b.field) || cmpStr(a.file, b.file))) {
    if (op.type !== 'Query') continue; const cls = classifyGraphqlQuery(op.field); if (cls !== 'viewer' && cls !== 'list') continue
    const isMeta = op.file.toLowerCase().includes('metadata')
    for (const origin of origins) {
      const path = (isMeta && metaByOrigin.get(origin)) || primaryByOrigin.get(origin) || metaByOrigin.get(origin) || '/graphql'
      const operationKey = `POST ${path}#gql:query:${op.field}`, dedup = `${origin} ${operationKey}`; if (seen.has(dedup)) continue; seen.add(dedup)
      const opName = `MatrixSeed_${op.field}`, body = JSON.stringify({ query: `query ${opName} { ${op.field} { id } }`, operationName: opName, variables: {} })
      const connectionRetryBody = cls === 'list' ? JSON.stringify({ query: `query ${opName}Conn { ${op.field} { edges { node { id } } } }`, operationName: `${opName}Conn`, variables: {} }) : undefined
      specs.push({ origin, path, field: op.field, operationKey, body, ...(connectionRetryBody ? { connectionRetryBody } : {}), prio: cls === 'viewer' ? 0 : 1 + 1 / (1 + (fan.get(graphqlEntityFromField(op.field))?.size ?? 1)) })
    }
  }
  return specs.sort((a, b) => a.prio - b.prio || cmpStr(a.field, b.field) || cmpStr(a.origin, b.origin)) // lossless: run deadline / shouldStop governs how many execute
}
export interface NestedCollectionTemplate { readonly origin: string; readonly template: string; readonly entityKind: string }
export function extractNestedCollectionTemplates(routes: readonly GridRoute[], allowedOrigins: ReadonlySet<string>): readonly NestedCollectionTemplate[] {
  const out: NestedCollectionTemplate[] = [], seen = new Set<string>()
  for (const r of routes) {
    if (r.isAuthInfra || r.method.toUpperCase() !== 'GET') continue
    const origin = normOrigin(r.origin), clean = r.pathTemplate.split('?')[0]?.trim() ?? ''
    if (!allowedOrigins.has(origin) || !clean.startsWith('/') || clean.includes('*') || !SEED_NESTED_API_RE.test(clean) || SEED_NESTED_SKIP_RE.test(clean) || !PARAM_TOKEN_RE.test(clean)) continue
    const segs = clean.split('/').filter(Boolean); if (segs.length < 3) continue
    const colSegs = PARAM_TOKEN_RE.test(segs[segs.length - 1]!) ? segs.slice(0, -1) : segs, paramCount = colSegs.filter(s => PARAM_TOKEN_RE.test(s)).length, lastCol = colSegs[colSegs.length - 1]!
    if (paramCount < 1 || paramCount > 2 || PARAM_TOKEN_RE.test(lastCol) || GENERIC_SEG_RE.test(lastCol)) continue
    const template = `/${colSegs.join('/')}`, key = `${origin} ${template}`; if (!seen.has(key)) { seen.add(key); out.push({ origin, template, entityKind: canonicalEntity(lastCol) }) }
  }
  return out.sort((a, b) => a.template.localeCompare(b.template) || a.origin.localeCompare(b.origin))
}
export const READABLE_SECONDARY_FK_FIELDS: ReadonlySet<string> = new Set(['environmentid', 'projectid', 'organizationid', 'orgid', 'surveyid', 'workspaceid', 'teamid', 'documentid', 'folderid', 'accountid'])
const REST_STATIC_READ_SKIP_RE = /(?:^|\/)(?:auth|login|logout|signin|signout|signup|session|me|self|profile|health|ping|metrics|version|csrf|public|_next|assets|static)(?:\/|$)/i
const SEED_API_PREFIX_RE = /^\/(?:api|v\d+|trpc|rest)(?:\/|$)/i
const SEED_HIGH_VALUE_RE = /(?:^|[._/-])(?:list|all|index|get|find|me|viewer|org|orgs|organization|organizations|team|teams|workspace|workspaces|project|projects|document|documents|survey|surveys|item|items|user|users|member|members|environment|environments|company|companies|people|person|task|tasks|note|notes|opportunity|opportunities|template|templates|webhook|webhooks|role|roles|apikey|apikeys)(?:$|[._/-])/i
const SEED_TRPC_MUTATE_RE = /(?:^|[._/-])(?:create|delete|remove|update|set|add|invite|revoke|rotate|logout|signout|mutate|archive|destroy)(?:$|[._/-])/i
const SEED_SKIP_PATH_RE = /(?:^\/(?:_next|assets|static|favicon|robots\.txt|sitemap|login|logout|signin|signout|signup|auth\/)|\.(?:js|mjs|cjs|css|map|png|jpg|jpeg|gif|svg|ico|webp|woff|woff2|ttf|eot)$)/i
const SEED_SESSION_ALLOW_RE = /^\/(?:api\/(?:v\d+\/)?)?(?:auth\/session|me)$/i
const SEED_TRPC_EMPTY_INPUT = '?input=%7B%22json%22%3A%7B%7D%7D'
const REDIRECT_AUTH_PATH_RE = /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|logout|signout|auth|api\/auth|oauth)(?:\/|\?|$)/i
export function isEntityBearingRestReadExemplar(exemplar: WireExemplar, victimEntries: readonly PersonaObjectEntry[]): boolean {
  const cleanPath = (exemplar.path.split('?')[0] ?? '/').trim() || '/'
  if (cleanPath === '/' || PARAM_TOKEN_RE.test(cleanPath) || REST_STATIC_READ_SKIP_RE.test(cleanPath)) return false
  if (PARAM_TOKEN_RE.test(exemplar.pathTemplate) && cleanPath !== exemplar.pathTemplate) return true
  const segs = cleanPath.split('/').filter(Boolean); return segs.length >= 2 && victimEntries.some(e => e.resourceId.length >= 4 && segs.includes(e.resourceId))
}
export function seedDeniedPrefixOf(origin: string, path: string): string | null {
  const segs = (path.split('?')[0] ?? path).trim().split('/').filter(Boolean)
  return segs.length >= 3 ? `${origin} /${segs.slice(0, 3).join('/').toLowerCase()}` : null
}
function headerCI(headers: Readonly<Record<string, string>> | undefined, name: string): string | undefined {
  if (!headers) return undefined; const target = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === target && v.trim()) return v.trim()
  return undefined
}
export function harvestSeedRedirectIds(ledger: PersonaObjectLedger | null | undefined, origin: string, ownerPersona: string, res: MatrixSweepHttpResponse): number {
  if (!ledger || res.status < 200 || res.status >= 400) return 0
  if (res.status >= 300) { const loc = headerCI(res.headers, 'location') ?? headerCI(res.headers, 'x-nextjs-redirect'); return loc ? ledger.ingestRedirectOrPathIds({ origin, urlOrPath: loc, ownerPersona, status: res.status }).length : 0 }
  const finalTarget = res.finalUrl ?? headerCI(res.headers, 'content-location')
  let count = finalTarget ? ledger.ingestRedirectOrPathIds({ origin, urlOrPath: finalTarget, ownerPersona, status: res.status }).length : 0
  if ((!finalTarget || !REDIRECT_AUTH_PATH_RE.test(finalTarget)) && res.redirectPaths?.length) for (const rp of res.redirectPaths) count += ledger.ingestRedirectOrPathIds({ origin, urlOrPath: rp, ownerPersona, status: res.status }).length
  return count
}
function parentCollectionPath(pathTemplate: string): { path: string; entityKind: string } | null {
  const clean = pathTemplate.split('?')[0]?.trim() ?? ''; if (!PARAM_TOKEN_RE.test(clean) || !SEED_API_PREFIX_RE.test(clean)) return null
  const segs = clean.split('/').filter(Boolean); if (segs.length < 2 || !PARAM_TOKEN_RE.test(segs[segs.length - 1]!)) return null
  const parentSegs = segs.slice(0, -1), last = parentSegs[parentSegs.length - 1]!.toLowerCase()
  return parentSegs.some(s => PARAM_TOKEN_RE.test(s)) || GENERIC_SEG_RE.test(last) ? null : { path: `/${parentSegs.join('/')}`, entityKind: last.replace(/s$/, '') }
}

export function collectBaselineSeedCandidates(
  routes: readonly GridRoute[], allowed: ReadonlySet<string>, alreadySeeded: ReadonlySet<string>,
  victimLedgerKinds: ReadonlySet<string>, hasLedger: boolean,
): { candidates: Array<{ origin: string; path: string; prio: number }>; seen: Set<string> } {
  const candidates: Array<{ origin: string; path: string; prio: number }> = [], seen = new Set<string>()
  const push = (origin: string, path: string, prio: number): void => {
    const key = `${origin} ${path.split('?')[0] ?? path}`; if (seen.has(key) || alreadySeeded.has(key)) return
    seen.add(key); candidates.push({ origin, path, prio })
  }
  for (const r of routes) {
    const origin = r.origin.trim().toLowerCase(), path = r.pathTemplate.split('?')[0]?.trim() ?? '', method = r.method.toUpperCase()
    const isReadOnlySession = method === 'GET' && SEED_SESSION_ALLOW_RE.test(path)
    if (!allowed.has(origin) || !path.startsWith('/') || path.includes('*') || (!isReadOnlySession && (r.isAuthInfra || SEED_SKIP_PATH_RE.test(path)))) continue
    if (method === 'GET' && !PARAM_TOKEN_RE.test(path)) {
      if (path === '/') { if (!hasLedger && routes.length === 1) push(origin, path, 4); continue }
      if (isTrpcPath(path) && SEED_TRPC_MUTATE_RE.test(path)) continue
      const isApi = SEED_API_PREFIX_RE.test(path)
      push(origin, isTrpcPath(path) ? `${path}${SEED_TRPC_EMPTY_INPUT}` : path, isReadOnlySession ? 0 : isApi ? (SEED_HIGH_VALUE_RE.test(path) ? 0 : 1) : 3)
    } else if (method === 'GET') {
      const parent = parentCollectionPath(path); if (parent && !victimLedgerKinds.has(parent.entityKind)) push(origin, parent.path, 2)
    }
  }
  candidates.sort((a, b) => a.prio - b.prio || a.path.localeCompare(b.path) || a.origin.localeCompare(b.origin))
  return { candidates, seen }
}

// V11 Protocol-Aware ID Slot Inference & Victim-ID Substitution (REST, tRPC, GraphQL, Next-Action)
const ID_SLOT_KEY_RE = /^(?:id|_id|uuid|guid|uid|cuid|ulid|[a-z][a-z0-9]*(?:Id|_id|Uuid|_uuid))$/
const isPlainObj = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === 'object' && !Array.isArray(v))
const isSuperJsonEnv = (v: unknown): v is { json: unknown; meta?: unknown } => isPlainObj(v) && 'json' in v && Object.keys(v).every(k => k === 'json' || k === 'meta')
const isBatchObj = (v: unknown): v is Record<string, unknown> => isPlainObj(v) && Object.keys(v).length > 0 && Object.keys(v).every(k => /^\d+$/.test(k))
const decodeSegSafe = (s: string): string => { try { return decodeURIComponent(s) } catch { return s } }
const parseJsonSafe = (raw?: string): unknown => { if (!raw) return undefined; const t = raw.trim(); if (!t) return undefined; try { return JSON.parse(t) } catch { return undefined } }

function findFirstIdLeaf(node: unknown, opts: { wantVal?: string; wantKey?: string; ledgerIds?: ReadonlySet<string> }, depth = 0): { fieldName: string; value: string } | undefined {
  if (depth > 6 || !isPlainObj(node)) return undefined
  if (opts.wantVal) for (const [k, v] of Object.entries(node)) { if ((typeof v === 'string' || typeof v === 'number') && String(v) === opts.wantVal) return { fieldName: k, value: String(v) }; const sub = findFirstIdLeaf(v, opts, depth + 1); if (sub) return sub }
  if (opts.ledgerIds?.size) for (const [k, v] of Object.entries(node)) { if ((typeof v === 'string' || typeof v === 'number') && opts.ledgerIds.has(String(v))) return { fieldName: k, value: String(v) }; const sub = findFirstIdLeaf(v, opts, depth + 1); if (sub) return sub }
  if (opts.wantKey) for (const [k, v] of Object.entries(node)) { if (normKey(k) === normKey(opts.wantKey) && (typeof v === 'string' || typeof v === 'number') && String(v).trim()) return { fieldName: k, value: String(v) }; const sub = findFirstIdLeaf(v, opts, depth + 1); if (sub) return sub }
  for (const [k, v] of Object.entries(node)) { if (ID_SLOT_KEY_RE.test(k) && (typeof v === 'string' || typeof v === 'number') && String(v).trim()) return { fieldName: k, value: String(v) }; const sub = findFirstIdLeaf(v, opts, depth + 1); if (sub) return sub }
  return undefined
}
function replaceIdInRecord(node: Record<string, unknown>, fieldName: string, originalValue: string, victimId: string): boolean {
  const walkExact = (cur: unknown, d: number): boolean => {
    if (d > 6 || !isPlainObj(cur)) return false; let hit = false
    for (const [k, v] of Object.entries(cur)) {
      if ((typeof v === 'string' || typeof v === 'number') && String(v) === originalValue) { cur[k] = victimId; hit = true }
      else if (isPlainObj(v) && walkExact(v, d + 1)) hit = true
    }
    return hit
  }
  if (originalValue && walkExact(node, 0)) return true
  const walkKey = (cur: unknown, matchFn: (k: string) => boolean, d: number): boolean => {
    if (d > 6 || !isPlainObj(cur)) return false
    for (const [k, v] of Object.entries(cur)) {
      if (matchFn(k) && (typeof v === 'string' || typeof v === 'number' || v === null)) { cur[k] = victimId; return true }
      if (isPlainObj(v) && walkKey(v, matchFn, d + 1)) return true
    }
    return false
  }
  return (fieldName ? walkKey(node, k => normKey(k) === normKey(fieldName), 0) : false) || walkKey(node, k => ID_SLOT_KEY_RE.test(k), 0)
}
function replaceTrpcPayload(node: unknown, fieldName: string, originalValue: string, victimId: string, allowInject: boolean): { ok: boolean; value: unknown } {
  if (Array.isArray(node)) {
    let hit = false; const next = node.map(item => { const r = replaceTrpcPayload(item, fieldName, originalValue, victimId, allowInject); if (r.ok) hit = true; return r.value })
    return { ok: hit, value: next }
  }
  if (isBatchObj(node)) {
    let hit = false; for (const k of Object.keys(node)) { const r = replaceTrpcPayload(node[k], fieldName, originalValue, victimId, allowInject); if (r.ok) { node[k] = r.value; hit = true } }
    return { ok: hit, value: node }
  }
  if (isSuperJsonEnv(node)) {
    const inner = replaceTrpcPayload(node.json, fieldName, originalValue, victimId, allowInject)
    if (inner.ok) node.json = inner.value
    return { ok: inner.ok, value: node }
  }
  if (typeof node === 'string' || typeof node === 'number') return (originalValue ? String(node) === originalValue : (fieldName === 'input' || allowInject)) ? { ok: true, value: victimId } : { ok: false, value: node }
  if (isPlainObj(node)) {
    if (replaceIdInRecord(node, fieldName, originalValue, victimId)) return { ok: true, value: node }
    if (allowInject && fieldName && Object.keys(node).length === 0) { node[fieldName] = victimId; return { ok: true, value: node } }
  }
  return { ok: false, value: node }
}

/** Infer typed `MatrixSweepIdSlot` from protocol request metadata (`argSlots`, pathTemplate, tRPC/GraphQL/REST). */
export function inferIdSlotFromRequest(input: {
  readonly transport?: string; readonly method: string; readonly path: string; readonly pathTemplate?: string
  readonly body?: string; readonly decoded?: DecodedRequest; readonly originalValue?: string; readonly fieldName?: string
  readonly victimEntries?: readonly PersonaObjectEntry[]
}): MatrixSweepIdSlot | undefined {
  const [pathOnly = '/', qs = ''] = input.path.split('?'), method = input.method.toUpperCase()
  const transport = input.transport ?? input.decoded?.transport ?? (isTrpcPath(pathOnly) ? 'trpc' : (GQL_PATH_RE.test(pathOnly) || GQL_METADATA_PATH_RE.test(pathOnly)) ? 'graphql' : 'rest')
  const ledgerIds = input.victimEntries?.length ? new Set(input.victimEntries.map(e => e.resourceId)) : undefined
  const want = { ...(input.originalValue ? { wantVal: input.originalValue } : {}), ...(input.fieldName ? { wantKey: input.fieldName } : {}), ...(ledgerIds ? { ledgerIds } : {}) }
  if (transport === 'trpc' || isTrpcPath(pathOnly)) {
    const raw = method === 'GET' ? parseJsonSafe(new URLSearchParams(qs).get('input') ?? undefined) : parseJsonSafe(input.body)
    const unwrapped = isBatchObj(raw) ? raw['0'] : Array.isArray(raw) ? raw[0] : raw
    const superjson = isSuperJsonEnv(unwrapped), inner = superjson ? unwrapped.json : unwrapped
    const hit = findFirstIdLeaf(inner, want) ?? (typeof inner === 'string' && inner.trim() ? { fieldName: 'input', value: inner } : undefined)
    if (hit) return { transport: 'trpc', location: method === 'GET' ? 'query' : 'body', fieldName: hit.fieldName, originalValue: hit.value, superjson }
    return input.originalValue ? { transport: 'trpc', location: method === 'GET' ? 'query' : 'body', fieldName: input.fieldName || 'id', originalValue: input.originalValue, superjson } : undefined
  }
  if (transport === 'graphql' || GQL_PATH_RE.test(pathOnly) || GQL_METADATA_PATH_RE.test(pathOnly)) {
    const parsed = parseJsonSafe(input.body), env = Array.isArray(parsed) ? parsed[0] : parsed
    const vars = isPlainObj(env) && isPlainObj(env.variables) ? env.variables : (method === 'GET' ? parseJsonSafe(new URLSearchParams(qs).get('variables') ?? undefined) : undefined)
    const hit = findFirstIdLeaf(vars, want)
    if (hit) return { transport: 'graphql', location: method === 'GET' ? 'query' : 'body', fieldName: hit.fieldName, originalValue: hit.value }
    return input.originalValue ? { transport: 'graphql', location: 'body', fieldName: input.fieldName || 'id', originalValue: input.originalValue } : undefined
  }
  const segs = pathOnly.split('/').filter(Boolean), tplSegs = input.pathTemplate ? (stripLeadingMethod(input.pathTemplate).split('?')[0] ?? '').split('/').filter(Boolean) : []
  if (input.originalValue) {
    for (let i = segs.length - 1; i >= 0; i -= 1) if (decodeSegSafe(segs[i]!) === input.originalValue) {
      const m = tplSegs[i] ? PARAM_TOKEN_GLOBAL_RE.exec(tplSegs[i]!) : null; PARAM_TOKEN_GLOBAL_RE.lastIndex = 0
      return { transport: 'rest', location: 'path', fieldName: m?.[1] ?? m?.[2] ?? m?.[3] ?? input.fieldName ?? 'id', originalValue: input.originalValue, pathSegmentIndex: i }
    }
  }
  if (tplSegs.length === segs.length) {
    for (let i = tplSegs.length - 1; i >= 0; i -= 1) {
      PARAM_TOKEN_GLOBAL_RE.lastIndex = 0; const m = PARAM_TOKEN_GLOBAL_RE.exec(tplSegs[i]!)
      if (m) return { transport: 'rest', location: 'path', fieldName: m[1] ?? m[2] ?? m[3] ?? 'id', originalValue: decodeSegSafe(segs[i]!), pathSegmentIndex: i }
    }
  }
  if (qs) {
    const qObj: Record<string, string> = {}; for (const [k, v] of new URLSearchParams(qs)) qObj[k] = v
    const hit = findFirstIdLeaf(qObj, want); if (hit) return { transport: 'rest', location: 'query', fieldName: hit.fieldName, originalValue: hit.value }
  }
  const bHit = findFirstIdLeaf(parseJsonSafe(input.body), want)
  if (bHit) return { transport: transport === 'next-action' ? 'next-action' : 'rest', location: 'body', fieldName: bHit.fieldName, originalValue: bHit.value }
  return undefined
}

export interface SubstituteVictimIdInput {
  readonly method: string; readonly path: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string
  readonly transport?: string; readonly pathTemplate?: string; readonly idSlot?: MatrixSweepIdSlot; readonly victimId: string
}
export interface SubstituteVictimIdResult { readonly ok: boolean; readonly path: string; readonly body?: string; readonly substituted: boolean; readonly reason?: string }

/** Protocol-aware victim ID substitution across tRPC (GET/POST + superjson/batch), GraphQL (recursive variables), Next-Action, and REST (exact path segment/query/body). */
export function substituteVictimIdInRequest(input: SubstituteVictimIdInput): SubstituteVictimIdResult {
  const qIdx = input.path.indexOf('?'), pathOnly = qIdx >= 0 ? input.path.slice(0, qIdx) : input.path, qs = qIdx >= 0 ? input.path.slice(qIdx) : ''
  const method = input.method.toUpperCase(), slot = input.idSlot, fieldName = slot?.fieldName ?? '', origVal = slot?.originalValue ?? ''
  const transport = input.transport ?? slot?.transport ?? (isTrpcPath(pathOnly) ? 'trpc' : (GQL_PATH_RE.test(pathOnly) || GQL_METADATA_PATH_RE.test(pathOnly)) ? 'graphql' : (headerCI(input.headers, 'next-action') ? 'next-action' : 'rest'))
  const fail = (reason: string): SubstituteVictimIdResult => ({ ok: false, path: input.path, ...(input.body !== undefined ? { body: input.body } : {}), substituted: false, reason })

  if (transport === 'trpc' || isTrpcPath(pathOnly)) {
    if (method === 'GET') {
      const params = new URLSearchParams(qs.startsWith('?') ? qs.slice(1) : qs), rawIn = params.get('input'), parsed = parseJsonSafe(rawIn ?? undefined)
      if (parsed === undefined) return fail('trpc_get_missing_input')
      const res = replaceTrpcPayload(parsed, fieldName, origVal, input.victimId, Boolean(slot))
      if (!res.ok) return fail('trpc_get_no_id_field')
      params.set('input', JSON.stringify(res.value))
      return { ok: true, path: `${pathOnly}?${params.toString()}`, ...(input.body !== undefined ? { body: input.body } : {}), substituted: true }
    }
    const parsed = parseJsonSafe(input.body); if (parsed === undefined) return fail('trpc_post_missing_body')
    const res = replaceTrpcPayload(parsed, fieldName, origVal, input.victimId, Boolean(slot))
    return res.ok ? { ok: true, path: input.path, body: JSON.stringify(res.value), substituted: true } : fail('trpc_post_no_id_field')
  }
  if (transport === 'graphql' || GQL_PATH_RE.test(pathOnly) || GQL_METADATA_PATH_RE.test(pathOnly)) {
    const parsed = parseJsonSafe(input.body)
    if (parsed !== undefined) {
      const envs = Array.isArray(parsed) ? parsed : [parsed]; let changed = false
      for (const env of envs) {
        if (!isPlainObj(env)) continue
        if (isPlainObj(env.variables) && replaceIdInRecord(env.variables, fieldName, origVal, input.victimId)) { changed = true; continue }
        if (typeof env.query === 'string' && origVal && env.query.includes(JSON.stringify(origVal))) { env.query = env.query.split(JSON.stringify(origVal)).join(JSON.stringify(input.victimId)); changed = true }
      }
      return changed ? { ok: true, path: input.path, body: JSON.stringify(parsed), substituted: true } : fail('graphql_no_id_variable')
    }
    if (method === 'GET' && qs) {
      const params = new URLSearchParams(qs.slice(1)), vars = parseJsonSafe(params.get('variables') ?? undefined)
      if (isPlainObj(vars) && replaceIdInRecord(vars, fieldName, origVal, input.victimId)) { params.set('variables', JSON.stringify(vars)); return { ok: true, path: `${pathOnly}?${params.toString()}`, substituted: true } }
    }
    return fail('graphql_missing_body')
  }
  if (transport === 'next-action') {
    const parsed = parseJsonSafe(input.body); let changed = false
    if (Array.isArray(parsed)) {
      for (let i = 0; i < parsed.length; i += 1) {
        if ((typeof parsed[i] === 'string' || typeof parsed[i] === 'number') && origVal && String(parsed[i]) === origVal) { parsed[i] = input.victimId; changed = true }
        else if (isPlainObj(parsed[i]) && replaceIdInRecord(parsed[i] as Record<string, unknown>, fieldName, origVal, input.victimId)) changed = true
      }
      if (!changed && slot) { const idx = parsed.findIndex(x => typeof x === 'string' && x.trim().length > 0); if (idx >= 0) { parsed[idx] = input.victimId; changed = true } }
    } else if (isPlainObj(parsed)) changed = replaceIdInRecord(parsed, fieldName, origVal, input.victimId)
    return changed ? { ok: true, path: input.path, body: JSON.stringify(parsed), substituted: true } : fail('next_action_no_id_slot')
  }
  const segs = pathOnly.split('/').filter(Boolean), tplSegs = input.pathTemplate ? (stripLeadingMethod(input.pathTemplate).split('?')[0] ?? '').split('/').filter(Boolean) : []
  const replaceSeg = (idx: number): SubstituteVictimIdResult => { const next = [...segs]; next[idx] = encodeURIComponent(input.victimId); return { ok: true, path: `/${next.join('/')}${qs}`, ...(input.body !== undefined ? { body: input.body } : {}), substituted: true } }
  if (slot?.location === 'path' && slot.pathSegmentIndex !== undefined && slot.pathSegmentIndex >= 0 && slot.pathSegmentIndex < segs.length) {
    const idx = slot.pathSegmentIndex
    if (!origVal || decodeSegSafe(segs[idx]!) === origVal || (tplSegs.length === segs.length && PARAM_TOKEN_RE.test(tplSegs[idx]!))) return replaceSeg(idx)
  }
  if (origVal) for (let i = segs.length - 1; i >= 0; i -= 1) if (decodeSegSafe(segs[i]!) === origVal) return replaceSeg(i)
  if (tplSegs.length === segs.length) {
    const pIdxs: number[] = []; for (let i = 0; i < tplSegs.length; i += 1) if (PARAM_TOKEN_RE.test(tplSegs[i]!)) pIdxs.push(i)
    if (pIdxs.length > 0) {
      const named = fieldName ? pIdxs.find(i => { PARAM_TOKEN_GLOBAL_RE.lastIndex = 0; const m = PARAM_TOKEN_GLOBAL_RE.exec(tplSegs[i]!); return Boolean(m && normKey(m[1] ?? m[2] ?? m[3] ?? '') === normKey(fieldName)) }) : undefined
      return replaceSeg(named ?? pIdxs[pIdxs.length - 1]!)
    }
  }
  if (qs) {
    const params = new URLSearchParams(qs.slice(1)), entries = [...params.entries()]
    const qHit = (origVal ? entries.find(([, v]) => v === origVal)?.[0] : undefined) ?? (fieldName ? entries.find(([k]) => normKey(k) === normKey(fieldName))?.[0] : undefined) ?? entries.find(([k]) => ID_SLOT_KEY_RE.test(k))?.[0]
    if (qHit) { params.set(qHit, input.victimId); return { ok: true, path: `${pathOnly}?${params.toString()}`, ...(input.body !== undefined ? { body: input.body } : {}), substituted: true } }
  }
  const parsedBody = parseJsonSafe(input.body)
  if (isPlainObj(parsedBody) && replaceIdInRecord(parsedBody, fieldName, origVal, input.victimId)) return { ok: true, path: input.path, body: JSON.stringify(parsedBody), substituted: true }
  const normSegs = decodeProtocolRequest({ method, path: input.path }).key.pathTemplate.split('/').filter(Boolean)
  if (normSegs.length === segs.length) for (let i = normSegs.length - 1; i >= 0; i -= 1) if (PARAM_TOKEN_RE.test(normSegs[i]!)) return replaceSeg(i)
  return fail('rest_no_id_slot')
}

export function extractGraphqlRootAndSelection(query: string): { readonly rootField: string; readonly selection: string; readonly rawSelection: string } | null {
  const m = /\{\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*:\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*\{([^{}]+)\}/.exec(query)
  return m ? { rootField: m[1]!, selection: m[2]!.trim().replace(/\s+/g, ' '), rawSelection: m[2]! } : null
}
export function enrichGraphqlSelectionWithKeys(body: string, entityType: string, objKeys: readonly string[]): string | null {
  const parsed = parseJsonSafe(body); if (!isPlainObj(parsed) || typeof parsed.query !== 'string') return null
  const info = extractGraphqlRootAndSelection(parsed.query); if (!info) return null
  const curFields = new Set(info.selection.split(/\s+/).filter(Boolean))
  const extras = objKeys.filter(k => GQL_IDENT_RE.test(k) && !curFields.has(k) && k !== '__typename').slice(0, 6)
  if (extras.length === 0) return null
  const isGeneric = GQL_GENERIC_LOOKUP_RE.test(info.rootField), capType = entityType ? entityType[0]!.toUpperCase() + entityType.slice(1) : 'Object'
  const added = isGeneric ? `${info.selection} ... on ${capType} { ${extras.join(' ')} }` : `${info.selection} ${extras.join(' ')}`
  const needle = `{${info.rawSelection}}`, idx = parsed.query.indexOf(needle)
  if (idx < 0) return null
  return JSON.stringify({ ...parsed, query: `${parsed.query.slice(0, idx)}{ ${added} }${parsed.query.slice(idx + needle.length)}` })
}

/**
 * V10-P1 PersonaObjectLedger — run-wide, non-secret entity identifier registry across personas,
 * tenants, roles, and secondary foreign-key slots.
 *
 * Hydrates from:
 *   1. `Store.listResourceSamples(runId)` (`resource-harvest.ts`),
 *   2. captured browser `WireTemplateCatalog` exemplars, and
 *   3. live 200/201 HTTP responses (GraphQL, batched tRPC/SuperJSON, REST) at arbitrary nesting depth.
 *
 * Strict privacy invariant: never stores credentials, tokens, cookies, API keys, or secrets.
 */
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { isOpaqueResourceId, type ResourceSampleRow } from '../resource-harvest.ts'
import type { EntityHandleScope } from './engine-types.ts'
import {
  entityKindFromIdPrefix,
  entityKindFromKeyWith,
  extractRedirectPathEntities,
  firstEntityKindWith,
  ingestCapturedFrameWith,
  isOpTypeWord,
  isWrapperObjectKey,
  PersonaTenantHeaderTracker,
  singularizeEntity,
  type ListTenantHeadersOptions,
  type ObservedTenantHeader,
  type TenantHeaderSource,
} from './persona-tenant-headers.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import type { WireExemplar } from './wire-template-catalog.ts'

export type { ListTenantHeadersOptions, ObservedTenantHeader, TenantHeaderSource }

export type PersonaObjectMintSource = 'resource_harvest' | 'browser' | 'live_create'

export type PersonaRoleKind = 'owner' | 'member' | 'admin' | 'anon' | (string & {})

export interface PersonaObjectEntry {
  readonly resourceId: string
  readonly entityKind: string
  readonly ownerPersona: string
  readonly tenant: string
  readonly role: PersonaRoleKind
  readonly fieldName: string
  readonly mintSource: PersonaObjectMintSource
  readonly origin?: string
  readonly canaryMarker?: string
  readonly sampleReadTemplate?: string
  readonly sampleMutateTemplate?: string
  /** C11: `world_seed` for Stage 0.5 seeds, `proof_plan` for proof-compiler mints (absent => harvested). */
  readonly scope?: EntityHandleScope
}

export interface PersonaHint {
  readonly id: string
  readonly tenantId?: string | null
  readonly role?: string | null
  readonly privilegeTier?: string | null
}

export interface DeepExtractedEntityId {
  readonly resourceId: string
  readonly fieldName: string
  readonly entityKind: string
  readonly jsonPath: string
  readonly isSecondaryFk: boolean
}

export interface PersonaObjectQuery {
  readonly excludePersona?: string
  readonly ownerPersona?: string
  readonly entityKind?: string
  readonly fieldName?: string
  readonly sameTenantDifferentRole?: string | { readonly persona?: string; readonly tenant?: string; readonly role?: string }
  readonly secondaryFkOnly?: boolean
  readonly excludeAnon?: boolean
  readonly limit?: number
}

export interface LiveResponseIngestInput {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly ownerPersona: string
  readonly bodyText?: string
  readonly responseJson?: unknown
  readonly canaryMarker?: string
  readonly secrets?: readonly NamedSecret[]
}

export interface RedirectOrPathIngestInput {
  readonly origin: string
  readonly urlOrPath: string
  readonly ownerPersona: string
  readonly status?: number
  readonly secrets?: readonly NamedSecret[]
}

export const TENANT_CONTEXT_HEADER_RE = /^x-(?:team|org|organization|organisation|workspace|tenant|environment|project|account)-id$/i
export const MAX_TENANT_HEADERS_PER_PERSONA = 32
export const TENANT_HEADER_TO_ENTITY_KINDS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'x-team-id': ['team'], 'x-org-id': ['organization', 'organisation', 'org'],
  'x-organization-id': ['organization', 'organisation', 'org'], 'x-organisation-id': ['organisation', 'organization', 'org'],
  'x-workspace-id': ['workspace'], 'x-tenant-id': ['tenant'], 'x-environment-id': ['environment'], 'x-project-id': ['project'], 'x-account-id': ['account'],
})

const MAX_DEEP_DEPTH = 14
const MAX_VISITED_NODES = 512
const MAX_ARRAY_ITEMS = 24
const MAX_IDS_PER_PAYLOAD = 32
const DEFAULT_MAX_ENTRIES = 400
const MAX_PARSE_BYTES = 64 * 1024

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

const PRIMARY_ID_KEYS: ReadonlySet<string> = new Set(['id', '_id', 'uuid', 'guid', 'uid', 'cuid', 'ulid'])

/** High-value multi-tenant & hierarchical foreign-key slot names (normalized lowercase without separators). */
export const SECONDARY_FK_SLOTS: ReadonlySet<string> = new Set([
  'environmentid', 'segmentid', 'surveyid', 'organizationid', 'orgid', 'teamid', 'workspaceid',
  'projectid', 'documentid', 'accountid', 'tenantid', 'folderid', 'companyid', 'userid', 'memberid',
  'channelid', 'boardid', 'collectionid', 'spaceid', 'siteid', 'appid', 'formid', 'templateid',
  'webhookid', 'integrationid', 'datasetid', 'fileid', 'invoiceid', 'orderid', 'customerid',
  'subscriptionid', 'ticketid', 'issueid', 'repoid', 'repositoryid', 'pipelineid', 'deploymentid',
  'clusterid', 'vaultid', 'bucketid', 'recordid', 'entityid', 'parentid', 'ownerid', 'groupid',
])

const EXCLUDED_NON_ENTITY_ID_KEYS: ReadonlySet<string> = new Set([
  'requestid', 'traceid', 'correlationid', 'spanid', 'sessionid', 'tokenid', 'nonceid',
  'csrfid', 'xsrfid', 'clientsecret', 'webhooksecret', 'signingsecret',
])

const SECRET_KEY_FRAGMENT_RE = /(?:password|passwd|secret|token|apikey|api_key|cookie|authorization|bearer|jwt|private_key|signing_key|hmac|salt|csrf|xsrf|credential|signature)/i
const SECONDARY_FK_KEY_RE = /^(?:[a-z][a-zA-Z0-9]{1,36}Id|[a-z][a-z0-9_]{1,36}_id)$/
const SAFE_PATH_IDENT_RE = /^[A-Za-z0-9_-]{1,64}$/
const MUTATION_VERB_PREFIX_RE = /^(?:create|new|add|insert|update|edit|patch|upsert|get|fetch|find|load|read|list|delete|remove|archive|restore)([A-Z][A-Za-z0-9]*)$/

const GENERIC_PATH_SEGMENTS: ReadonlySet<string> = new Set([
  'api', 'v1', 'v2', 'v3', 'v4', 'rest', 'graphql', 'trpc', 'rpc', 'actions', 'create', 'new', 'list', 'get', 'update', 'delete',
])

const AUTH_REDIRECT_PATH_RE = /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|logout|signout|auth|api\/auth|oauth|register|forgot-password|reset-password|verify-email)(?:\/|$)/i

const normalizeKey = (raw: string): string => raw.toLowerCase().replace(/[_-]/g, '')
const entityKindFromKey = (key: string): string | null => entityKindFromKeyWith(key, MUTATION_VERB_PREFIX_RE)
const firstEntityKind = (parts: readonly string[], skip: (part: string) => boolean): string | null =>
  firstEntityKindWith(parts, GENERIC_PATH_SEGMENTS, entityKindFromKey, skip)

function entityKindFromPath(path?: string): string | null {
  const segs = (path?.split('?')[0]?.split('#')[0] ?? '').split('/').filter(Boolean)
  for (let i = segs.length - 1; i >= 0; i -= 1) {
    const kind = firstEntityKind(segs[i]!.split('.'), part => part.startsWith(':') || isOpaqueResourceId(part))
    if (kind) return kind
  }
  return null
}
/** Multiplexed opId prefix (`gql:mutation:`, `graphql:`, `trpc:`, `jsonrpc:`, `msg:`) + operation-type words naming no entity. */
const OP_ID_PREFIX_RE = /^(?:gql|graphql|trpc|jsonrpc|msg|next-action)(?::(?:query|mutation|subscription))?:/i
/** Entity named by one procedure / operation (`createInvoice`, `Mutation.createInvoice`, `invoice.get` -> `invoice`). */
const procedureEntityKind = (proc: string): string | null =>
  firstEntityKind(
    proc.trim().replace(OP_ID_PREFIX_RE, '').split(/[./:]/).reverse(),
    part => isOpTypeWord(part) || /^[0-9a-f]{16,}$/i.test(part),
  )

/**
 * Entity kind of every procedure an operation id names, position-preserving: `trpc:batch:post.create,user.get` ->
 * `[post, user]`, `gql:batch:[gql:mutation:createX|gql:query:y]` -> `[x, y]`; persisted / truncated ids name none.
 */
export function entityKindsFromOpId(opId?: string): string[] {
  const bare = opId?.trim().replace(OP_ID_PREFIX_RE, '') ?? ''
  if (!bare || /^(?:persisted|truncated)\b/i.test(bare)) return []
  const procs = bare.replace(/^batch:\[?/i, '').replace(/\]?(?::overflow)?$/i, '').split(/[,|]/)
  return procs.map(procedureEntityKind).filter((k): k is string => k !== null)
}

/** Entity named by an operation id; a batch names one only when it carries a single procedure (`trpc:batch:post.create`). */
function entityKindFromOpId(opId?: string): string | null {
  const bare = opId?.trim().replace(OP_ID_PREFIX_RE, '') ?? ''
  if (/^batch:/i.test(bare) && /[,|]/.test(bare)) return null
  return entityKindsFromOpId(opId)[0] ?? null
}

/**
 * Entity named by a Next.js Server Action export (`createSurveyAction` -> `survey`, `surveyArchive` -> `survey`): the verb
 * prefix grammar first, then the first non-operation camelCase part (React's `Action` export suffix is framing).
 */
export function entityKindFromActionExport(exportName: string | undefined): string | null {
  const name = (exportName ?? '').trim().replace(/Action$/, '')
  if (!/^[A-Za-z][A-Za-z0-9]{1,63}$/.test(name)) return null
  const verb = MUTATION_VERB_PREFIX_RE.exec(name)?.[1]
  if (verb) return entityKindFromKey(verb)
  return firstEntityKind(name.split(/(?=[A-Z])/).map(p => p.toLowerCase()), isOpTypeWord)
}

/** Singular entity kind (`/api/projects/42/tasks` -> `task`; none => `resource`); a multiplexed endpoint's `opId` wins over its path. */
export function inferEntityKindFromPath(path: string, opId?: string): string {
  return entityKindFromOpId(opId) ?? entityKindFromPath(path) ?? 'resource'
}

function isSecretKey(rawKey: string): boolean {
  const norm = normalizeKey(rawKey)
  return EXCLUDED_NON_ENTITY_ID_KEYS.has(norm) || SECRET_KEY_FRAGMENT_RE.test(rawKey)
}

function isSafeNonSecretEntityId(raw: unknown, keyed: boolean, secrets: readonly NamedSecret[] = []): string | null {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0 || raw > 9_007_199_254_740_991) return null
    return String(raw)
  }
  if (typeof raw !== 'string') return null
  const val = raw.trim()
  if (!val || val.length > 128) return null
  if (val.startsWith('cap:') || val.toLowerCase().includes('[redacted')) return null
  if (/\s/.test(val)) return null
  if (!isOpaqueResourceId(val, { keyed })) return null
  // Reuse Kovo's canonical redactor to guarantee no credential/JWT/API key ever enters the ledger.
  if (redact(val, secrets) !== val) return null
  return val
}

function classifyIdField(key: string): { isPrimary: boolean; isSecondaryFk: boolean } | null {
  if (!key || isSecretKey(key)) return null
  const norm = normalizeKey(key)
  if (PRIMARY_ID_KEYS.has(key.toLowerCase()) || PRIMARY_ID_KEYS.has(norm)) {
    return { isPrimary: true, isSecondaryFk: false }
  }
  if (SECONDARY_FK_SLOTS.has(norm) || SECONDARY_FK_KEY_RE.test(key)) {
    return { isPrimary: false, isSecondaryFk: true }
  }
  return null
}

/**
 * Extract non-secret entity IDs & secondary-FK slots across arbitrary GraphQL / batched tRPC SuperJSON / REST
 * nesting depth (no legacy depth-4 blindspot).
 */
export function extractDeepEntityIds(
  payload: unknown,
  opts: { readonly path?: string; readonly secrets?: readonly NamedSecret[]; readonly maxIds?: number } = {},
): DeepExtractedEntityId[] {
  if (!payload || typeof payload !== 'object') return []
  const maxIds = Math.max(1, Math.min(opts.maxIds ?? MAX_IDS_PER_PAYLOAD, 64))
  const secrets = opts.secrets ?? []
  const pathHint = entityKindFromPath(opts.path)
  const out: DeepExtractedEntityId[] = []
  const seen = new Set<string>()
  let visited = 0

  const walk = (node: unknown, depth: number, jsonPath: string, ancestors: readonly string[]): void => {
    if (depth > MAX_DEEP_DEPTH || visited >= MAX_VISITED_NODES || out.length >= maxIds) return
    if (node === null || node === undefined || typeof node !== 'object') return
    visited += 1

    if (Array.isArray(node)) {
      const cap = Math.min(node.length, MAX_ARRAY_ITEMS)
      for (let i = 0; i < cap && out.length < maxIds; i += 1) {
        walk(node[i], depth + 1, `${jsonPath}[${i}]`, ancestors)
      }
      return
    }

    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      if (out.length >= maxIds || visited >= MAX_VISITED_NODES) break
      if (isSecretKey(key)) continue
      const childPath = SAFE_PATH_IDENT_RE.test(key) ? `${jsonPath}.${key}` : `${jsonPath}[${JSON.stringify(key)}]`
      const kindMeta = classifyIdField(key)
      if (kindMeta && (typeof val === 'string' || typeof val === 'number')) {
        const clean = isSafeNonSecretEntityId(val, true, secrets)
        if (clean) {
          let entityKind: string | null = null
          if (kindMeta.isSecondaryFk) {
            entityKind = entityKindFromKey(key)
          } else {
            for (let i = ancestors.length - 1; i >= 0 && !entityKind; i -= 1) {
              entityKind = entityKindFromKey(ancestors[i]!)
            }
          }
          entityKind ??= entityKindFromIdPrefix(clean) ?? pathHint ?? 'resource'
          const dedupKey = `${entityKind}|${key}|${clean}`
          if (!seen.has(dedupKey)) {
            seen.add(dedupKey)
            out.push({
              resourceId: clean,
              fieldName: key,
              entityKind,
              jsonPath: childPath,
              isSecondaryFk: kindMeta.isSecondaryFk,
            })
          }
        }
        continue
      }
      if (val && typeof val === 'object') {
        const nextAncestors = isWrapperObjectKey(key) ? ancestors : [...ancestors, key]
        walk(val, depth + 1, childPath, nextAncestors)
      }
    }
  }

  walk(payload, 0, '$', [])
  return out
}

/** Parse conventional persona labels (`org-a:owner`, `org-a:member`, `org-b:owner`, `anon`) into `{ tenant, role }`. */
export function parsePersonaIdentity(
  handle: string,
  registered?: ReadonlyMap<string, { readonly tenant: string; readonly role: PersonaRoleKind }>,
): { readonly tenant: string; readonly role: PersonaRoleKind } {
  const raw = handle.trim()
  const lower = raw.toLowerCase()
  if (!raw || lower === 'anon' || lower === 'anonymous' || lower === 'public') {
    return { tenant: 'public', role: 'anon' }
  }
  const exact = registered?.get(lower)
  if (exact) return exact

  // Support `tenant:role` (e.g. `org-a:owner`, `org-a:member`, `org-b:owner`) and `tenant/role`.
  const sepIdx = raw.includes(':') ? raw.indexOf(':') : raw.indexOf('/')
  if (sepIdx > 0 && sepIdx < raw.length - 1) {
    const tenant = raw.slice(0, sepIdx).trim().toLowerCase()
    const role = raw.slice(sepIdx + 1).trim().toLowerCase()
    if (tenant && role) return { tenant, role }
  }

  // Fallback heuristics for dash/underscore role suffixes (e.g. `acme-admin`, `org_b_member`).
  const roleSuffix = /[-_](owner|admin|member|editor|viewer|readonly|guest|staff|manager)$/.exec(lower)
  if (roleSuffix?.[1]) {
    const tenant = lower.slice(0, roleSuffix.index) || 'unresolved'
    return { tenant, role: roleSuffix[1] }
  }
  return { tenant: lower, role: 'member' }
}

const ROLE_PRIVILEGE_RANK: Readonly<Record<string, number>> = {
  owner: 4, admin: 3, manager: 2, editor: 2, member: 1, viewer: 0, readonly: 0, guest: 0, anon: -1,
}

function roleRank(role: string): number {
  return ROLE_PRIVILEGE_RANK[role.trim().toLowerCase()] ?? 1
}

function tryParseJson(raw?: string): unknown {
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return undefined
  try { return JSON.parse(trimmed.slice(0, MAX_PARSE_BYTES)) } catch { return undefined }
}

function normalizeSampleTemplate(method: string, path: string): string {
  const cleanPath = (path.split('?')[0] ?? '/').trim() || '/'
  return `${method.toUpperCase()} ${cleanPath}`
}

export class PersonaObjectLedger {
  private readonly entries = new Map<string, PersonaObjectEntry>()
  private readonly personaMeta = new Map<string, { readonly tenant: string; readonly role: PersonaRoleKind }>()
  private readonly tenantHeaderTracker: PersonaTenantHeaderTracker
  private readonly maxEntries: number

  constructor(opts: { readonly principals?: readonly (GridPrincipal | PersonaHint)[]; readonly maxEntries?: number } = {}) {
    this.maxEntries = Math.max(16, opts.maxEntries ?? DEFAULT_MAX_ENTRIES)
    this.tenantHeaderTracker = new PersonaTenantHeaderTracker({
      headerPattern: TENANT_CONTEXT_HEADER_RE,
      kindsByHeader: TENANT_HEADER_TO_ENTITY_KINDS,
      maxPerPersona: MAX_TENANT_HEADERS_PER_PERSONA,
      isSecretKey,
      isSafeEntityId: isSafeNonSecretEntityId,
      entityKindFromKey,
      resolveIdentity: persona => parsePersonaIdentity(persona, this.personaMeta),
    })
    if (opts.principals) this.registerPrincipals(opts.principals)
  }

  get size(): number {
    return this.entries.size
  }

  /** Resolved `{ tenant, role }` for a persona handle (registered principal metadata first). */
  personaIdentity(persona: string): { readonly tenant: string; readonly role: PersonaRoleKind } {
    return parsePersonaIdentity(persona, this.personaMeta)
  }

  registerPrincipals(principals: readonly (GridPrincipal | PersonaHint)[]): void {
    for (const p of principals) {
      const key = p.id.trim().toLowerCase()
      if (!key) continue
      const parsed = parsePersonaIdentity(p.id)
      const explicitTenant = typeof p.tenantId === 'string' && p.tenantId.trim() && p.tenantId.trim().toLowerCase() !== 'unresolved'
        ? p.tenantId.trim().toLowerCase()
        : undefined
      const explicitRole = typeof p.role === 'string' && p.role.trim() && p.role.trim().toLowerCase() !== 'unknown'
        ? p.role.trim().toLowerCase()
        : undefined
      this.personaMeta.set(key, {
        tenant: explicitTenant ?? parsed.tenant,
        role: explicitRole ?? parsed.role,
      })
    }
  }

  record(entry: PersonaObjectEntry, secrets: readonly NamedSecret[] = []): boolean {
    const cleanId = isSafeNonSecretEntityId(entry.resourceId, true, secrets)
    if (!cleanId) return false
    const ownerPersona = entry.ownerPersona.trim() || 'anon'
    const resolved = parsePersonaIdentity(ownerPersona, this.personaMeta)
    const tenant = entry.tenant.trim() && entry.tenant.trim().toLowerCase() !== 'unresolved'
      ? entry.tenant.trim().toLowerCase()
      : resolved.tenant
    const role = (entry.role?.trim() || resolved.role).toLowerCase()
    const entityKind = singularizeEntity(entry.entityKind || entityKindFromKey(entry.fieldName) || 'resource')
    const fieldName = entry.fieldName.trim() || 'id'
    const key = `${ownerPersona.toLowerCase()}|${entityKind}|${fieldName.toLowerCase()}|${cleanId}`
    const prev = this.entries.get(key)
    if (prev) {
      this.entries.set(key, {
        ...prev,
        ...(entry.origin && !prev.origin ? { origin: entry.origin } : {}),
        ...(entry.canaryMarker && !prev.canaryMarker ? { canaryMarker: entry.canaryMarker } : {}),
        ...(entry.sampleReadTemplate && !prev.sampleReadTemplate ? { sampleReadTemplate: entry.sampleReadTemplate } : {}),
        ...(entry.sampleMutateTemplate && !prev.sampleMutateTemplate ? { sampleMutateTemplate: entry.sampleMutateTemplate } : {}),
        ...(entry.scope && !prev.scope ? { scope: entry.scope } : {}),
      })
      return false
    }
    if (this.entries.size >= this.maxEntries) return false
    this.entries.set(key, {
      resourceId: cleanId,
      entityKind,
      ownerPersona,
      tenant,
      role,
      fieldName,
      mintSource: entry.mintSource,
      ...(entry.origin ? { origin: entry.origin } : {}),
      ...(entry.canaryMarker ? { canaryMarker: entry.canaryMarker } : {}),
      ...(entry.sampleReadTemplate ? { sampleReadTemplate: entry.sampleReadTemplate } : {}),
      ...(entry.sampleMutateTemplate ? { sampleMutateTemplate: entry.sampleMutateTemplate } : {}),
      ...(entry.scope ? { scope: entry.scope } : {}),
    })
    return true
  }

  /** Hydrate harvested resource samples from `Store.listResourceSamples(runId)` (`src/server/resource-harvest.ts`). */
  hydrateFromResourceSamples(samples: readonly ResourceSampleRow[], secrets: readonly NamedSecret[] = []): number {
    let added = 0
    for (const row of samples) {
      const ownerPersona = row.ownerPersona?.trim() || (row.authenticated ? 'authenticated' : 'anon')
      const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
      const rawKey = (row.resourceKey || 'id').replace(/^(?:path|href|location|json):/i, '')
      const fieldName = rawKey || 'id'
      const entityKind = entityKindFromKey(fieldName)
        ?? entityKindFromPath(row.collectionPath || row.endpoint)
        ?? entityKindFromIdPrefix(row.resourceId)
        ?? 'resource'
      const method = (row.method || 'GET').toUpperCase()
      const template = normalizeSampleTemplate(method, row.endpoint || row.collectionPath || '/')
      const isMut = MUTATING_METHODS.has(method)
      const inserted = this.record({
        resourceId: row.resourceId,
        entityKind,
        ownerPersona,
        tenant,
        role,
        fieldName,
        mintSource: 'resource_harvest',
        ...(row.origin ? { origin: row.origin.toLowerCase() } : {}),
        ...(isMut ? { sampleMutateTemplate: template } : { sampleReadTemplate: template }),
      }, secrets)
      if (inserted) added += 1
    }
    return added
  }

  /** Hydrate extracted entity IDs and observed tenant-context headers from captured browser `WireTemplateCatalog` exemplars. */
  hydrateFromWireExemplars(
    exemplars: readonly (WireExemplar & { readonly requestHeaders?: Readonly<Record<string, string>> })[],
    secrets: readonly NamedSecret[] = [],
  ): number {
    let added = 0
    for (const ex of exemplars) {
      const ownerPersona = ex.personaLabel?.trim() || 'browser'
      if (ex.requestHeaders) {
        this.recordObservedTenantHeaders(ownerPersona, ex.requestHeaders, { secrets, source: 'wire_exemplar' })
      }
      if (ex.protocolHeaders && typeof ex.protocolHeaders === 'object') {
        this.recordObservedTenantHeaders(ownerPersona, ex.protocolHeaders as Readonly<Record<string, unknown>>, { secrets, source: 'wire_exemplar' })
      }
      if (!ex.extractedEntityIds || ex.extractedEntityIds.length === 0) continue
      const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
      const method = ex.method.toUpperCase()
      const template = normalizeSampleTemplate(method, ex.path)
      const isMut = MUTATING_METHODS.has(method)
      for (const id of ex.extractedEntityIds) {
        const inserted = this.record({
          resourceId: id.resourceId,
          entityKind: id.entityKind,
          ownerPersona,
          tenant,
          role,
          fieldName: id.fieldName,
          mintSource: 'browser',
          origin: ex.origin.toLowerCase(),
          ...(isMut ? { sampleMutateTemplate: template } : { sampleReadTemplate: template }),
        }, secrets)
        if (inserted) added += 1
      }
    }
    return added
  }

  /** Record allowlisted non-secret tenant-context HTTP headers per persona (max 32/persona; never auth/cookie/secret). */
  recordObservedTenantHeaders(
    personaId: string,
    headers: Readonly<Record<string, unknown>> | null | undefined,
    opts: { readonly secrets?: readonly NamedSecret[]; readonly source?: TenantHeaderSource } = {},
  ): number {
    return this.tenantHeaderTracker.recordObserved(personaId, headers, opts)
  }

  /** List recorded tenant headers (plus entity-derived fallbacks when `opts.staticHeaderNames` is given). */
  listTenantHeaders(personaId?: string, opts: ListTenantHeadersOptions = {}): ObservedTenantHeader[] {
    return this.tenantHeaderTracker.list(this.entries.values(), personaId, opts)
  }

  /** Ingest a Plane-1 `CapturedWireFrame`: observed tenant headers + JSON/Flight/path/request entity IDs. */
  ingestCapturedFrame(
    frame: CapturedWireFrame,
    secrets: readonly NamedSecret[] = [],
  ): { readonly entitiesAdded: number; readonly headersAdded: number } {
    return ingestCapturedFrameWith(frame, secrets, {
      recordHeaders: (p, h, s) => this.recordObservedTenantHeaders(p, h, { secrets: s, source: 'observed_header' }),
      ingestResponsePayload: (f, payload, ownerPersona, sec) =>
        this.ingestLiveResponse({ origin: f.origin, method: f.method, path: f.pathAndQuery,
          status: f.status, ownerPersona, responseJson: payload, secrets: sec }).length,
      ingestPathIds: (f, ownerPersona, sec) =>
        this.ingestRedirectOrPathIds({ origin: f.origin, urlOrPath: f.pathAndQuery,
          ownerPersona, status: f.status, secrets: sec }).length,
      ingestRequestPayload: (f, payload, ownerPersona, sec) => {
        const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
        const tpl = normalizeSampleTemplate(f.method, f.pathAndQuery)
        let added = 0
        for (const it of extractDeepEntityIds(payload, { path: f.pathTemplate, secrets: sec })) {
          const ok = this.record({
            resourceId: it.resourceId, entityKind: it.entityKind, ownerPersona, tenant, role,
            fieldName: it.fieldName, mintSource: 'browser', origin: f.origin.toLowerCase(),
            ...(f.isMutation ? { sampleMutateTemplate: tpl } : { sampleReadTemplate: tpl }),
          }, sec)
          if (ok) added += 1
        }
        return added
      },
    })
  }

  /** Ingest entity IDs from a live 2xx HTTP response (GraphQL / batched tRPC SuperJSON / REST). */
  ingestLiveResponse(input: LiveResponseIngestInput): PersonaObjectEntry[] {
    if (input.status < 200 || input.status >= 300) return []
    const parsed = input.responseJson !== undefined ? input.responseJson : tryParseJson(input.bodyText)
    if (!parsed || typeof parsed !== 'object') return []
    const extracted = extractDeepEntityIds(parsed, { path: input.path, ...(input.secrets ? { secrets: input.secrets } : {}) })
    if (extracted.length === 0) return []
    const ownerPersona = input.ownerPersona.trim() || 'anon'
    const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
    const method = input.method.toUpperCase()
    const isCreateOrMut = MUTATING_METHODS.has(method) || input.status === 201
    const template = normalizeSampleTemplate(method, input.path)
    const recorded: PersonaObjectEntry[] = []
    for (const item of extracted) {
      const entry: PersonaObjectEntry = {
        resourceId: item.resourceId,
        entityKind: item.entityKind,
        ownerPersona,
        tenant,
        role,
        fieldName: item.fieldName,
        mintSource: isCreateOrMut ? 'live_create' : 'resource_harvest',
        origin: input.origin.toLowerCase(),
        ...(input.canaryMarker ? { canaryMarker: input.canaryMarker } : {}),
        ...(isCreateOrMut ? { sampleMutateTemplate: template } : { sampleReadTemplate: template }),
      }
      if (this.record(entry, input.secrets ?? [])) recorded.push(entry)
    }
    return recorded
  }

  /**
   * Harvest parent entity IDs from authenticated same-origin redirect `Location` targets or 2xx final URLs
   * (e.g. `/environments/<id>/surveys`, `/organizations/<id>/projects/<id>`).
   */
  ingestRedirectOrPathIds(input: RedirectOrPathIngestInput): PersonaObjectEntry[] {
    const ownerPersona = input.ownerPersona.trim()
    if (!ownerPersona) return []
    const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
    if (role === 'anon' || tenant === 'public' || tenant === 'unresolved') return []
    const secrets = input.secrets ?? []
    const candidates = extractRedirectPathEntities({
      origin: input.origin, urlOrPath: input.urlOrPath, ...(input.status !== undefined ? { status: input.status } : {}),
      authRedirectRe: AUTH_REDIRECT_PATH_RE, genericSegments: GENERIC_PATH_SEGMENTS, isSafeEntityId: isSafeNonSecretEntityId, secrets,
    })
    const recorded: PersonaObjectEntry[] = []
    for (const c of candidates) {
      const entry: PersonaObjectEntry = {
        resourceId: c.resourceId, entityKind: c.entityKind, ownerPersona, tenant, role,
        fieldName: c.fieldName, mintSource: 'resource_harvest', origin: input.origin.toLowerCase(),
      }
      if (this.record(entry, secrets)) recorded.push(entry)
    }
    return recorded
  }

  /**
   * Query ledger entries for cross-org (`excludePersona`) AND intra-tenant (`sameTenantDifferentRole`)
   * authorization probes plus secondary-FK swaps.
   */
  query(filter: PersonaObjectQuery = {}): PersonaObjectEntry[] {
    const excludeLower = filter.excludePersona?.trim().toLowerCase()
    const ownerLower = filter.ownerPersona?.trim().toLowerCase()
    const wantedKind = filter.entityKind ? singularizeEntity(filter.entityKind) : null
    const wantedField = filter.fieldName ? normalizeKey(filter.fieldName) : null

    let intraSpec: { tenant: string; role: string; personaLower?: string } | null = null
    if (filter.sameTenantDifferentRole !== undefined) {
      if (typeof filter.sameTenantDifferentRole === 'string') {
        const personaLower = filter.sameTenantDifferentRole.trim().toLowerCase()
        const resolved = parsePersonaIdentity(filter.sameTenantDifferentRole, this.personaMeta)
        intraSpec = { tenant: resolved.tenant, role: resolved.role, personaLower }
      } else {
        const personaLower = filter.sameTenantDifferentRole.persona?.trim().toLowerCase()
        const resolved = filter.sameTenantDifferentRole.persona
          ? parsePersonaIdentity(filter.sameTenantDifferentRole.persona, this.personaMeta)
          : { tenant: '', role: '' }
        intraSpec = {
          tenant: (filter.sameTenantDifferentRole.tenant?.trim().toLowerCase() || resolved.tenant),
          role: (filter.sameTenantDifferentRole.role?.trim().toLowerCase() || resolved.role),
          ...(personaLower ? { personaLower } : {}),
        }
      }
    }

    const out: PersonaObjectEntry[] = []
    for (const entry of this.entries.values()) {
      const entryOwnerLower = entry.ownerPersona.toLowerCase()
      if (excludeLower && entryOwnerLower === excludeLower) continue
      if (ownerLower && entryOwnerLower !== ownerLower) continue
      if (filter.excludeAnon && (entry.role === 'anon' || entryOwnerLower === 'anon' || entryOwnerLower === 'anonymous')) continue
      if (wantedKind) {
        const fieldStem = entityKindFromKey(entry.fieldName)
        if (entry.entityKind !== wantedKind && fieldStem !== wantedKind) continue
      }
      if (wantedField && normalizeKey(entry.fieldName) !== wantedField) continue
      if (filter.secondaryFkOnly && !SECONDARY_FK_SLOTS.has(normalizeKey(entry.fieldName)) && !SECONDARY_FK_KEY_RE.test(entry.fieldName)) continue
      if (intraSpec) {
        if (!intraSpec.tenant || intraSpec.tenant === 'public' || intraSpec.tenant === 'unresolved') continue
        if (entry.tenant !== intraSpec.tenant) continue
        if (entry.role === intraSpec.role) continue
        if (intraSpec.personaLower && entryOwnerLower === intraSpec.personaLower) continue
      }
      out.push(entry)
    }

    out.sort((a, b) =>
      roleRank(b.role) - roleRank(a.role)
      || Number(SECONDARY_FK_SLOTS.has(normalizeKey(b.fieldName))) - Number(SECONDARY_FK_SLOTS.has(normalizeKey(a.fieldName)))
      || a.ownerPersona.localeCompare(b.ownerPersona)
      || a.entityKind.localeCompare(b.entityKind)
      || a.resourceId.localeCompare(b.resourceId),
    )
    return filter.limit !== undefined && filter.limit > 0 ? out.slice(0, filter.limit) : out
  }

  /** Convenience helper: cross-persona targets owned by someone other than `excludePersona`. */
  findCrossPersonaTargets(excludePersona: string, entityKind?: string): PersonaObjectEntry[] {
    return this.query({ excludePersona, ...(entityKind ? { entityKind } : {}), excludeAnon: true })
  }

  /** Convenience helper: same-tenant, different-role targets (e.g. `org-a:member` -> `org-a:owner`). */
  findIntraTenantRoleTargets(
    personaOrSpec: string | { readonly persona?: string; readonly tenant?: string; readonly role?: string },
    entityKind?: string,
  ): PersonaObjectEntry[] {
    return this.query({ sameTenantDifferentRole: personaOrSpec, ...(entityKind ? { entityKind } : {}) })
  }

  list(): PersonaObjectEntry[] {
    return [...this.entries.values()]
  }
}

/** Hydrate a `PersonaObjectLedger` at run start from storage `listResourceSamples(runId)` (fail-safe). */
export function hydratePersonaLedgerFromStorage(
  ledger: PersonaObjectLedger,
  storage: { readonly listResourceSamples?: (runId: string) => readonly ResourceSampleRow[] },
  runId: string,
  secrets: readonly NamedSecret[] = [],
): number {
  if (typeof storage.listResourceSamples !== 'function') return 0
  try {
    const rows = storage.listResourceSamples(runId)
    return Array.isArray(rows) && rows.length > 0 ? ledger.hydrateFromResourceSamples(rows, secrets) : 0
  } catch {
    return 0
  }
}

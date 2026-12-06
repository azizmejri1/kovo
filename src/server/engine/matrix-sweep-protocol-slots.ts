/**
 * Multi-Protocol Route & Baseline Seeding Helpers (`layer: engine`).
 * Pure, deterministic helpers (zero I/O, static regexes only) across GraphQL, tRPC, REST, and Next.js Server Actions.
 */
import type { GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { PersonaObjectEntry, PersonaObjectLedger } from './persona-object-ledger.ts'
import type { GridRoute } from './proxy-grid.ts'

export { withSuffixGraphqlOperations } from './matrix-sweep-graphql-ops.ts'

export interface SeedRedirectResponseLike {
  readonly status: number
  readonly exchangeId?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly finalUrl?: string
  readonly redirectPaths?: readonly string[]
}

export interface GraphqlBaselineSeedSpec {
  readonly origin: string
  readonly path: string
  readonly field: string
  readonly operationKey: string
  readonly body: string
  readonly connectionRetryBody?: string
  readonly prio: number
}

const LEADING_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/.*)$/i
const PARAM_TOKEN_RE =
  /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[(?:\.\.\.)?[A-Za-z_][A-Za-z0-9_]*\])/
const PARAM_TOKEN_GLOBAL_RE =
  /(?::([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\}|\[(?:\.\.\.)?([A-Za-z_][A-Za-z0-9_]*)\])/g
const TRPC_PREFIX_RE = /^\/(?:api\/)?trpc\//i
const TRPC_ROUTE_RE = /^(\/(?:api\/)?trpc)\/([A-Za-z_$][\w$-]*(?:\.[A-Za-z_$][\w$-]*)*)$/i
const GQL_PATH_RE = /^\/(?:api\/)?(?:graphql|gql|graphiql|graphql-api)$/i
const GQL_METADATA_PATH_RE = /^\/(?:api\/)?metadata$/i
const GQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const GQL_GENERIC_LOOKUP_RE = /^(?:node|record|entity|object|item)$/i
const GQL_BY_ID_NAME_RE = /^(?:get|findOne|findBy|fetch|load|read)[A-Z]|(?:ById|ByUuid|BySlug|One)$/
const GQL_VIEWER_RE =
  /^(?:me|viewer|self|whoami|currentUser|currentWorkspace|currentWorkspaceMember|myProfile|profile|session|account)$/i
const GQL_LIST_PREFIX_RE = /^(?:list|findMany|getAll|getMany|all)[A-Z]/
const GQL_NON_PLURAL_S_RE =
  /(?:status|address|settings|access|auth|metrics|health|progress|alias|basis|exists|success|anonymous)$/i
const AUTH_OP_SKIP_RE =
  /(?:^|[._/-])(?:login|logout|signin|signout|signup|register|resetpassword|forgotpassword|verifyemail|refresh|oauth|callback|health|ping|version|csrf|public)(?:$|[._/-])/i
const TRPC_LIST_ONLY_RE =
  /^(?:list|listAll|getAll|findAll|findMany|find|search|all|index|me|viewer|whoami|session|currentUser|profile|health|ping)$/i
const TRPC_MUTATE_ACTION_RE =
  /^(?:create|new|add|insert|update|edit|patch|set|upsert|delete|remove|destroy|archive|restore|invite|revoke|rotate|promote|demote|transfer|enable|disable|toggle|send|sign|publish|unpublish|share|unshare|grant|cancel|submit)/i
const REDIRECT_AUTH_PATH_RE =
  /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|logout|signout|auth|api\/auth|oauth)(?:\/|\?|$)/i
const GENERIC_SEG_RE = /^(?:api|v\d+|trpc|graphql|rest)$/i
const PRIMARY_ID_KEYS: ReadonlySet<string> = new Set([
  'id',
  '_id',
  'uuid',
  'guid',
  'uid',
  'cuid',
  'ulid',
])
const GENERIC_PARAM_KEYS: ReadonlySet<string> = new Set([
  'id',
  'uuid',
  'guid',
  'uid',
  'itemid',
  'resourceid',
  'objectid',
  'recordid',
  'entityid',
  'slug',
  'key',
])
const ENTITY_ALIASES: Readonly<Record<string, string>> = {
  org: 'organization',
  organisation: 'organization',
  env: 'environment',
  proj: 'project',
  prj: 'project',
  doc: 'document',
  ws: 'workspace',
  usr: 'user',
  acct: 'account',
  seg: 'segment',
  srv: 'survey',
  surv: 'survey',
  cmp: 'company',
  tm: 'team',
  fld: 'folder',
  tpl: 'template',
  wh: 'webhook',
}

const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, '')
const normOrigin = (raw: string): string => raw.trim().toLowerCase()
const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

function singularize(raw: string): string {
  const s = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
  if (!s) return ''
  if (s === 'people') return 'person'
  if (s.endsWith('ies') && s.length > 4) return `${s.slice(0, -3)}y`
  if (s.endsWith('ses') && s.length > 4) return s.slice(0, -2)
  return s.endsWith('s') && !s.endsWith('ss') && s.length > 3 ? s.slice(0, -1) : s
}

const canonicalEntity = (raw: string): string => {
  const b = singularize(raw)
  return ENTITY_ALIASES[b] ?? b
}

const stripLeadingMethod = (template: string): string => {
  const t = template.trim()
  const m = LEADING_METHOD_RE.exec(t)
  return m ? m[2]!.trim() : t || '/'
}

export function isTrpcPath(path: string): boolean {
  return TRPC_PREFIX_RE.test(stripLeadingMethod(path).split('?')[0] ?? '')
}

export const buildNextActionHeaders = (actionId: string): Readonly<Record<string, string>> => ({
  'Next-Action': actionId,
  Accept: 'text/x-component',
  'Content-Type': 'text/plain;charset=UTF-8',
})

function parseTrpcRoute(
  pathTemplate: string,
): { prefix: string; procedure: string; router: string; action: string } | null {
  const m = TRPC_ROUTE_RE.exec(stripLeadingMethod(pathTemplate).split('?')[0]?.trim() ?? '')
  if (!m || AUTH_OP_SKIP_RE.test(m[2]!)) return null
  const parts = m[2]!.split('.').filter(Boolean)
  const action = parts[parts.length - 1] ?? ''
  return action
    ? {
        prefix: m[1]!,
        procedure: m[2]!,
        router: parts.length > 1 ? parts[parts.length - 2]! : '',
        action,
      }
    : null
}

function paramTargetEntity(
  paramName: string,
  prevStaticSeg: string | null,
): { paramNorm: string; isGeneric: boolean; targetEntity: string } {
  const paramNorm = normKey(paramName)
  const isGeneric = GENERIC_PARAM_KEYS.has(paramNorm)
  if (isGeneric) {
    return {
      paramNorm,
      isGeneric,
      targetEntity:
        prevStaticSeg && !GENERIC_SEG_RE.test(prevStaticSeg) ? canonicalEntity(prevStaticSeg) : '',
    }
  }
  return {
    paramNorm,
    isGeneric,
    targetEntity: canonicalEntity(paramNorm.replace(/(?:id|uuid|guid|slug|key)$/, '') || paramNorm),
  }
}

function entryMatchesTarget(
  entry: PersonaObjectEntry,
  paramNorm: string,
  isGeneric: boolean,
  targetEntity: string,
): boolean {
  const fieldNorm = normKey(entry.fieldName)
  if (!isGeneric && fieldNorm === paramNorm) return true
  if (!targetEntity) return false
  if (canonicalEntity(entry.entityKind) === targetEntity) return true
  const fieldEntity = canonicalEntity(fieldNorm.replace(/id$/, ''))
  return fieldEntity.length > 1 && fieldEntity === targetEntity
}

function findLedgerEntryForParam(
  paramName: string,
  prevStaticSeg: string | null,
  entries: readonly PersonaObjectEntry[],
): PersonaObjectEntry | undefined {
  if (entries.length === 0) return undefined
  const { paramNorm, isGeneric, targetEntity } = paramTargetEntity(paramName, prevStaticSeg)
  if (!isGeneric) {
    const exactField = entries.find(e => normKey(e.fieldName) === paramNorm)
    if (exactField) return exactField
  }
  if (!targetEntity) return undefined
  const hit =
    entries.find(
      e =>
        canonicalEntity(e.entityKind) === targetEntity && PRIMARY_ID_KEYS.has(normKey(e.fieldName)),
    ) ?? entries.find(e => entryMatchesTarget(e, paramNorm, isGeneric, targetEntity))
  if (hit || (targetEntity !== 'member' && targetEntity !== 'membership')) return hit
  const alt = targetEntity === 'member' ? 'membership' : 'member'
  return (
    entries.find(
      e => canonicalEntity(e.entityKind) === alt && PRIMARY_ID_KEYS.has(normKey(e.fieldName)),
    ) ?? entries.find(e => entryMatchesTarget(e, paramNorm, isGeneric, alt))
  )
}

/**
 * Replace ALL `:param`, `[param]`, `{param}` segments globally against `PersonaObjectLedger` entries.
 * Intermediate params MUST resolve from the ledger (returns `null` if missing — never leaks literal `[param]`).
 */
export function materializeMultiParamPath(
  template: string,
  primaryId: string | null,
  ledgerEntries: readonly PersonaObjectEntry[],
): string | null {
  const full = stripLeadingMethod(template)
  const qIdx = full.indexOf('?')
  const pathOnly = qIdx >= 0 ? full.slice(0, qIdx) : full
  const qs = qIdx >= 0 ? full.slice(qIdx) : ''
  if (TRPC_PREFIX_RE.test(pathOnly)) {
    const parsed = parseTrpcRoute(pathOnly)
    if (
      !parsed ||
      TRPC_LIST_ONLY_RE.test(parsed.action) ||
      TRPC_MUTATE_ACTION_RE.test(parsed.action)
    )
      return null
    if (qs.includes('input=')) return `${pathOnly}${qs}`
    return primaryId
      ? `${pathOnly}?input=${encodeURIComponent(JSON.stringify({ json: { id: primaryId } }))}`
      : null
  }
  PARAM_TOKEN_GLOBAL_RE.lastIndex = 0
  const matches: Array<{ index: number; raw: string; paramName: string }> = []
  for (let m = PARAM_TOKEN_GLOBAL_RE.exec(pathOnly); m; m = PARAM_TOKEN_GLOBAL_RE.exec(pathOnly)) {
    matches.push({ index: m.index, raw: m[0]!, paramName: m[1] ?? m[2] ?? m[3] ?? '' })
  }
  if (matches.length === 0) {
    if (pathOnly.includes('*'))
      return primaryId ? `${pathOnly.split('*').join(encodeURIComponent(primaryId))}${qs}` : null
    if (!primaryId) return `${pathOnly}${qs}`
    return pathOnly.endsWith(`/${primaryId}`)
      ? `${pathOnly}${qs}`
      : `${pathOnly.replace(/\/+$/, '')}/${encodeURIComponent(primaryId)}${qs}`
  }
  const usedIds = new Set<string>()
  let cursor = 0
  let out = ''
  for (let i = 0; i < matches.length; i += 1) {
    const match = matches[i]!
    const isLeaf = i === matches.length - 1
    out += pathOnly.slice(cursor, match.index)
    cursor = match.index + match.raw.length
    const beforeSegs = pathOnly.slice(0, match.index).split('/').filter(Boolean)
    const prevRaw = beforeSegs[beforeSegs.length - 1] ?? null
    const prevStatic = prevRaw && !PARAM_TOKEN_RE.test(prevRaw) ? prevRaw : null
    const ledgerHit = findLedgerEntryForParam(match.paramName, prevStatic, ledgerEntries)
    let resolvedId: string | null = null
    if (!isLeaf) {
      if (!ledgerHit) return null
      resolvedId = ledgerHit.resourceId
      usedIds.add(resolvedId)
    } else if (primaryId !== null) {
      if (matches.length > 1 && usedIds.has(primaryId)) {
        resolvedId = ledgerHit && ledgerHit.resourceId !== primaryId ? ledgerHit.resourceId : null
      } else {
        const { paramNorm, isGeneric, targetEntity } = paramTargetEntity(
          match.paramName,
          prevStatic,
        )
        const primaryEntry = ledgerEntries.find(e => e.resourceId === primaryId)
        resolvedId =
          !primaryEntry ||
          isGeneric ||
          entryMatchesTarget(primaryEntry, paramNorm, isGeneric, targetEntity)
            ? primaryId
            : (ledgerHit?.resourceId ?? primaryId)
      }
    } else {
      resolvedId = ledgerHit?.resourceId ?? null
    }
    if (!resolvedId) return null
    out += encodeURIComponent(resolvedId)
  }
  out += pathOnly.slice(cursor)
  return PARAM_TOKEN_RE.test(out) ? null : `${out}${qs}`
}

function classifyGraphqlQuery(
  field: string,
): 'generic_id' | 'explicit_id' | 'viewer' | 'list' | 'singular' | 'skip' {
  if (!GQL_IDENT_RE.test(field) || field.startsWith('__') || AUTH_OP_SKIP_RE.test(field))
    return 'skip'
  if (GQL_VIEWER_RE.test(field)) return 'viewer'
  if (GQL_LIST_PREFIX_RE.test(field) || field === 'people' || field === 'children') return 'list'
  if (GQL_GENERIC_LOOKUP_RE.test(field)) return 'generic_id'
  if (GQL_BY_ID_NAME_RE.test(field)) return 'explicit_id'
  return field.endsWith('s') && field.length > 3 && !GQL_NON_PLURAL_S_RE.test(field)
    ? 'list'
    : 'singular'
}

const graphqlEntityFromField = (field: string): string =>
  canonicalEntity(
    field
      .replace(
        /^(?:get|findOne|findMany|findBy|find|fetch|load|read|list|delete|remove|update|create|invite|revoke)/,
        '',
      )
      .replace(/(?:ById|ByUuid|BySlug|One|Settings|Role|Member|Members)$/, '') || field,
  )

export function buildGraphqlBaselineSeedSpecs(
  sdlOperations: readonly GraphqlSdlOperation[],
  routes: readonly GridRoute[],
  allowedOrigins: ReadonlySet<string>,
): readonly GraphqlBaselineSeedSpec[] {
  if (sdlOperations.length === 0 || allowedOrigins.size === 0) return []
  const primaryByOrigin = new Map<string, string>()
  const metaByOrigin = new Map<string, string>()
  for (const r of routes) {
    const o = normOrigin(r.origin)
    if (!allowedOrigins.has(o) || r.isAuthInfra) continue
    const clean = r.pathTemplate.split('?')[0]?.trim() ?? ''
    if (!primaryByOrigin.has(o) && GQL_PATH_RE.test(clean)) primaryByOrigin.set(o, clean)
    if (!metaByOrigin.has(o) && GQL_METADATA_PATH_RE.test(clean)) metaByOrigin.set(o, clean)
  }
  const origins =
    primaryByOrigin.size > 0 || metaByOrigin.size > 0
      ? [...new Set([...primaryByOrigin.keys(), ...metaByOrigin.keys()])].sort()
      : [[...allowedOrigins].sort()[0]!]
  const specs: GraphqlBaselineSeedSpec[] = []
  const seen = new Set<string>()
  const fan = new Map<string, Set<string>>()
  for (const op of sdlOperations) {
    const e = graphqlEntityFromField(op.field)
    const f = fan.get(e) ?? new Set<string>()
    f.add(`${op.type}:${op.field}`)
    fan.set(e, f)
  }
  for (const op of [...sdlOperations].sort(
    (a, b) => cmpStr(a.field, b.field) || cmpStr(a.file, b.file),
  )) {
    if (op.type !== 'Query') continue
    const cls = classifyGraphqlQuery(op.field)
    if (cls !== 'viewer' && cls !== 'list') continue
    const isMeta = op.file.toLowerCase().includes('metadata')
    for (const origin of origins) {
      const path =
        (isMeta && metaByOrigin.get(origin)) ||
        primaryByOrigin.get(origin) ||
        metaByOrigin.get(origin) ||
        '/graphql'
      const operationKey = `POST ${path}#gql:query:${op.field}`
      const dedup = `${origin} ${operationKey}`
      if (seen.has(dedup)) continue
      seen.add(dedup)
      const opName = `MatrixSeed_${op.field}`
      const body = JSON.stringify({
        query: `query ${opName} { ${op.field} { id } }`,
        operationName: opName,
        variables: {},
      })
      const connectionRetryBody =
        cls === 'list'
          ? JSON.stringify({
              query: `query ${opName}Conn { ${op.field} { edges { node { id } } } }`,
              operationName: `${opName}Conn`,
              variables: {},
            })
          : undefined
      specs.push({
        origin,
        path,
        field: op.field,
        operationKey,
        body,
        ...(connectionRetryBody ? { connectionRetryBody } : {}),
        prio:
          cls === 'viewer'
            ? 0
            : 1 + 1 / (1 + (fan.get(graphqlEntityFromField(op.field))?.size ?? 1)),
      })
    }
  }
  return specs.sort(
    (a, b) => a.prio - b.prio || cmpStr(a.field, b.field) || cmpStr(a.origin, b.origin),
  )
}

function headerCI(
  headers: Readonly<Record<string, string>> | undefined,
  name: string,
): string | undefined {
  if (!headers) return undefined
  const target = name.toLowerCase()
  for (const [k, v] of Object.entries(headers))
    if (k.toLowerCase() === target && v.trim()) return v.trim()
  return undefined
}

export function harvestSeedRedirectIds(
  ledger: PersonaObjectLedger | null | undefined,
  origin: string,
  ownerPersona: string,
  res: SeedRedirectResponseLike,
): number {
  if (!ledger || res.status < 200 || res.status >= 400) return 0
  if (res.status >= 300) {
    const loc = headerCI(res.headers, 'location') ?? headerCI(res.headers, 'x-nextjs-redirect')
    return loc
      ? ledger.ingestRedirectOrPathIds({ origin, urlOrPath: loc, ownerPersona, status: res.status })
          .length
      : 0
  }
  const finalTarget = res.finalUrl ?? headerCI(res.headers, 'content-location')
  let count = finalTarget
    ? ledger.ingestRedirectOrPathIds({
        origin,
        urlOrPath: finalTarget,
        ownerPersona,
        status: res.status,
      }).length
    : 0
  if ((!finalTarget || !REDIRECT_AUTH_PATH_RE.test(finalTarget)) && res.redirectPaths?.length) {
    for (const rp of res.redirectPaths) {
      count += ledger.ingestRedirectOrPathIds({
        origin,
        urlOrPath: rp,
        ownerPersona,
        status: res.status,
      }).length
    }
  }
  return count
}

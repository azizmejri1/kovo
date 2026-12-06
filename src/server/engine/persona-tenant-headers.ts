/**
 * C24 Pass 1: Persona tenant-context header tracking + Next.js Flight / CapturedWireFrame payload decoding
 * (extracted from `persona-object-ledger.ts` to keep every engine module concise and single-purpose).
 *
 * Strict privacy invariant: never stores credentials, tokens, cookies, API keys, or secrets.
 */
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { redact, type NamedSecret } from '../redact.ts'

export type TenantHeaderSource = 'observed_header' | 'wire_exemplar' | 'ledger_entity'

export interface ObservedTenantHeader {
  readonly headerName: string
  readonly value: string
  readonly personaId: string
  readonly tenant: string
  readonly source: TenantHeaderSource
}

export interface ListTenantHeadersOptions {
  readonly staticHeaderNames?: readonly string[]
}

export interface TenantHeaderLedgerEntityLike {
  readonly resourceId: string
  readonly entityKind: string
  readonly ownerPersona: string
  readonly tenant: string
  readonly role: string
  readonly fieldName: string
}

export interface TenantHeaderTrackerConfig {
  readonly headerPattern: RegExp
  readonly kindsByHeader: Readonly<Record<string, readonly string[]>>
  readonly maxPerPersona: number
  readonly isSecretKey: (rawKey: string) => boolean
  readonly isSafeEntityId: (
    raw: unknown,
    keyed: boolean,
    secrets?: readonly NamedSecret[],
  ) => string | null
  readonly entityKindFromKey: (key: string) => string | null
  readonly resolveIdentity: (persona: string) => { readonly tenant: string; readonly role: string }
}

const TENANT_HEADER_IGNORED_VALUES: ReadonlySet<string> = new Set(
  'true false null undefined none default all public anon anonymous unknown unresolved'.split(' '),
)
const TENANT_HEADER_SECRET_VAL_RE =
  /^(?:eyJ[A-Za-z0-9_-]+\.|Bearer\s|Basic\s|sk_(?:live|test)_|pk_(?:live|test)_|gh[pousr]_|xox[baprs]-|AKIA|glpat-)/i
const TENANT_HEADER_SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
const TENANT_HEADER_SOURCE_RANK: Readonly<Record<TenantHeaderSource, number>> = {
  observed_header: 0,
  wire_exemplar: 1,
  ledger_entity: 2,
}
const MAX_FRAME_PARSE_BYTES = 64 * 1024

/** Validate that a tenant-context header value is a safe, non-secret identifier. */
export function isSafeTenantHeaderValue(
  raw: unknown,
  isSafeEntityId: (
    value: unknown,
    keyed: boolean,
    secrets?: readonly NamedSecret[],
  ) => string | null,
  secrets: readonly NamedSecret[] = [],
): string | null {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0 && raw <= 9_007_199_254_740_991
      ? String(raw)
      : null
  }
  if (typeof raw !== 'string') return null
  const val = raw.trim()
  if (!val || val.length > 128 || /[\s/?#=;:\r\n\0]/.test(val)) return null
  if (
    val.startsWith('cap:') ||
    val.toLowerCase().includes('[redacted') ||
    TENANT_HEADER_IGNORED_VALUES.has(val.toLowerCase()) ||
    TENANT_HEADER_SECRET_VAL_RE.test(val)
  ) {
    return null
  }
  if (isSafeEntityId(val, true, secrets) !== null) return val
  return TENANT_HEADER_SAFE_ID_RE.test(val) && redact(val, secrets) === val ? val : null
}

/** Per-persona non-secret tenant-context header store with ledger-entity fallback projection. */
export class PersonaTenantHeaderTracker {
  private readonly buckets = new Map<string, Map<string, ObservedTenantHeader>>()
  private readonly cfg: TenantHeaderTrackerConfig

  constructor(cfg: TenantHeaderTrackerConfig) {
    this.cfg = cfg
  }

  recordObserved(
    personaId: string,
    headers: Readonly<Record<string, unknown>> | null | undefined,
    opts: { readonly secrets?: readonly NamedSecret[]; readonly source?: TenantHeaderSource } = {},
  ): number {
    if (!headers || typeof headers !== 'object') return 0
    const cleanPersona = personaId.trim()
    if (!cleanPersona) return 0
    const resolved = this.cfg.resolveIdentity(cleanPersona)
    if (resolved.role === 'anon' || resolved.tenant === 'public') return 0
    const personaKey = cleanPersona.toLowerCase()
    const secrets = opts.secrets ?? []
    const source: TenantHeaderSource = opts.source ?? 'observed_header'
    let bucket = this.buckets.get(personaKey)
    let added = 0
    for (const [rawKey, rawVal] of Object.entries(headers)) {
      const headerName = rawKey.trim().toLowerCase()
      if (!this.cfg.headerPattern.test(headerName) || this.cfg.isSecretKey(headerName)) continue
      const cleanVal = isSafeTenantHeaderValue(rawVal, this.cfg.isSafeEntityId, secrets)
      if (!cleanVal) continue
      if (!bucket) {
        bucket = new Map<string, ObservedTenantHeader>()
        this.buckets.set(personaKey, bucket)
      }
      const dedupKey = `${headerName}|${cleanVal}`
      const prev = bucket.get(dedupKey)
      const entry: ObservedTenantHeader = {
        headerName,
        value: cleanVal,
        personaId: cleanPersona,
        tenant: resolved.tenant,
        source,
      }
      if (prev) {
        if (TENANT_HEADER_SOURCE_RANK[source] < TENANT_HEADER_SOURCE_RANK[prev.source]) {
          bucket.set(dedupKey, entry)
        }
        continue
      }
      if (bucket.size >= this.cfg.maxPerPersona) break
      // A tenant-context header value belongs to ONE tenant: a cross-tenant swap probe the attacker sent (recorded
      // into the run vault by the sweep) never makes the victim's value an attacker-observed header.
      if (this.ownedByOtherTenant(dedupKey, resolved.tenant)) continue
      bucket.set(dedupKey, entry)
      added += 1
    }
    return added
  }

  private ownedByOtherTenant(dedupKey: string, tenant: string): boolean {
    if (!tenant || tenant === 'unresolved') return false
    for (const bucket of this.buckets.values()) {
      const owner = bucket.get(dedupKey)?.tenant
      if (owner && owner !== tenant && owner !== 'unresolved') return true
    }
    return false
  }

  list(
    entries: Iterable<TenantHeaderLedgerEntityLike>,
    personaId?: string,
    opts: ListTenantHeadersOptions = {},
  ): ObservedTenantHeader[] {
    const targetKey = personaId?.trim().toLowerCase()
    const out: ObservedTenantHeader[] = []
    const seen = new Set<string>()
    const countByPersona = new Map<string, number>()
    const pushIfRoom = (item: ObservedTenantHeader): void => {
      const pKey = item.personaId.toLowerCase()
      const key = `${pKey}|${item.headerName}|${item.value}`
      const cur = countByPersona.get(pKey) ?? 0
      if (seen.has(key) || cur >= this.cfg.maxPerPersona) return
      seen.add(key)
      countByPersona.set(pKey, cur + 1)
      out.push(item)
    }
    if (targetKey) {
      for (const item of this.buckets.get(targetKey)?.values() ?? []) pushIfRoom(item)
    } else {
      for (const bucket of this.buckets.values()) {
        for (const item of bucket.values()) pushIfRoom(item)
      }
    }
    const staticNames = [
      ...new Set(
        (opts.staticHeaderNames ?? [])
          .map(h => h.trim().toLowerCase())
          .filter(h => this.cfg.headerPattern.test(h)),
      ),
    ].sort()
    if (staticNames.length > 0) {
      const sortedEntries = [...entries].sort(
        (a, b) =>
          a.ownerPersona.localeCompare(b.ownerPersona) ||
          a.entityKind.localeCompare(b.entityKind) ||
          a.fieldName.localeCompare(b.fieldName) ||
          a.resourceId.localeCompare(b.resourceId),
      )
      for (const headerName of staticNames) {
        const kinds = this.cfg.kindsByHeader[headerName]
        if (!kinds?.length) continue
        const kindSet = new Set(kinds)
        for (const entry of sortedEntries) {
          if (entry.role === 'anon' || entry.tenant === 'public' || entry.tenant === 'unresolved')
            continue
          if (targetKey && entry.ownerPersona.toLowerCase() !== targetKey) continue
          const fieldKind = this.cfg.entityKindFromKey(entry.fieldName)
          if (
            !kindSet.has(entry.entityKind.toLowerCase()) &&
            (!fieldKind || !kindSet.has(fieldKind.toLowerCase()))
          ) {
            continue
          }
          const cleanVal = isSafeTenantHeaderValue(entry.resourceId, this.cfg.isSafeEntityId)
          if (!cleanVal) continue
          pushIfRoom({
            headerName,
            value: cleanVal,
            personaId: entry.ownerPersona,
            tenant: entry.tenant,
            source: 'ledger_entity',
          })
        }
      }
    }
    return out.sort(
      (a, b) =>
        a.personaId.localeCompare(b.personaId) ||
        a.headerName.localeCompare(b.headerName) ||
        TENANT_HEADER_SOURCE_RANK[a.source] - TENANT_HEADER_SOURCE_RANK[b.source] ||
        a.value.localeCompare(b.value),
    )
  }
}

function tryParseJsonBounded(raw: string | null | undefined): unknown {
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return undefined
  try {
    return JSON.parse(trimmed.slice(0, MAX_FRAME_PARSE_BYTES))
  } catch {
    return undefined
  }
}

/** Decode structured JSON or Next.js Flight payloads carried by a Plane-1 `CapturedWireFrame`. */
export function decodeCapturedFramePayloads(frame: CapturedWireFrame): {
  readonly responsePayload: unknown
  readonly requestPayload: unknown
} {
  let responsePayload: unknown
  if (frame.status >= 200 && frame.status < 300 && frame.rawResponseBody) {
    const flight = () =>
      extractNextActionFlightData(frame.responseHeaders, frame.rawResponseBody, frame.origin)
    responsePayload =
      frame.responseMediaType === 'text/x-component'
        ? flight()
        : (tryParseJsonBounded(frame.rawResponseBody) ?? flight())
  }
  return { responsePayload, requestPayload: tryParseJsonBounded(frame.rawRequestBody) }
}

/** Parent-path entity mapping used by redirect/URL path harvesting (singularized before lookup). */
export const PATH_PARENT_SEGMENT_MAP: Readonly<
  Record<string, { readonly entityKind: string; readonly fieldName: string }>
> = {
  environment: { entityKind: 'environment', fieldName: 'environmentId' },
  organization: { entityKind: 'organization', fieldName: 'organizationId' },
  organisation: { entityKind: 'organization', fieldName: 'organizationId' },
  org: { entityKind: 'organization', fieldName: 'organizationId' },
  project: { entityKind: 'project', fieldName: 'projectId' },
  workspace: { entityKind: 'workspace', fieldName: 'workspaceId' },
  team: { entityKind: 'team', fieldName: 'teamId' },
  survey: { entityKind: 'survey', fieldName: 'surveyId' },
  document: { entityKind: 'document', fieldName: 'documentId' },
  folder: { entityKind: 'folder', fieldName: 'folderId' },
  account: { entityKind: 'account', fieldName: 'accountId' },
  tenant: { entityKind: 'tenant', fieldName: 'tenantId' },
  company: { entityKind: 'company', fieldName: 'companyId' },
  space: { entityKind: 'space', fieldName: 'spaceId' },
  site: { entityKind: 'site', fieldName: 'siteId' },
  app: { entityKind: 'app', fieldName: 'appId' },
  group: { entityKind: 'group', fieldName: 'groupId' },
  member: { entityKind: 'member', fieldName: 'memberId' },
  user: { entityKind: 'user', fieldName: 'userId' },
}

export interface PathEntityCandidate {
  readonly resourceId: string
  readonly entityKind: string
  readonly fieldName: string
}

/**
 * Parse same-origin redirect / URL path segments (`/<collection>/<id>`) into candidate parent entities,
 * ignoring auth/login paths, cross-origin URLs, and generic segments.
 */
export function extractRedirectPathEntities(input: {
  readonly origin: string
  readonly urlOrPath: string
  readonly status?: number
  readonly authRedirectRe: RegExp
  readonly genericSegments: ReadonlySet<string>
  readonly isSafeEntityId: (
    raw: unknown,
    keyed: boolean,
    secrets?: readonly NamedSecret[],
  ) => string | null
  readonly secrets?: readonly NamedSecret[]
}): PathEntityCandidate[] {
  if (input.status !== undefined && (input.status < 200 || input.status >= 400)) return []
  const rawTarget = input.urlOrPath.trim()
  if (!rawTarget || rawTarget.startsWith('#') || /^(?:javascript|data|mailto):/i.test(rawTarget))
    return []
  let pathname: string
  try {
    const base = new URL(input.origin)
    const parsed = new URL(rawTarget, base)
    if (parsed.origin.toLowerCase() !== base.origin.toLowerCase()) return []
    pathname = parsed.pathname
  } catch {
    return []
  }
  if (!pathname || input.authRedirectRe.test(pathname)) return []
  const segs = pathname.split('/').filter(Boolean)
  const secrets = input.secrets ?? []
  const out: PathEntityCandidate[] = []
  for (let i = 0; i < segs.length - 1; i += 1) {
    const segKey = singularizeEntity(segs[i]!)
    const meta = PATH_PARENT_SEGMENT_MAP[segs[i]!.toLowerCase()] ?? PATH_PARENT_SEGMENT_MAP[segKey]
    if (!meta) continue
    let decoded = segs[i + 1]!
    try {
      decoded = decodeURIComponent(decoded)
    } catch {
      /* keep raw */
    }
    const lowerVal = decoded.trim().toLowerCase()
    const isParent =
      lowerVal in PATH_PARENT_SEGMENT_MAP || singularizeEntity(lowerVal) in PATH_PARENT_SEGMENT_MAP
    if (!lowerVal || isParent || input.genericSegments.has(lowerVal)) continue
    const cleanId = input.isSafeEntityId(decoded, false, secrets)
    if (!cleanId) continue
    out.push({ resourceId: cleanId, entityKind: meta.entityKind, fieldName: meta.fieldName })
    i += 1
  }
  return out
}

export interface CapturedFrameIngestCallbacks {
  readonly recordHeaders: (
    persona: string,
    headers: Readonly<Record<string, unknown>>,
    secrets: readonly NamedSecret[],
  ) => number
  readonly ingestResponsePayload: (
    frame: CapturedWireFrame,
    payload: unknown,
    ownerPersona: string,
    secrets: readonly NamedSecret[],
  ) => number
  readonly ingestPathIds: (
    frame: CapturedWireFrame,
    ownerPersona: string,
    secrets: readonly NamedSecret[],
  ) => number
  readonly ingestRequestPayload: (
    frame: CapturedWireFrame,
    payload: unknown,
    ownerPersona: string,
    secrets: readonly NamedSecret[],
  ) => number
}

/** Orchestrate header + JSON/Flight response + path + request-body extraction for one Plane-1 `CapturedWireFrame`. */
export function ingestCapturedFrameWith(
  frame: CapturedWireFrame,
  secrets: readonly NamedSecret[],
  cb: CapturedFrameIngestCallbacks,
): { readonly entitiesAdded: number; readonly headersAdded: number } {
  const ownerPersona = frame.persona.trim() || 'anon'
  const headersAdded = cb.recordHeaders(ownerPersona, frame.requestHeaders, secrets)
  let entitiesAdded = 0
  const { responsePayload, requestPayload } = decodeCapturedFramePayloads(frame)
  if (responsePayload && typeof responsePayload === 'object') {
    entitiesAdded += cb.ingestResponsePayload(frame, responsePayload, ownerPersona, secrets)
  }
  if (frame.status >= 200 && frame.status < 400) {
    entitiesAdded += cb.ingestPathIds(frame, ownerPersona, secrets)
  }
  const okReq =
    frame.status >= 200 &&
    frame.status < 300 &&
    requestPayload &&
    typeof requestPayload === 'object'
  if (okReq) entitiesAdded += cb.ingestRequestPayload(frame, requestPayload, ownerPersona, secrets)
  return { entitiesAdded, headersAdded }
}

const PREFIX_TO_ENTITY: Readonly<Record<string, string>> = {
  org: 'organization',
  env: 'environment',
  seg: 'segment',
  srv: 'survey',
  surv: 'survey',
  ws: 'workspace',
  proj: 'project',
  prj: 'project',
  doc: 'document',
  cmp: 'company',
  team: 'team',
  tm: 'team',
  usr: 'user',
  acct: 'account',
  inv: 'invoice',
  ord: 'order',
  cus: 'customer',
  sub: 'subscription',
  repo: 'repository',
  file: 'file',
  wh: 'webhook',
  tkt: 'ticket',
  msg: 'message',
  fld: 'folder',
}

const WRAPPER_KEYS: ReadonlySet<string> = new Set(
  'data result results json meta values node nodes edge edges item items record records payload response body output value object entity attributes fields row rows list entries created updated viewer me current info detail details'.split(
    ' ',
  ),
)

const OP_TYPE_WORDS: ReadonlySet<string> = new Set(
  'query mutation subscription batch persisted truncated anonymous'.split(' '),
)

export function singularizeEntity(raw: string): string {
  const s = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
  if (!s) return 'resource'
  if (s.endsWith('ies') && s.length > 4) return `${s.slice(0, -3)}y`
  if (s.endsWith('ses') && s.length > 4) return s.slice(0, -2)
  if (s.endsWith('s') && !s.endsWith('ss') && s.length > 3) return s.slice(0, -1)
  return s
}

export function entityKindFromIdPrefix(resourceId: string): string | null {
  const sep = resourceId.indexOf('_')
  if (sep < 2 || sep > 10) return null
  return PREFIX_TO_ENTITY[resourceId.slice(0, sep).toLowerCase()] ?? null
}

export function isWrapperObjectKey(key: string): boolean {
  return WRAPPER_KEYS.has(key.toLowerCase())
}

export function entityKindFromKeyWith(key: string, mutationVerbPrefixRe: RegExp): string | null {
  const trimmed = key.trim()
  if (!trimmed || WRAPPER_KEYS.has(trimmed.toLowerCase())) return null
  if (trimmed.toLowerCase().endsWith('_id') && trimmed.length > 3)
    return singularizeEntity(trimmed.slice(0, -3))
  if (trimmed.endsWith('Id') && trimmed.length > 2) return singularizeEntity(trimmed.slice(0, -2))
  const verbMatch = mutationVerbPrefixRe.exec(trimmed)
  if (verbMatch?.[1]) return singularizeEntity(verbMatch[1])
  if (/^[a-zA-Z][a-zA-Z0-9_-]{1,36}$/.test(trimmed)) return singularizeEntity(trimmed)
  return null
}

export function firstEntityKindWith(
  parts: readonly string[],
  genericSegments: ReadonlySet<string>,
  toKind: (part: string) => string | null,
  skip: (part: string) => boolean,
): string | null {
  for (const part of parts) {
    if (!part || genericSegments.has(part.toLowerCase()) || skip(part)) continue
    const fromKey = toKind(part)
    if (fromKey && !genericSegments.has(fromKey)) return fromKey
  }
  return null
}

export function isOpTypeWord(part: string): boolean {
  return OP_TYPE_WORDS.has(part.toLowerCase())
}

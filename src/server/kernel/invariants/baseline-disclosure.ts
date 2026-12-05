/**
 * Invariant 1 — Baseline-Differential Disclosure (V9-C1 microkernel). A disclosure claim confirms only
 * when the probe payload differs from the caller's own-tenant / directory baseline in substantive, non-reflected content;
 * low-entropy catalog/metadata envelopes (directories, rosters, singular `{ doc: {...} }` wrappers) never confirm alone.
 *
 *   - `isReadOnlyDirectoryOrMetadataImpact`: catalog-key directory/metadata envelope detector (`docs`<->`doc`).
 *   - `analyzeCrossTenantTerminalEvidence`: positive, non-reflected foreign-tenant evidence (request tokens stripped;
 *     own-tenant text-baseline differential for structured-text foreign-path exports).
 *   - `diffDisclosureKeySets`: key-set + entropy diff of a probe payload vs. baselines (explanatory only).
 *   - `evaluateBaselineDisclosureInvariant`: the verdict (`holds` iff cross-tenant disclosure is satisfied).
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import { stepReadsState } from '../../oracle-invariants.ts'
import { extractTenantMarkers } from '../../v8-oracle-families.ts'
import { cleanExactPath, collectServerMintedEntityIds } from '../../v8-oracle-hydrate.ts'
import { isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'
import { hasOwnTenantTextBaselineDifferential, toTextExportView } from '../support/text-export-evidence.ts'
import { isAnonEquivalentEntry } from './credential-provenance.ts'
import { isEntryReadOperation } from './victim-setup-idor.ts'

const PRIVILEGED_SENSITIVE_PATH_RE = /(?:^|\/)(?:vault|audit|secrets?|credentials?|keys?|tokens?|billing|payouts?|ledger|settlements?|treasury|backups?|exports?|downloads?|records?|admin|owner|internal|webhooks?|deployments?|releases?)(?:\/|$)/i
const READONLY_DIRECTORY_PATH_RE =
  /(?:^|\/)(?:members?|roster|directory|org_?directory|users|people|teams?|groups?|metadata|profiles?|orgs?|organizations?|workspaces?)(?:\/[^/]+)?(?:\/(?:members?|roster|directory|users|metadata|profile|info|summary))?$/i
/**
 * Plural content-container listing keys. Each one's singular form (trailing `s` stripped) is derived structurally as a
 * single-object metadata envelope (`docs` <-> `doc`), so a new container noun never needs a second hand-written entry.
 */
const CONTENT_CONTAINER_LISTING_KEYS: readonly string[] = Object.freeze(['docs', 'documents', 'files', 'items', 'projects'])
const singularEnvelopeKeyOf = (pluralKey: string): string => pluralKey.replace(/s$/, '')
/** Singular single-object metadata wrappers (`{ doc: { id, title, folder } }`): allowlisted directory markers only when wrapping a plain object, never listing keys. */
const DIRECTORY_SINGULAR_WRAPPER_KEYS: ReadonlySet<string> = new Set(CONTENT_CONTAINER_LISTING_KEYS.map(singularEnvelopeKeyOf))
const DIRECTORY_KEY_ALLOWLIST: ReadonlySet<string> = new Set([
  'id', 'userid', 'user_id', 'memberid', 'member_id', 'email', 'pendingemail', 'pending_email',
  'name', 'displayname', 'display_name', 'username', 'handle', 'role', 'roles', 'slug', 'region',
  'plan', 'tier', 'org', 'orgid', 'org_id', 'organization', 'organizationid', 'organization_id',
  'tenant', 'tenantid', 'tenant_id', 'workspace', 'workspaceid', 'workspace_id', 'status',
  'active', 'createdat', 'created_at', 'updatedat', 'updated_at', 'modifiedat', 'modified_at',
  'createdby', 'created_by', 'updatedby', 'updated_by', 'count', 'total', 'members',
  'users', 'roster', 'directory', 'teams', 'groups', 'orgs', 'organizations', 'metadata', 'profile',
  'title', 'folder', 'folders', 'docs', 'documents', 'items', 'files', 'projects', 'workspaces', ...DIRECTORY_SINGULAR_WRAPPER_KEYS,
  'category', 'type', 'kind', 'label', 'labels', 'tag', 'tags', 'visibility', 'public', 'shared',
  'parentid', 'parent_id', 'folderid', 'folder_id', 'page', 'limit', 'offset', 'cursor',
  'nextcursor', 'next_cursor', 'hasmore', 'has_more', 'archived', 'pinned', 'starred', 'version',
  'owner', 'ownerid', 'owner_id', 'mimetype', 'mime_type', 'contenttype', 'content_type',
  'size', 'bytes', 'length', 'filename', 'file_name',
  'extension', 'ext', 'etag', 'icon', 'color', 'order', 'position', 'readonly', 'read_only',
])
const DIRECTORY_MARKER_KEYS: ReadonlySet<string> = new Set([
  'members', 'roster', 'directory', 'users', 'pendingemail', 'pending_email', 'email', 'role', 'roles',
  'org', 'orgs', 'metadata', 'profile', 'docs', 'documents', 'folders', 'files', 'items', 'workspaces',
  'workspace', 'projects', 'teams', 'groups', 'folder', ...DIRECTORY_SINGULAR_WRAPPER_KEYS,
])
/** Explicit read-only directory/metadata path prefixes where a single-object allowlisted payload on PATCH/POST/PUT without corroborated readback stays read-only. */
const EXPLICIT_DIRECTORY_METADATA_PATH_RE = /(?:^|\/)(?:directory|org_?directory|roster|metadata|profiles?)(?:\/|$)/i
const ELEVATED_ROLE_OUTCOME_RE = /\b(?:owner|admin|super_?admin|root|finance|billing|security|operator|maintainer|manager)\b/i
/** Keys whose object/array value makes a payload a directory LISTING or metadata document (not a single-entity write acknowledgement). */
const DIRECTORY_LISTING_KEYS: ReadonlySet<string> = new Set(['members', 'roster', 'directory', 'users', 'orgs', 'organizations', 'teams', 'groups', 'workspaces', 'folders', 'metadata', 'profile', ...CONTENT_CONTAINER_LISTING_KEYS])
const SENSITIVE_PAYLOAD_KEY_RE = /secret|passw|private|credential|api_?key|vault|audit|ledger|balance|amount|payout|settlement|token|signing|canary|ssn|card|iban/i


type MetadataEnvelopeShape = 'plural_listing' | 'singular_wrapper' | 'malformed_singular' | null
const isPlainObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v)
/** Structural envelope shape of one (lowercased) payload key: a plural listing over an object/array, or a singular wrapper that must wrap a plain object. */
function metadataEnvelopeShape(lk: string, v: unknown): MetadataEnvelopeShape {
  if (DIRECTORY_LISTING_KEYS.has(lk)) return v && typeof v === 'object' ? 'plural_listing' : null
  if (DIRECTORY_SINGULAR_WRAPPER_KEYS.has(lk)) return isPlainObject(v) ? 'singular_wrapper' : 'malformed_singular'
  return null
}
type DisclosureKeyKind = 'sensitive' | 'non_catalog' | 'malformed_envelope' | 'catalog'
/** Catalog classification of one payload key: low-entropy directory/metadata catalog keys vs. sensitive or non-catalog (substantive) fields. */
function classifyDisclosureKey(key: string, value: unknown): DisclosureKeyKind {
  const lk = key.toLowerCase()
  if (SENSITIVE_PAYLOAD_KEY_RE.test(lk)) return 'sensitive'
  if (!DIRECTORY_KEY_ALLOWLIST.has(lk)) return 'non_catalog'
  return metadataEnvelopeShape(lk, value) === 'malformed_singular' ? 'malformed_envelope' : 'catalog'
}

/**
 * True when a terminal exchange only exposes a directory/roster/member/metadata listing (never
 * sufficient alone to confirm `privilege_escalation`, `bfla`, or cross-tenant reads without private
 * payload content, mutation + readback, or a verified v8 oracle family). A mutating `PATCH`/`POST`/`PUT`
 * whose response is a static directory listing (object-nested or top-level array) or a static single-object
 * public directory/metadata document on an explicit directory/metadata path counts too unless a
 * host-corroborated post-mutation readback delta exists: the write verb alone is not evidence of a state
 * change (a single-entity write acknowledgement or elevated role mutation keeps its existing treatment).
 */
export function isReadOnlyDirectoryOrMetadataImpact(termEx: HostTranscriptEntry | undefined, postMutationDeltaCorroborated = false): boolean {
  if (!termEx) return false
  const mutatingVerb = /^(?:PATCH|POST|PUT)$/i.test(termEx.step.method.trim())
  if (!stepReadsState(termEx.step) && (!mutatingVerb || postMutationDeltaCorroborated)) return false
  const cleanPath = cleanExactPath(termEx.step.route ?? termEx.step.pathAndQuery)
  if (cleanPath && PRIVILEGED_SENSITIVE_PATH_RE.test(cleanPath)) return false
  const isDirPath = Boolean(cleanPath && READONLY_DIRECTORY_PATH_RE.test(cleanPath))
  const isExplicitDirPath = Boolean(cleanPath && EXPLICIT_DIRECTORY_METADATA_PATH_RE.test(cleanPath))
  let parsed = termEx.step.json
  if (parsed === undefined && typeof termEx.step.body === 'string' && /^[\[{]/.test(termEx.step.body.trim())) {
    try { parsed = JSON.parse(termEx.step.body) } catch { parsed = undefined }
  }
  if (!parsed || typeof parsed !== 'object') return isDirPath && !mutatingVerb
  let hasDirMarker = false
  let hasListing = Array.isArray(parsed) && parsed.length > 0
  let hasElevatedRoleOutcome = false
  let allAllowed = true
  let visited = 0
  const walk = (node: unknown, depth: number): void => {
    if (!allAllowed || depth > 4 || visited > 128 || node == null || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const x of node.slice(0, 32)) walk(x, depth + 1); return }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      visited += 1
      if (classifyDisclosureKey(k, v) !== 'catalog') { allAllowed = false; return }
      const lk = k.toLowerCase()
      if (DIRECTORY_MARKER_KEYS.has(lk)) hasDirMarker = true
      if (metadataEnvelopeShape(lk, v) === 'plural_listing') hasListing = true
      if ((lk === 'role' || lk === 'roles') && ((typeof v === 'string' && ELEVATED_ROLE_OUTCOME_RE.test(v)) || (Array.isArray(v) && v.some(x => typeof x === 'string' && ELEVATED_ROLE_OUTCOME_RE.test(x))))) hasElevatedRoleOutcome = true
      if (v && typeof v === 'object') walk(v, depth + 1)
    }
  }
  walk(parsed, 0)
  return allAllowed && (mutatingVerb && !stepReadsState(termEx.step) ? (hasListing || (isExplicitDirPath && !hasElevatedRoleOutcome)) : (hasDirMarker || isDirPath))
}

const TENANT_TEXT_KEY_RE = /^(?:tenant|tenant_id|tenantid|org|org_id|orgid|organization|organization_id|workspace|workspace_id|owner_tenant|owner_tenant_id|merchant_id)$/i
const TENANT_HEADER_NOISE: ReadonlySet<string> = new Set(['tenant', 'tenant_id', 'tenantid', 'org', 'org_id', 'orgid', 'value', 'field', 'key', 'id', 'slug', 'name'])

function collectRequestTokensBySource(entry: HostTranscriptEntry): { pathTokens: Set<string>; queryAndBodyTokens: Set<string> } {
  const pathTokens = new Set<string>(), queryAndBodyTokens = new Set<string>()
  const add = (target: Set<string>, raw: string | null | undefined): void => {
    const t = (raw ?? '').trim().toLowerCase()
    if (t.length >= 2 && t.length <= 256) target.add(t)
  }
  const pq = entry.step.pathAndQuery ?? entry.step.route ?? ''
  if (pq) {
    const [pathPart = '', queryPart = ''] = pq.split('?', 2)
    for (const seg of pathPart.split('/')) {
      if (!seg) continue
      add(pathTokens, seg)
      try { add(pathTokens, decodeURIComponent(seg)) } catch { /* ignore */ }
    }
    if (queryPart) {
      for (const v of new URLSearchParams(queryPart.split('#', 1)[0]!).values()) add(queryAndBodyTokens, v)
    }
  }
  const walk = (v: unknown, d: number): void => {
    if (d > 4 || queryAndBodyTokens.size > 128 || v == null) return
    if (typeof v === 'string') add(queryAndBodyTokens, v)
    else if (Array.isArray(v)) for (const x of v.slice(0, 32)) walk(x, d + 1)
    else if (typeof v === 'object') for (const x of Object.values(v as Record<string, unknown>)) walk(x, d + 1)
  }
  walk(entry.step.requestJson, 0)
  return { pathTokens, queryAndBodyTokens }
}

function hasSubstantiveJsonRecords(json: unknown): boolean {
  if (!json || typeof json !== 'object') return false
  if (Array.isArray(json)) return json.some(x => x && typeof x === 'object')
  for (const [k, v] of Object.entries(json as Record<string, unknown>)) {
    if (SENSITIVE_PAYLOAD_KEY_RE.test(k) && v !== null && v !== undefined && v !== '') return true
    if (Array.isArray(v) && v.some(x => x && typeof x === 'object' && Object.keys(x as Record<string, unknown>).length >= 2)) return true
  }
  return false
}

/** Tenant markers from key-value (`tenant,acme` / `tenant_id=org_b`) or tabular CSV text exports. */
export function extractCsvOrKvTenantMarkers(body: string | undefined): Set<string> {
  const out = new Set<string>()
  if (typeof body !== 'string' || !body.trim()) return out
  const lines = body.split(/\r?\n/).map(l => l.trim()).filter(Boolean).slice(0, 128)
  if (lines.length === 0) return out
  // 1. Key-value CSV or `key=val` / `key: val` rows (e.g. `tenant,acme` or `tenant_id=org_b`).
  for (const line of lines) {
    const m = /^([A-Za-z_][A-Za-z0-9_-]{1,32})\s*[,:=]\s*"?([A-Za-z0-9._-]{2,64})"?$/.exec(line)
    if (!m) continue
    const key = m[1]!.toLowerCase(), val = m[2]!.toLowerCase()
    if (TENANT_TEXT_KEY_RE.test(key) && !TENANT_HEADER_NOISE.has(val)) out.add(val)
  }
  // 2. Tabular CSV header row (`id,tenant,amount\n1,org_b,500`). Skip when Step 1 already parsed
  //    2-column `key,value` rows (e.g. `tenant,acme\ncanary,...`) so column-0 keys aren't misread as tenants.
  const hdrCols = lines[0]!.split(',').map(c => c.trim().replace(/^"|"$/g, '').toLowerCase())
  if (out.size > 0 && hdrCols.length === 2 && TENANT_TEXT_KEY_RE.test(hdrCols[0]!)) return out
  const tenantColIdxs = hdrCols.map((c, i) => (TENANT_TEXT_KEY_RE.test(c) ? i : -1)).filter(i => i >= 0)
  if (tenantColIdxs.length > 0 && lines.length >= 2) {
    for (const row of lines.slice(1, 64)) {
      const cells = row.split(',').map(c => c.trim().replace(/^"|"$/g, '').toLowerCase())
      for (const idx of tenantColIdxs) {
        const val = cells[idx]
        if (val && val.length >= 2 && val.length <= 64 && !TENANT_HEADER_NOISE.has(val)) out.add(val)
      }
    }
  }
  return out
}

const STATIC_WEB_ASSET_CT_RE =
  /^(?:text\/css|application\/(?:x-)?javascript|text\/javascript|application\/ecmascript|text\/ecmascript|font\/|application\/font-|application\/vnd\.ms-fontobject)/i
const STATIC_WEB_ASSET_EXT_RE =
  /\.(?:css|js|mjs|woff2?|ttf|otf|eot)$/i

function isStaticWebAssetEntry(entry: HostTranscriptEntry): boolean {
  const rawCt = Object.entries(entry.step.responseHeaders ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? ''
  const ct = rawCt.split(';', 1)[0]!.trim().toLowerCase()
  if (ct && STATIC_WEB_ASSET_CT_RE.test(ct)) return true
  const cleanPath = cleanExactPath(entry.step.route ?? entry.step.pathAndQuery)
  return Boolean((!ct || ct === 'application/octet-stream') && cleanPath && STATIC_WEB_ASSET_EXT_RE.test(cleanPath))
}

function isCsvOrJsonEntry(entry: HostTranscriptEntry): boolean {
  if (entry.step.json !== undefined) return true
  const body = typeof entry.step.body === 'string' ? entry.step.body.trim() : ''
  if (body && /^[\[{]/.test(body)) return true
  const ct = Object.entries(entry.step.responseHeaders ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1]?.toLowerCase() ?? ''
  if (ct.includes('json') || ct.includes('csv')) return true
  if (body && /^[^\r\n,]+,[^\r\n,]+(?:\r?\n[^\r\n,]+,[^\r\n,]+)+/.test(body)) return true
  return false
}

export interface CrossTenantTerminalAnalysis {
  ownTenantOnly: boolean
  hasForeignTenantData: boolean
  reflectedTenantOnly: boolean
  crossTenantSatisfied: boolean
}

/**
 * Positive non-reflected cross-tenant evidence evaluator for `CROSS_TENANT_CLASS_RE`.
 * Strips attacker-supplied request URL path/query/body tokens from JSON and CSV tenant markers so a reflected segment never proves foreign impact; a structured-text
 * foreign-path export keeps path markers only with `hasCleanDeniedTerminalControl` (clean 401/403 on the exact terminal route) plus an own-tenant baseline differential.
 */
export function analyzeCrossTenantTerminalEvidence(
  termEx: HostTranscriptEntry | undefined,
  attackerTenants: ReadonlySet<string>,
  isStub: boolean,
  hasBody: boolean,
  upstreamEntries: readonly HostTranscriptEntry[],
  hasPostMutation: boolean,
  hasVerifiedMultiHopTermEdge: boolean,
  tenantAliases?: Readonly<Record<string, string>>, hasCleanDeniedTerminalControl = false,
): CrossTenantTerminalAnalysis {
  if (!termEx) {
    return { ownTenantOnly: false, hasForeignTenantData: false, reflectedTenantOnly: false, crossTenantSatisfied: hasPostMutation }
  }
  const canon = (t: string): string => (tenantAliases && Object.hasOwn(tenantAliases, t) ? tenantAliases[t]! : t)
  const isStaticAsset = isStaticWebAssetEntry(termEx)
  const jsonMarkers = extractTenantMarkers(termEx.step.json, termEx.step.body)
  const textMarkers = termEx.step.json === undefined && !isStaticAsset ? extractCsvOrKvTenantMarkers(termEx.step.body) : new Set<string>()
  const allMarkers = new Set<string>([...jsonMarkers, ...textMarkers].map(canon))
  const rawToks = collectRequestTokensBySource(termEx), pathTokens = new Set<string>([...rawToks.pathTokens].map(canon)), queryAndBodyTokens = new Set<string>([...rawToks.queryAndBodyTokens].map(canon))
  const reqCitesOwnTenant = attackerTenants.size > 0
    && ([...pathTokens, ...queryAndBodyTokens].some(t => attackerTenants.has(t)))
  const foreignPathTextExport = hasCleanDeniedTerminalControl && termEx.step.json === undefined && !isStaticAsset && !isStub && hasBody && attackerTenants.size > 0 && ![...pathTokens].some(t => attackerTenants.has(t)) && hasOwnTenantTextBaselineDifferential(toTextExportView(termEx), upstreamEntries.map(toTextExportView), new Set([...pathTokens].filter(t => allMarkers.has(t) && !attackerTenants.has(t) && !queryAndBodyTokens.has(t))), attackerTenants, canon)
  const stripPathTokens = !foreignPathTextExport && (termEx.step.json === undefined || reqCitesOwnTenant || !hasSubstantiveJsonRecords(termEx.step.json))
  const strippedTokens = stripPathTokens
    ? new Set<string>([...pathTokens, ...queryAndBodyTokens])
    : queryAndBodyTokens
  const nonReflected = new Set<string>([...allMarkers].filter(m => !strippedTokens.has(m)))

  const ownTenantOnly = allMarkers.size > 0 && attackerTenants.size > 0 && [...allMarkers].every(t => attackerTenants.has(t))
  const reflectedTenantOnly = allMarkers.size > 0 && nonReflected.size === 0
  const directForeign = Boolean(!isStub && hasBody && attackerTenants.size > 0 && [...nonReflected].some(t => !attackerTenants.has(t)))

  const upstreamNonReflectedForeign = Boolean(
    !isStub && hasBody && !ownTenantOnly && attackerTenants.size > 0
    && upstreamEntries.some(e => {
      const m = new Set([...extractTenantMarkers(e.step.json, e.step.body, true)].map(canon))
      if (m.size === 0) return false
      const u = collectRequestTokensBySource(e), uP = new Set([...u.pathTokens].map(canon)), uQ = new Set([...u.queryAndBodyTokens].map(canon))
      return [...m].some(t => !uP.has(t) && !uQ.has(t) && !attackerTenants.has(t))
    }),
  )

  const hasForeignTenantData = directForeign || upstreamNonReflectedForeign
  const opaquePlainTextMultiHop = Boolean(
    !isStub && hasBody && !ownTenantOnly && !reflectedTenantOnly && !isCsvOrJsonEntry(termEx) && !isStaticAsset && hasVerifiedMultiHopTermEdge,
  )
  const crossTenantSatisfied = hasPostMutation || hasForeignTenantData || opaquePlainTextMultiHop

  return { ownTenantOnly, hasForeignTenantData, reflectedTenantOnly, crossTenantSatisfied }
}

// --- Structural baseline key-set & non-catalog entropy diff --------------------------------------------------------

/** Remediation reason when a cross-tenant disclosure claim lacks positive non-reflected foreign evidence. */
export const CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON = 'terminal_impact_unproven: cross-tenant class requires positive non-reflected foreign tenant data (request URL/query tokens stripped) or persisted mutation readback.'
/** BAC single-principal 404 -> 200 read: crosses no victim, tenant, or privilege boundary. */
export const SAME_PERSONA_SELF_FLOW_REASON = 'same_persona_self_flow_not_bola: no victim tenant, foreign data, or 401/403 privilege boundary.'
type Hte = HostTranscriptEntry
/** Every exchange is the terminal's own account, anon-equivalent, or a same-key (tenant + role) peer, and none is 401/403. */
export const isSinglePrincipalChain = (exs: readonly (Hte | undefined)[], termEx: Hte, sameAcct: (a: Hte, b: Hte) => boolean,
  peerKeys: readonly ((e: Hte) => unknown)[]): boolean => exs.every(e => !e || (sameAcct(e, termEx) || isAnonEquivalentEntry(e)
    || peerKeys.every(f => f(e) && f(e) === f(termEx))) && !isHttpAuthDenied(e.step.status))
/** Write mints a server id or unechoed id/_id/uuid. */
export const mintsNewId = (e: Hte): boolean => collectServerMintedEntityIds([e]).size > 0 || (!isEntryReadOperation(e) && !stepReadsState(e.step)
  && [...JSON.stringify(e.step.json ?? 0).matchAll(/"(?:_?id|uuid)":"?([\w-]+)/gi)].some(m => !`${e.step.pathAndQuery ?? e.step.route ?? ''} ${
    JSON.stringify(e.step.requestJson)}`.split(/[^\w-]+/).includes(m[1]!)))
const MAX_KEYSET_DEPTH = 4
const MAX_KEYSET_PATHS = 256
const MIN_HIGH_ENTROPY_LEN = 16
const MIN_HIGH_ENTROPY_BITS_PER_CHAR = 3.5

/** Shannon entropy (bits/char) of a string. */
function shannonBitsPerChar(s: string): number {
  const counts = new Map<string, number>()
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let bits = 0
  for (const n of counts.values()) { const p = n / s.length; bits -= p * Math.log2(p) }
  return bits
}
const isHighEntropyValue = (v: unknown): boolean => typeof v === 'string' && v.trim().length >= MIN_HIGH_ENTROPY_LEN && !/\s/.test(v.trim()) && shannonBitsPerChar(v.trim()) >= MIN_HIGH_ENTROPY_BITS_PER_CHAR

interface KeyPathLeaf { readonly key: string; readonly value: unknown }
/** Structural key paths (`a.b[].c`, lowercased) of a JSON payload; array elements share their parent path. */
function collectKeyPaths(node: unknown, prefix: string, depth: number, out: Map<string, KeyPathLeaf[]>): void {
  if (depth > MAX_KEYSET_DEPTH || out.size >= MAX_KEYSET_PATHS || node === null || typeof node !== 'object') return
  if (Array.isArray(node)) { for (const x of node.slice(0, 32)) collectKeyPaths(x, `${prefix}[]`, depth + 1, out); return }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const path = prefix ? `${prefix}.${k.toLowerCase()}` : k.toLowerCase()
    const leaves = out.get(path) ?? []
    leaves.push({ key: k, value: v })
    out.set(path, leaves)
    collectKeyPaths(v, path, depth + 1, out)
  }
}
/** Distinct trimmed string leaf values (`walkJsonLeaves`, truncating past depth 5 / 32-item arrays / `MAX_KEYSET_PATHS` values). */
function collectLeafValues(node: unknown, out: Set<string>): void {
  walkJsonLeaves(node, {
    maxDepth: MAX_KEYSET_DEPTH + 1, maxLeaves: MAX_KEYSET_PATHS - out.size, maxArrayItems: 32, onOverflow: 'truncate',
    admit: l => { const v = l.value.trim(); if (l.kind !== 'string' || out.has(v)) return false; out.add(v); return true },
  })
}

export interface DisclosureKeySetDiff {
  /** Key paths in the probe payload absent from every baseline payload. */
  readonly novelKeys: readonly string[]
  /** Novel key paths that are sensitive, non-catalog, or a malformed singular envelope (substantive content). */
  readonly novelSubstantiveKeys: readonly string[]
  /** Probe string leaves that are high-entropy, non-catalog, and absent from every baseline value. */
  readonly novelHighEntropyValues: number
  /** True when the probe exposes substantive content beyond its own-tenant / directory baseline. */
  readonly substantive: boolean
}

/**
 * Structural key-set & non-catalog entropy diff of a probe payload against own-tenant / directory baseline payloads.
 * Catalog/metadata envelope keys are low-entropy by construction; only sensitive or non-catalog novel keys, or novel
 * high-entropy non-catalog values, count as substantive.
 */
export function diffDisclosureKeySets(probe: unknown, baselines: readonly unknown[]): DisclosureKeySetDiff {
  const probePaths = new Map<string, KeyPathLeaf[]>(), basePaths = new Map<string, KeyPathLeaf[]>(), baseValues = new Set<string>()
  collectKeyPaths(probe, '', 0, probePaths)
  for (const b of baselines) { collectKeyPaths(b, '', 0, basePaths); collectLeafValues(b, baseValues) }
  const novelKeys: string[] = [], novelSubstantiveKeys: string[] = []
  let novelHighEntropyValues = 0
  for (const [path, leaves] of probePaths) {
    const kinds = leaves.map(l => classifyDisclosureKey(l.key, l.value))
    if (!basePaths.has(path)) {
      novelKeys.push(path)
      if (kinds.some(k => k !== 'catalog')) novelSubstantiveKeys.push(path)
    }
    leaves.forEach((l, i) => { if (kinds[i] !== 'catalog' && isHighEntropyValue(l.value) && !baseValues.has(String(l.value).trim())) novelHighEntropyValues += 1 })
  }
  return { novelKeys, novelSubstantiveKeys, novelHighEntropyValues, substantive: novelSubstantiveKeys.length > 0 || novelHighEntropyValues > 0 }
}

const payloadOf = (e: HostTranscriptEntry): unknown => {
  if (e.step.json !== undefined) return e.step.json
  const body = typeof e.step.body === 'string' ? e.step.body.trim() : ''
  if (!/^[\[{]/.test(body)) return undefined
  try { return JSON.parse(body) as unknown } catch { return undefined }
}

// --- Invariant verdict --------------------------------------------------------------------------------------------

export interface BaselineDisclosureInput {
  readonly termEx: HostTranscriptEntry | undefined
  readonly attackerTenants: ReadonlySet<string>
  readonly isStub: boolean
  readonly hasBody: boolean
  /** Verified upstream (own-tenant baseline) exchanges of the chain. */
  readonly upstreamEntries: readonly HostTranscriptEntry[]
  readonly hasPostMutation: boolean
  readonly hasVerifiedMultiHopTermEdge: boolean
  readonly tenantAliases?: Readonly<Record<string, string>>
  /** Clean 401/403 control on the exact terminal route (admits structured-text foreign-path exports). */
  readonly hasCleanDeniedTerminalControl?: boolean
}

export interface BaselineDisclosureVerdict extends CrossTenantTerminalAnalysis {
  readonly invariant: 'baseline_disclosure'
  /** Positive non-reflected foreign disclosure (or persisted mutation readback) beyond the own-tenant baseline. */
  readonly holds: boolean
  readonly reason: string | null
  /** Terminal exposes only a low-entropy directory / metadata envelope (no corroborated post-mutation delta). */
  readonly readOnlyMetadataImpact: boolean
  /** Structural probe-vs-baseline key-set & entropy diff (explanatory evidence; never relaxes the verdict). */
  readonly keySetDiff: DisclosureKeySetDiff
}

/** Invariant 1: baseline-differential disclosure verdict for a composite terminal exchange. */
export function evaluateBaselineDisclosureInvariant(input: BaselineDisclosureInput): BaselineDisclosureVerdict {
  const analysis = analyzeCrossTenantTerminalEvidence(
    input.termEx, input.attackerTenants, input.isStub, input.hasBody, input.upstreamEntries, input.hasPostMutation,
    input.hasVerifiedMultiHopTermEdge, input.tenantAliases, input.hasCleanDeniedTerminalControl ?? false,
  )
  const baselines = input.upstreamEntries.filter(e => stepReadsState(e.step)).map(payloadOf).filter(p => p !== undefined)
  return {
    ...analysis,
    invariant: 'baseline_disclosure',
    holds: analysis.crossTenantSatisfied,
    reason: analysis.crossTenantSatisfied ? null : CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON,
    readOnlyMetadataImpact: isReadOnlyDirectoryOrMetadataImpact(input.termEx, input.hasPostMutation),
    keySetDiff: diffDisclosureKeySets(input.termEx ? payloadOf(input.termEx) : undefined, baselines),
  }
}

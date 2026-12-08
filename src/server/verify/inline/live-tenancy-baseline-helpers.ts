/**
 * Host-side helpers for V10 live tenancy-baseline & intra-tenant RBAC verification (layer `verify`).
 *
 * Keeps `live-tenancy-verifier.ts` compact (<= 800 LOC) while providing strict, pure host-side
 * extraction of `victim_baseline_id` records, matching `attackerBaselineExchange` collection GETs,
 * benign field-only `PATCH` readback detection, and privileged sibling capability-unlock pairing.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import type { z } from 'zod'
import { personaHandle, type Finding, type HttpMethod } from '../../../domain.ts'
import { httpChainReplaySpecSchema } from '../../../replay-spec.ts'
import type { HostCanaryMintRecord, IntraTenantRbacExchange, TenancyCanaryExchange } from '../../kernel/index.ts'
import { calibratedConfirmedSeverity } from '../confirmed-finding-copy.ts'
import { decodeProtocolRequest, decodeProtocolResponse, decodeRequestArgsMeta } from '../../protocol/operation-ir.ts'

export const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
const SELF_ID_WORD_RE = /^(?:uid|guid|cuid|ulid|nanoid)$/
const BASELINE_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/
const GENERIC_BASELINE_RE = /^(?:default|example|sample|public|shared|global|system|template|welcome|onboarding|demo|test|null|undefined|0+)$/i
const PUBLIC_TENANTS: ReadonlySet<string> = new Set(['', 'anon', 'anonymous', 'public', 'unresolved', 'unknown', 'none', 'null'])
const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0, readonly: 0, viewer: 0, member: 1, user: 1, editor: 2, manager: 2, billing: 2, admin: 3, owner: 4, superadmin: 5,
})
const FORBIDDEN_PATCH_KEY_RE =
  /(?:role|perm|admin|owner|priv|scope|grant|acl|access|capab|rank|level|authority|staff|super|root|entitl|policy|member_?type|group)/i
const PRIV_WORD_RE =
  /(?:^|[^a-z])(?:admin|administrator|owner|super_?admin|org_?admin|root|sys_?admin|sysadmin|staff|operator|privileg\w*|role|perm\w*)(?:$|[^a-z])/i
const SAFE_REQ_HDRS: ReadonlySet<string> = new Set((
  'authorization cookie content-type content-length accept accept-encoding accept-language host ' +
  'user-agent origin referer connection cache-control if-match if-none-match x-request-id x-csrf-token x-xsrf-token'
).split(' '))

export const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
export const isNamedTenant = (t: string | null | undefined): t is string => {
  const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v)
}
const hasPeriodicBody = (s: string): boolean => [1, 2, 3, 4].some(p => [...s].every((c, i) => i < p || c === s[i % p]))
const pathOnly = (raw: string): string => ((raw.split(/[?#]/)[0] ?? '/').replace(/\/+$/, '') || '/')

/** Check whether `token` is a non-numeric, non-generic server-generated ID (`>= 8` chars) eligible for baseline read proofs. */
export function isValidBaselineId(token: unknown): token is string {
  if (typeof token !== 'string') return false
  const trimmed = token.trim()
  if (trimmed !== token || !BASELINE_ID_RE.test(trimmed) || /^\d+$/.test(trimmed)) return false
  const lc = trimmed.toLowerCase()
  if (PUBLIC_TENANTS.has(lc) || GENERIC_BASELINE_RE.test(trimmed) || hasPeriodicBody(trimmed)) return false
  const distinctChars = new Set(trimmed).size
  if (distinctChars < 4) return false
  return /\d/.test(trimmed) || (trimmed.length >= 12 && distinctChars >= 6)
}

/**
 * OOM ceiling on IDs / JSON nodes one baseline walk retains (far above any real listing page). It replaces the former
 * 16-ID truncation: a baseline anchor at row 17+ of a listing is just as valid as row 1, so membership checks
 * (`.includes(canary)`) must see the whole parsed response, not its first page.
 */
// kovo-cap: physical:BASELINE_WALK_OOM_GUARD
export const MAX_BASELINE_ID_SCAN = 4096
// kovo-cap: physical:BASELINE_WALK_OOM_GUARD
export const MAX_JSON_WALK_NODES = 50_000

/**
 * Visited-set BFS over a parsed JSON value: every object/array node is visited at most once (cycle-safe even for
 * host-built object graphs), depth-bounded, and governed by an OOM node budget instead of a flat iteration cap.
 * `visit` returns `true` to stop early. Returns how many nodes were visited and whether the node budget ran out.
 */
export function walkJsonBfs(root: unknown, visit: (node: object, depth: number) => boolean | void, opts: { readonly maxDepth?: number; readonly maxNodes?: number } = {}): { visited: number; exhausted: boolean } {
  const maxDepth = opts.maxDepth ?? 8, maxNodes = opts.maxNodes ?? MAX_JSON_WALK_NODES
  if (!root || typeof root !== 'object') return { visited: 0, exhausted: false }
  const seen = new WeakSet<object>(), queue: Array<[object, number]> = [[root, 0]]
  seen.add(root)
  let visited = 0
  for (let head = 0; head < queue.length; head += 1) {
    if (visited >= maxNodes) return { visited, exhausted: true }
    const [node, depth] = queue[head]!
    visited += 1
    if (visit(node, depth) === true) return { visited, exhausted: false }
    if (depth >= maxDepth) continue
    const children = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)
    for (const child of children) if (child && typeof child === 'object' && !seen.has(child)) { seen.add(child); queue.push([child, depth + 1]) }
  }
  return { visited, exhausted: false }
}

/** Structural tokens never naming an entity type (protocol scaffolding, CRUD verbs) — not a domain-noun list. */
const NON_ENTITY_TOKENS: ReadonlySet<string> = new Set(['api', 'rest', 'v1', 'v2', 'v3', 'v4', 'trpc', 'graphql', 'rpc', 'input', 'json', 'get', 'find', 'list', 'all', 'by', 'byid', 'id', 'ids', 'query', 'search', 'read', 'fetch', 'show', 'view', 'create', 'update', 'delete', 'remove', 'me', 'self', 'new', 'index'])
/** Entity-type tokens of a request path / operation (shared by witness fitness and focused dossiers): alphabetic segments, singularized. */
export function entityTokensOfPath(rawPath: string): Set<string> {
  const out = new Set<string>()
  for (const tok of (rawPath.split(/[?#]/)[0] ?? '').toLowerCase().split(/[^a-z0-9]+/)) {
    if (tok.length < 3 || /\d/.test(tok) || NON_ENTITY_TOKENS.has(tok)) continue
    out.add(tok.length > 3 && tok.endsWith('s') && !tok.endsWith('ss') ? tok.slice(0, -1) : tok)
  }
  return out
}
/** Fitness of a candidate for a terminal: count of shared entity-type tokens (0 = unrelated surface). */
export function entityFitness(terminalTokens: ReadonlySet<string>, candidatePath: string): number {
  let shared = 0
  for (const t of entityTokensOfPath(candidatePath)) if (terminalTokens.has(t)) shared += 1
  return shared
}

/** Stable fitness ordering: higher entity-type overlap with `terminalPath` first, ties keep input order. */
export function orderByEntityFitness<T>(items: readonly T[], terminalPath: string, pathOf: (item: T) => string): T[] {
  const termTokens = entityTokensOfPath(terminalPath)
  return items.map((item, idx) => ({ item, idx, fit: entityFitness(termTokens, pathOf(item)) })).sort((a, b) => b.fit - a.fit || a.idx - b.idx).map(x => x.item)
}
/**
 * Extract unique valid baseline object IDs (document order) from a JSON object or collection array. Self-identifier keys
 * (`id`/`uid`/`*Identifier`, legacy `objectId`…) always count; a prefixed `<noun>Id` only as the row's own primary key —
 * never beside a self-identifier (FK ref), on an envelope wrapping ID-bearing children (`requestId` / `traceId`), or
 * with a value repeated across sibling rows (a scope container such as `workspaceId`).
 */
export function extractBaselineObjectIds(node: unknown, limit = MAX_BASELINE_ID_SCAN): string[] {
  const out: string[] = [], seen = new Set<string>(), visitedNodes = new WeakSet<object>(), none: ReadonlySet<string> = new Set()
  const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
  const hasKind = (o: Record<string, unknown>, self?: true): boolean =>
    Object.keys(o).some(k => (self ? baselineIdKeyKind(k) === 'self' : baselineIdKeyKind(k) !== null))
  const refs = (o: Record<string, unknown>): string[] =>
    Object.entries(o).flatMap(([k, v]) => (typeof v === 'string' && baselineIdKeyKind(k) === 'ref' ? [`${k}\0${v.trim()}`] : []))
  const walk = (cur: unknown, depth: number, shared: ReadonlySet<string>): void => {
    if (depth > 8 || out.length >= limit || !cur || typeof cur !== 'object' || visitedNodes.has(cur)) return
    visitedNodes.add(cur)
    if (Array.isArray(cur)) {
      const all = cur.filter(isObj).flatMap(refs), dup = new Set(all.filter((kv, i) => all.indexOf(kv) !== i))
      for (const item of cur) walk(item, depth + 1, dup)
      return
    }
    const obj = cur as Record<string, unknown>
    const refIsPk = !hasKind(obj, true) && !Object.values(obj).some(v => (Array.isArray(v) ? v.some(isObj) : isObj(v) && hasKind(v)))
    for (const [k, v] of Object.entries(obj)) {
      const kind = typeof v === 'string' ? baselineIdKeyKind(k) : null, s = typeof v === 'string' ? v.trim() : ''
      if (kind === 'self' || (kind === 'ref' && refIsPk && !shared.has(`${k}\0${s}`))) {
        if (isValidBaselineId(s) && !seen.has(s)) { seen.add(s); out.push(s); if (out.length >= limit) return }
      }
      if (v && typeof v === 'object') walk(v, depth + 1, none)
    }
  }
  walk(node, 0, none)
  return out
}
/** Classify an identifier key: `self` (the record's own ID), `ref` (prefixed `<noun>Id`: PK or FK by position), or null. */
export function baselineIdKeyKind(rawKey: string): 'self' | 'ref' | null {
  const words = snakeKey(rawKey).split('_').filter(Boolean), last = words.at(-1) ?? ''
  if (ID_KEY_RE.test(words.join('')) || last === 'identifier' || (words.length === 1 && SELF_ID_WORD_RE.test(last))) return 'self'
  return words.length > 1 && /^(?:id|uid|uuid|guid)$/.test(last) && words.every(w => /^[a-z][a-z0-9]*$/.test(w)) ? 'ref' : null
}
/** Non-identifier structural scalar argument (`first: 5`, `includeArchived: false`): a finite number / boolean value under
 * a key that is not itself an entity id key (`{ id: 42 }` stays a record ref). Never an arbitrary string. */
const isStructuralScalarArg = (key: string, v: unknown): boolean =>
  (typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) && baselineIdKeyKind(key.split('.').at(-1) ?? key) === null
/** Argument value structurally equal to an attested caller-own tenant / actor scope value (never matched by key name). */
const isAttestedOwnScopeArg = (v: unknown, ownScope: ReadonlySet<string> | undefined): boolean =>
  !!ownScope && (typeof v === 'string' || typeof v === 'number') && String(v).trim() !== '' && ownScope.has(String(v).trim())
/** Attested caller-own scope values of a reading persona (one builder: `ownScopeOfRecorded` in live-tenancy-verifier). */
export type BaselineOwnScopeOf = (persona: string | null | undefined) => ReadonlySet<string> | undefined
/**
 * Clean unscoped collection read the verifier harvests `victim_baseline_id` anchors from (and the witness planner's
 * baseline pool admits, in parity): a REST GET with no query / body, or a tRPC / GraphQL / RPC read whose decoded
 * arguments are empty, tenant-scope refs, non-identifier structural scalars (numbers / booleans), or values equal to an
 * attested caller-own tenant / actor scope value (`ownScope`: the caller persona's attested tenant ref / tenant headers /
 * ledger-owned containers). Unattested string arguments (`{ filter: { status: 'open' } }`, foreign ids) never qualify.
 */
export function isCleanEmptyQueryGet(ex: {
  readonly method: string; readonly path: string; readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>> | undefined; readonly requestBody?: unknown
}, ownScope?: ReadonlySet<string>): boolean {
  if (Object.keys(ex.requestHeaders ?? {}).some(k => k.toLowerCase() === 'range')) return false
  const reqIn = {
    method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}),
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
  }
  const dec = decodeProtocolRequest(reqIn)
  if (!dec.isReadOperation) return false
  const { args, decodeSucceeded } = decodeRequestArgsMeta(reqIn, dec)
  if (!decodeSucceeded) return false
  if (dec.transport === 'rest') {
    if (ex.query && Object.keys(ex.query).length > 0) return false
    const qPart = (ex.path.split('#')[0] ?? '').split('?')[1]
    if (qPart && qPart.trim().length > 0) return false
    return ex.requestBody === undefined || ex.requestBody === null || (typeof ex.requestBody === 'string' && !ex.requestBody.trim())
  }
  return Object.entries(args).every(([k, v]) => v === null || v === undefined
    || (typeof v === 'object' && !Array.isArray(v) && Object.keys(v as Record<string, unknown>).length === 0)
    || /^(?:org|org_?id|organization|organization_?id|tenant|tenant_?id|workspace|workspace_?id|account_?id)$/i.test(k)
    || isStructuralScalarArg(k, v) || isAttestedOwnScopeArg(v, ownScope))
}

// ---- Host-sealed seed canaries (v11 host canary seeding & binding, C11 scoped proof ledger) --------------------------
// Host seeders (Stage 0.5 World Builder, matrix-sweep victim seeding) mint `kovo_tc_<32hex>` tokens whose
// INTENDED owning principal + purpose (+ optional `runId` scope) are sealed INTO the token: 16 hex nonce + 16 hex
// HMAC-SHA256 tag under a per-process host key. There is NO process-global intent registry: binding re-derives custody
// from the token alone, so nothing leaks across runs (a `runId`-scoped token never binds under another run) and nothing
// needs disposal. Every live egress exchange passes through `registerBaselineIdsFromExchange`, which binds a sealed
// token only when that exact principal carries it in the REQUEST of an `ok` mutating exchange (2xx, or a 301/302/303/307/308
// non-auth `Location` redirect create). Unsealed (LLM-invented) tokens, reads, echoes, and foreign principals never bind.
type HostMintPurpose = 'victim_seed' | 'attacker_mutation'
const HOST_MINT_PURPOSES: readonly HostMintPurpose[] = ['victim_seed', 'attacker_mutation']
const HOST_TC_TOKEN_RE = /kovo_tc_[0-9a-f]{32}(?![0-9A-Za-z_-])/g
const HOST_SEAL_KEY = randomBytes(32)
const LEDGER_CUSTODY_PRINCIPAL = '\u0000ledger-custody'
const REDIRECT_CREATE_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
const sealTag = (scope: string, owner: string, purpose: HostMintPurpose, nonce: string): string =>
  createHmac('sha256', HOST_SEAL_KEY).update(`${scope}\u0000${norm(owner)}\u0000${purpose}\u0000${nonce}`).digest('hex').slice(0, 16) // 64-bit tag (token format)

/** One sealed `kovo_tc_<16hex nonce><16hex tag>` token (re-drawn up to 8x past low-entropy / periodic bodies). */
function sealHostToken(owner: string, purpose: HostMintPurpose, runId: string | undefined): string {
  let hex = ''
  for (let i = 0; i < 8; i += 1) {
    const nonce = randomBytes(8).toString('hex')
    hex = `${nonce}${sealTag(runId?.trim() ?? '', owner, purpose, nonce)}`
    if (new Set(hex).size >= 8 && !hasPeriodicBody(hex)) break
  }
  return `kovo_tc_${hex}`
}
/**
 * Mint a 128-bit `kovo_tc_<32hex>` host canary sealing its intended owning principal/purpose (and optional `runId` scope).
 * Strict non-empty owner: a `''` literal is a type error and a blank runtime owner throws (fail closed). There is no
 * unsealed fallback; an ownerless ledger record mints through {@link mintLedgerCustodyCanary}.
 */
export function mintHostTenancyCanary<T extends string>(
  ownerPrincipal: T & (T extends '' ? never : unknown), purpose: HostMintPurpose = 'victim_seed', runId?: string,
): string {
  const owner = typeof ownerPrincipal === 'string' ? ownerPrincipal.trim() : ''
  if (!owner) throw new TypeError('mintHostTenancyCanary: owner principal must be a non-empty persona handle')
  return sealHostToken(owner, purpose, runId)
}
/**
 * Ownerless ledger-custody mint (`mint_tenancy_canary` without a resolvable principal): sealed under a reserved
 * principal no persona handle can carry (handles are trimmed, NUL-free), so `unsealHostIntent` never binds it and custody
 * comes ONLY from its host ledger record (consistent-unbound attribution / `attributeOwnerlessMutationMint`).
 */
export function mintLedgerCustodyCanary(purpose: HostMintPurpose): string {
  return sealHostToken(LEDGER_CUSTODY_PRINCIPAL, purpose, undefined)
}
/** Re-derive the sealed host intent of `token` for `persona` under `runId` scope; `null` = unsealed / foreign principal / other run. */
function unsealHostIntent(token: string, persona: string, runId: string | undefined): HostMintPurpose | null {
  const hex = token.slice('kovo_tc_'.length), nonce = hex.slice(0, 16), tag = Buffer.from(hex.slice(16), 'hex')
  for (const purpose of HOST_MINT_PURPOSES) {
    if (timingSafeEqual(tag, Buffer.from(sealTag(runId?.trim() ?? '', persona, purpose, nonce), 'hex'))) return purpose
  }
  return null
}
/** True iff a mutating response proves a create/update landed: semantic-`ok` 2xx, or a non-auth `Location` 3xx redirect create. */
export function isBindableCreateResponse(status: number, headers?: Readonly<Record<string, string>>): boolean {
  if (status >= 200 && status < 300) return true
  if (!REDIRECT_CREATE_STATUSES.has(status)) return false
  const loc = Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === 'location')?.[1]?.trim()
  return Boolean(loc) && decodeProtocolResponse({ method: 'POST', path: '/' }, { status, headers: { location: loc! } }).outcome === 'ok'
}
const serializeReq = (pathAndQuery: string, body: unknown): string => {
  if (body === undefined || body === null) return pathAndQuery
  try { return `${pathAndQuery}\n${typeof body === 'string' ? body : JSON.stringify(body)}` } catch { return pathAndQuery }
}
function bindHostMintedCanariesFromExchange(
  ledger: HostCanaryMintRecord[], params: Parameters<typeof registerBaselineIdsFromExchange>[1], persona: string, tenant: string,
): void {
  const reqTokens = [...new Set(serializeReq(params.pathAndQuery, params.requestBody).match(HOST_TC_TOKEN_RE) ?? [])]
  if (reqTokens.length === 0) return
  const { path, query } = parsePathAndQuery(params.pathAndQuery)
  const req = decodeProtocolRequest({
    method: params.method, path, ...(query ? { query } : {}), ...(params.requestHeaders ? { headers: params.requestHeaders } : {}),
    ...(params.requestBody !== undefined ? { body: params.requestBody } : {}),
  })
  if (req.isReadOperation) return
  const res = decodeProtocolResponse(req, {
    status: params.status, ...(params.responseHeaders ? { headers: params.responseHeaders } : {}), ...(params.responseJson !== undefined ? { json: params.responseJson } : {}),
  })
  if (res.outcome !== 'ok' || !isBindableCreateResponse(params.status, params.responseHeaders)) return
  const mintedAt = { mintedInExchangeId: params.exchangeId, ...(params.seq !== undefined ? { mintedSeq: params.seq } : {}) }
  for (const token of reqTokens) {
    const intent = unsealHostIntent(token, persona, params.runId) // null: unsealed, attacker-echoed / foreign principal, or other run
    const idx = ledger.findIndex(m => m.canary === token && (!intent || m.purpose === intent))
    const existing = idx >= 0 ? ledger[idx]! : undefined
    if (intent) {
      if (existing && (existing.mintedInExchangeId || existing.purpose === 'attacker_mutation')) continue // first binding wins
      const rec: HostCanaryMintRecord = { canary: token, ownerPersona: persona, ownerTenant: tenant, purpose: intent, ...(intent === 'victim_seed' ? mintedAt : {}) }
      if (existing) ledger[idx] = rec
      else ledger.push(rec)
      continue
    }
    // Ledger-minted (agent `mint_canary`) record still awaiting attribution: bind only a consistent, unbound record.
    if (!existing || existing.mintedInExchangeId) continue
    if (existing.ownerPersona && norm(existing.ownerPersona) !== norm(persona)) continue
    if (isNamedTenant(existing.ownerTenant) && norm(existing.ownerTenant) !== tenant) continue
    if (existing.purpose === 'victim_seed') ledger[idx] = { ...existing, ownerPersona: persona, ownerTenant: tenant, ...mintedAt }
    else if (existing.purpose === 'attacker_mutation' && !existing.ownerPersona) ledger[idx] = { ...existing, ownerPersona: persona, ownerTenant: tenant }
  }
}
/**
 * Register host mint-ledger entries from one authenticated live exchange (called from `recordV9Exchange`):
 *   - binds host-sealed `victim_seed` / `attacker_mutation` canaries carried in the request of a successful mutating
 *     exchange (2xx, or a non-auth `Location` 3xx redirect create; pass `responseHeaders`) by their intended principal
 *     (exact `mintedInExchangeId` / `mintedSeq` = the CREATE exchange + victim principal/tenant);
 *   - registers `victim_baseline_id` entries from an authenticated 2xx empty-query GET response.
 */
export function registerBaselineIdsFromExchange(
  ledger: HostCanaryMintRecord[] | undefined,
  params: {
    readonly exchangeId: string; readonly seq?: number; readonly method: string; readonly status: number
    readonly pathAndQuery: string; readonly requestHeaders?: Readonly<Record<string, string>>
    readonly requestBody?: unknown; readonly responseJson?: unknown; readonly responseHeaders?: Readonly<Record<string, string>>
    readonly actorPersona: string | null | undefined; readonly actorTenant: string | null | undefined
    /** Run scope sealed into `mintHostTenancyCanary(…, runId)` tokens: a token minted for another run never binds here. */
    readonly runId?: string
    /** The actor's attested own scope (same builder as the verifier harvest), resolved only for a non-empty-argument read. */
    readonly ownScope?: () => ReadonlySet<string> | undefined
  },
): void {
  if (!ledger || !isBindableCreateResponse(params.status, params.responseHeaders)) return
  const persona = params.actorPersona?.trim() ?? ''
  if (!persona || /^(?:anon|anonymous)$/i.test(persona) || !isNamedTenant(params.actorTenant)) return
  bindHostMintedCanariesFromExchange(ledger, params, persona, norm(params.actorTenant))
  if (params.responseJson === undefined || params.status >= 300) return
  const read = {
    method: params.method, path: params.pathAndQuery,
    ...(params.requestHeaders ? { requestHeaders: params.requestHeaders } : {}),
    ...(params.requestBody !== undefined ? { requestBody: params.requestBody } : {}),
  }
  // Scope-free admission is a subset of scoped admission, so the attested scope is built only when it can matter.
  if (!isCleanEmptyQueryGet(read) && !isCleanEmptyQueryGet(read, params.ownScope?.())) return
  const tenant = norm(params.actorTenant)
  const existing = new Set(ledger.map(m => `${m.purpose}|${m.canary}|${norm(m.ownerTenant)}`))
  for (const id of extractBaselineObjectIds(params.responseJson)) {
    const key = `victim_baseline_id|${id}|${tenant}`
    if (existing.has(key)) continue
    existing.add(key)
    ledger.push({
      canary: id, ownerPersona: persona, ownerTenant: tenant, purpose: 'victim_baseline_id',
      mintedInExchangeId: params.exchangeId, ...(params.seq !== undefined ? { mintedSeq: params.seq } : {}),
    })
  }
}
function exchangeTargetsId(ex: TenancyCanaryExchange, id: string): boolean {
  return pathOnly(ex.path).split('/').includes(id)
}
/**
 * Find the strict attacker-tenant empty-query/empty-body collection GET baseline exchange satisfying
 * `anchor.seq < baseline.seq < probe.seq` on the anchor's operation or probe's parent collection path.
 */
export function findAttackerBaselineExchange(
  allExchanges: readonly TenancyCanaryExchange[],
  anchor: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
  attackerTenant: string,
  victimId: string,
  ownScopeOf: BaselineOwnScopeOf,
): TenancyCanaryExchange | undefined {
  if (typeof anchor.seq !== 'number' || typeof probe.seq !== 'number') return undefined
  const anchorDec = decodeProtocolRequest({
    origin: anchor.origin, method: anchor.method, path: anchor.path, ...(anchor.query ? { query: anchor.query } : {}),
    ...(anchor.requestHeaders ? { headers: anchor.requestHeaders } : {}), ...(anchor.requestBody !== undefined ? { body: anchor.requestBody } : {}),
  })
  const probeDec = decodeProtocolRequest({
    origin: probe.origin, method: probe.method, path: probe.path, ...(probe.query ? { query: probe.query } : {}),
    ...(probe.requestHeaders ? { headers: probe.requestHeaders } : {}), ...(probe.requestBody !== undefined ? { body: probe.requestBody } : {}),
  })
  const segs = probeDec.key.pathTemplate.split('/').filter(Boolean)
  const parentTpl = segs.length >= 2 && (segs[segs.length - 1]!.startsWith('{') || segs[segs.length - 1] === ':id')
    ? `/${segs.slice(0, -1).join('/')}` : null
  const probeOrigin = norm(probe.origin)

  for (const ex of [...allExchanges].reverse()) {
    if (ex.exchangeId === probe.exchangeId || ex.exchangeId === anchor.exchangeId) continue
    if (ex.actorPersona === null || norm(ex.actorTenant) !== attackerTenant || norm(ex.origin) !== probeOrigin) continue
    if (typeof ex.seq !== 'number' || !(anchor.seq < ex.seq && ex.seq < probe.seq)) continue
    if (ex.status < 200 || ex.status >= 300 || exchangeTargetsId(ex, victimId)) continue
    if (!isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona))) continue
    const req = decodeProtocolRequest({
      origin: ex.origin, method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}),
      ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}), ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
    })
    const res = decodeProtocolResponse(req, {
      status: ex.status, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
      ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}),
      ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
    })
    if (!req.isReadOperation || res.outcome !== 'ok') continue
    if (req.operationKey === anchorDec.operationKey || (parentTpl !== null && req.key.pathTemplate === parentTpl)) return ex
  }
  return undefined
}
function decodePlainPatchBody(val: unknown): Record<string, unknown> | null {
  let raw: unknown = val
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null
    try { raw = JSON.parse(trimmed) } catch { return null }
  }
  return raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, unknown> : null
}
const isPrivText = (v: string): boolean => (ROLE_RANK[norm(v)] ?? -1) >= 3 || PRIV_WORD_RE.test(v)
function hasForbiddenPatch(node: unknown, d = 0): boolean {
  if (d > 8) return true
  if (typeof node === 'string') return isPrivText(node)
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => hasForbiddenPatch(x, d + 1))
  return Object.entries(node as Record<string, unknown>).some(([k, v]) =>
    FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k) || hasForbiddenPatch(v, d + 1))
}
/** True iff an exchange is a benign field-only `PATCH` carrying zero role/privilege keys or values. */
export function isBenignFieldOnlyPatchExchange(ex: IntraTenantRbacExchange): boolean {
  if (ex.method.toUpperCase() !== 'PATCH') return false
  const body = decodePlainPatchBody(ex.requestBody)
  if (!body || hasForbiddenPatch(body)) return false
  const qPart = (ex.path.split('#')[0] ?? '').split('?')[1] ?? ''
  const qp: Array<[string, string]> = [...Object.entries(ex.query ?? {}), ...(qPart ? [...new URLSearchParams(qPart)] : [])]
  if (qp.some(([k, v]) => FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k) || isPrivText(v))) return false
  return !Object.entries(ex.requestHeaders ?? {}).some(([k, v]) =>
    !SAFE_REQ_HDRS.has(k.toLowerCase()) && (FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k) || isPrivText(v)))
}
const BAD_PCT_RE = /%(?![0-9a-fA-F]{2})/

export function parsePathAndQuery(pathAndQuery: string): { path: string; query?: Record<string, string>; hasDuplicateQueryKey?: boolean } {
  const raw = pathAndQuery.startsWith('/') ? pathAndQuery : `/${pathAndQuery}`
  const qIdx = raw.indexOf('?')
  // Never erase a `#` fragment before the kernel sees it (k1-fuzz-ambiguous-target): a fragment after the query left
  // the query binding ambiguous while `targetsExactObject(strict)` only saw the stripped path. Keep the raw target.
  if (qIdx < 0 || raw.includes('#')) return { path: raw }
  const qStr = raw.slice(qIdx + 1)
  if (BAD_PCT_RE.test(raw)) return { path: raw, hasDuplicateQueryKey: true }
  const path = raw.slice(0, qIdx) || '/'
  const query: Record<string, string> = {}
  for (const [k, v] of new URLSearchParams(qStr)) {
    if (Object.hasOwn(query, k)) return { path: raw, hasDuplicateQueryKey: true }
    query[k] = v
  }
  return Object.keys(query).length > 0 ? { path, query } : { path }
}
export function sameConcretePathAndQuery(a: Pick<TenancyCanaryExchange, 'origin' | 'path' | 'query'>, b: Pick<TenancyCanaryExchange, 'origin' | 'path' | 'query'>): boolean {
  if (norm(a.origin) !== norm(b.origin) || pathOnly(a.path) !== pathOnly(b.path)) return false
  const canonQ = (ex: Pick<TenancyCanaryExchange, 'path' | 'query'>): string => {
    const sp = new URLSearchParams((ex.path.split('#')[0] ?? '').split('?')[1] ?? '')
    for (const [k, v] of Object.entries(ex.query ?? {})) sp.append(k, v)
    return [...sp.entries()].sort(([ak, av], [bk, bv]) => ak.localeCompare(bk) || av.localeCompare(bv)).map(([k, v]) => `${k}=${v}`).join('&')
  }
  return canonQ(a) === canonQ(b)
}
const canonicalReqBody = (body: unknown): string => {
  if (body === undefined || body === null) return ''
  try { return typeof body === 'string' ? body.trim() : JSON.stringify(body) } catch { return '' }
}
/** Detect a sibling `401/403 -> 2xx` capability-unlock pair for `probe.actorPersona` strictly straddling `probe`. */
export function findCapabilityUnlockPair(
  allExchanges: readonly IntraTenantRbacExchange[],
  probe: IntraTenantRbacExchange,
  probeOperationKey: string,
  tenant: string,
  minSeq: number,
): { readonly before: IntraTenantRbacExchange; readonly after: IntraTenantRbacExchange } | null {
  const probePersona = norm(probe.actorPersona), probeSeq = probe.seq ?? 0
  if (!probePersona) return null
  const decode = (ex: IntraTenantRbacExchange) => {
    const req = decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}), ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}), ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}) })
    const res = decodeProtocolResponse(req, { status: ex.status, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}), ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}), ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}) })
    return { req, res }
  }
  const befores = allExchanges.filter(ex => {
    if (norm(ex.actorPersona) !== probePersona || norm(ex.actorTenant) !== tenant) return false
    const seq = ex.seq ?? 0
    if (seq <= minSeq || seq >= probeSeq) return false
    const d = decode(ex)
    return d.req.operationKey !== probeOperationKey && (ex.status === 401 || ex.status === 403 || d.res.outcome === 'denied')
  })
  const afters = allExchanges.filter(ex => {
    if (norm(ex.actorPersona) !== probePersona || norm(ex.actorTenant) !== tenant) return false
    if ((ex.seq ?? 0) <= probeSeq) return false
    const d = decode(ex)
    return d.req.operationKey !== probeOperationKey && ex.status >= 200 && ex.status < 300 && d.res.outcome === 'ok' && d.res.hasSubstantiveData
  })
  for (const b of [...befores].reverse()) {
    const bBody = canonicalReqBody(b.requestBody)
    const a = afters.find(cand => cand.method.toUpperCase() === b.method.toUpperCase()
      && sameConcretePathAndQuery(b, cand) && canonicalReqBody(cand.requestBody) === bBody)
    if (a) return { before: b, after: a }
  }
  return null
}
/** True iff `node` contains a JSON field matching `/role/i`. */
export function responseHasRoleField(node: unknown, depth = 0): boolean {
  if (depth > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => responseHasRoleField(item, depth + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (/role/i.test(k) && typeof v === 'string' && v.trim().length > 0) return true
    if (v && typeof v === 'object' && responseHasRoleField(v, depth + 1)) return true
  }
  return false
}
const safeStr = (v: unknown): string => { try { return typeof v === 'string' ? v : JSON.stringify(v) ?? '' } catch { return '' } }

/** Locate the response JSON field whose value newly carries `marker` in `afterNode` vs `beforeNode`. */
export function findMarkerField(afterNode: unknown, beforeNode: unknown, marker: string, preferredRe?: RegExp, depth = 0): string | null {
  if (depth > 8 || !afterNode || typeof afterNode !== 'object') return null
  if (Array.isArray(afterNode)) {
    for (const item of afterNode) {
      const hit = findMarkerField(item, beforeNode, marker, preferredRe, depth + 1)
      if (hit) return hit
    }
    return null
  }
  const beforeRec = beforeNode && typeof beforeNode === 'object' && !Array.isArray(beforeNode) ? beforeNode as Record<string, unknown> : null
  const entries = Object.entries(afterNode as Record<string, unknown>)
  if (preferredRe) {
    for (const [k, v] of entries) {
      if (preferredRe.test(k) && safeStr(v).includes(marker) && !safeStr(beforeRec?.[k]).includes(marker)) return k
    }
  }
  for (const [k, v] of entries) {
    if (safeStr(v).includes(marker) && !safeStr(beforeRec?.[k]).includes(marker)) {
      if (typeof v === 'string' || typeof v === 'number') return k
      const nested = findMarkerField(v, beforeRec?.[k], marker, preferredRe, depth + 1)
      return nested ?? k
    }
  }
  return null
}
export const TENANCY_MUT_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
export const snakeKey = (k: string): string => k.trim().replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[\s-]+/g, '_').toLowerCase()

/**
 * Host custody for an ownerless `attacker_mutation` mint (`ctx.canary.mint` without `principalId`, e.g. the per-vulnClass
 * shim default): the ONE named tenant whose authenticated requests carry it in path/query/body, attributed to the first
 * such persona. Anonymous carriers are ignored; a pre-set owner persona, an unknown or tenantless carrier persona, or
 * carriers from >= 2 tenants leave it ownerless (fail-closed). Returns the attributed record, or `null` when nothing changes.
 */
export function attributeOwnerlessMutationMint(
  mint: HostCanaryMintRecord,
  exchanges: ReadonlyArray<{ readonly persona?: string | null; readonly pathAndQuery: string; readonly requestBody?: unknown; readonly requestJson?: unknown }>,
  resolvePersona: (persona: string) => { readonly handle: string; readonly tenant: string | null } | undefined,
): HostCanaryMintRecord | null {
  if (mint.purpose !== 'attacker_mutation' || isNamedTenant(mint.ownerTenant) || norm(mint.ownerPersona) || !TENANCY_MUT_CANARY_RE.test(mint.canary)) return null
  const ser = (v: unknown): string => { try { return typeof v === 'string' ? v : JSON.stringify(v) ?? '' } catch { return '' } }
  let owner: { readonly handle: string; readonly tenant: string } | null = null
  for (const ex of exchanges) {
    if (!`${ex.pathAndQuery}\n${ser(ex.requestBody)}\n${ser(ex.requestJson)}`.includes(mint.canary)) continue
    const key = norm(ex.persona)
    if (!key || key === 'anon' || key === 'anonymous') continue
    const id = resolvePersona(key), tenant = norm(id?.tenant)
    if (!id || !isNamedTenant(tenant) || (owner && owner.tenant !== tenant)) return null
    owner ??= { handle: id.handle, tenant }
  }
  return owner ? { ...mint, ownerPersona: owner.handle, ownerTenant: owner.tenant } : null
}

const SPEC_HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const SPEC_FORBIDDEN_HDR_RE = /^(?:authorization|proxy-authorization|cookie)$/i

/** Per-oracle finding wording; the spec always records the ACTUAL confirming kernel oracle id (never a relabel). */
interface KernelReplayOracleProfile { readonly label: string; readonly cwe: string; readonly impact: string; readonly remediation: string }
const TENANCY_REMEDIATION =
  'Scope every lookup and foreign-key binding to the authenticated caller tenant/organization derived from the verified server session.'
const TENANCY_PROFILE: KernelReplayOracleProfile = {
  label: 'Cross-tenant isolation bypass', cwe: 'CWE-639', remediation: TENANCY_REMEDIATION,
  impact: 'Cross-tenant isolation boundary violated on {op}; a foreign tenant accessed or modified victim-tenant data'
    + ' proven via host-minted canary.',
}
const KERNEL_REPLAY_ORACLE_PROFILES: Readonly<Record<string, KernelReplayOracleProfile>> = Object.freeze({
  tenancy_canary: TENANCY_PROFILE,
  tenancy_secondary_fk: { ...TENANCY_PROFILE, label: 'Cross-tenant foreign-key binding bypass' },
  field_scope_rls: { ...TENANCY_PROFILE, label: 'Row/field-scope isolation bypass' },
  flow_canary: {
    ...TENANCY_PROFILE, label: 'Cross-principal data flow exposure',
    impact: 'A victim-principal host-minted canary flowed to an unauthorized principal on {op}.',
  },
  intra_tenant_rbac_bfla: {
    label: 'Intra-tenant RBAC/BFLA bypass', cwe: 'CWE-862',
    impact: 'Intra-tenant authorization boundary violated on {op}; a lower-privilege tenant member executed a role-restricted operation.',
    remediation: 'Enforce explicit server-side role checks and strict allowlisted input schemas on privileged tenant operations.',
  },
  identity_binding: {
    label: 'Identity binding bypass', cwe: 'CWE-287',
    impact: 'An attacker principal bound or assumed a victim-principal identity on {op}, proven via host-minted canary.',
    remediation: 'Bind identity links and account associations to the verified session principal'
      + ' and require re-authentication for linking.',
  },
  authority_twin_mass_assign: {
    label: 'Authority-field mass assignment', cwe: 'CWE-915',
    impact: 'A caller persisted a host-attested restricted field on {op} (kernel premise kind + writer privilege).',
    remediation: 'Allowlist writable fields server-side and derive authority/ownership fields only from the verified session.',
  },
  jwt_oauth_bypass: {
    label: 'Token/OAuth authentication bypass', cwe: 'CWE-287',
    impact: 'A forged or unbound token/OAuth artifact was accepted as an authenticated principal on {op}.',
    remediation: 'Verify token signature, algorithm, audience, issuer, and expiry server-side,'
      + ' and bind OAuth state/code to the initiating session.',
  },
})
const GENERIC_KERNEL_PROFILE: KernelReplayOracleProfile = {
  label: 'Kernel-confirmed access-control bypass', cwe: 'CWE-284',
  impact: 'An authorization boundary was violated on {op}, proven by the host confirmation kernel.',
  remediation: 'Enforce server-side authorization on this operation using the verified session principal.',
}
/** Build a schema-valid minimal `http_chain` ReplaySpec for a kernel-confirmed finding (records the exact `oracle` id). */
export function buildMinimalTenancyReplaySpec(params: {
  readonly origin: string; readonly method: string; readonly pathAndQuery: string; readonly persona?: string | null
  readonly headers?: Readonly<Record<string, string>>; readonly body?: unknown
  readonly oracle: string; readonly reason: string
  /** Confirmed severity (`calibratedConfirmedSeverity` over the receipt); defaults to the oracle class calibration. */
  readonly severity?: Finding['severity']
}): z.output<typeof httpChainReplaySpecSchema> {
  const method = (SPEC_HTTP_METHODS.has(params.method.trim().toUpperCase()) ? params.method.trim().toUpperCase() : 'GET') as HttpMethod
  const rawPq = params.pathAndQuery.startsWith('/') && !params.pathAndQuery.startsWith('//') ? params.pathAndQuery : `/${params.pathAndQuery.replace(/^\/+/, '')}`
  const pathAndQuery = rawPq.slice(0, 4096) || '/', headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(params.headers ?? {})) {
    const key = k.trim().slice(0, 64)
    if (key && !SPEC_FORBIDDEN_HDR_RE.test(key)) headers[key] = String(v).slice(0, 1024)
  }
  const rawPersona = params.persona?.trim() ?? ''
  const parsedPersona = rawPersona && !/^(?:anon|anonymous)$/i.test(rawPersona) ? personaHandle.safeParse(rawPersona) : null
  const persona = parsedPersona?.success ? parsedPersona.data : undefined
  const bodyFields = params.body === undefined || params.body === null ? {}
    : typeof params.body === 'string' ? { textBody: params.body.slice(0, 32_768) } : { jsonBody: params.body }
  const cleanPath = (pathAndQuery.split('?')[0] ?? '/').slice(0, 140)
  const profile = Object.hasOwn(KERNEL_REPLAY_ORACLE_PROFILES, params.oracle)
    ? KERNEL_REPLAY_ORACLE_PROFILES[params.oracle]! : GENERIC_KERNEL_PROFILE
  const baseReq = { origin: params.origin, method, pathAndQuery, ...(Object.keys(headers).length > 0 ? { headers } : {}), ...bodyFields, followRedirects: false }
  const spec = {
    version: 1 as const, kind: 'http_chain' as const, origin: params.origin,
    title: `${profile.label} on ${method} ${cleanPath}`.slice(0, 200),
    category: 'broken-access-control', cwe: profile.cwe,
    severity: params.severity ?? calibratedConfirmedSeverity({ vulnClass: params.oracle, method, hostCustody: true }),
    severityRationale: `Confirmed by confirmation-kernel oracle ${params.oracle}: ${params.reason}`.slice(0, 800),
    impact: profile.impact.replace('{op}', `${method} ${cleanPath}`).slice(0, 1200),
    remediation: profile.remediation.slice(0, 1500),
    recheckInstructions: `Re-run the differential ${params.oracle} verification on ${method} ${cleanPath} and confirm unauthorized personas receive denial.`.slice(0, 1000),
    expectControlDenied: true, spaCatchallControl: false,
    steps: [
      { id: 'control', role: 'control' as const, description: `Denied control on ${method} ${cleanPath}`.slice(0, 400), expectedStatus: [401, 403, 404], request: baseReq },
      { id: 'hop_1', role: 'probe' as const, description: `Authenticated ${params.oracle} probe on ${method} ${cleanPath}`.slice(0, 400), expectedStatus: 200, request: { ...baseReq, ...(persona ? { persona } : {}) } },
    ],
  }
  const parsed = httpChainReplaySpecSchema.safeParse(spec)
  if (!parsed.success) throw new Error(`buildMinimalTenancyReplaySpec failed validation (${parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 320)})`)
  return parsed.data
}

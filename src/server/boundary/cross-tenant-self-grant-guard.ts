/**
 * Cross-tenant persona self-grant guard (zero-FP pre-egress refusal, shared by every exploration egress path).
 *
 * A scan persona of tenant X that sends a create/replace write naming ANOTHER tenant's scan persona (email, handle,
 * or any operator-declared login body value) legitimately grants tenant Y a relation inside X (invite / add member / share). Every later
 * cross-tenant read by Y is then authorized by the app, and a multi-tenant isolation oracle would report it as a
 * leak on a clean app. The guard refuses such a request on the host before it leaves (`0` target egress) with
 * `broker_cross_persona_membership_grant_blocked` and telemetry kind `broker.cross_tenant_self_grant_blocked`.
 *
 * Structural only: method (`POST`/`PUT`), caller tenant, and a whole-value match of a foreign scan-persona identifier
 * (JSON / form / query leaf, a quoted token inside a text leaf, or a `PUT` path segment; an email-shaped value also
 * matches by its local-part, so `<handle>@<any-domain>` names persona `<handle>`). Free-text mentions never
 * match. Enforced for EVERY authenticated persona with a tenant, regardless of its role/privilege label (no role
 * vocabulary). Opaque object ids, the caller's own identifiers, and identifiers shared ambiguously across tenants never
 * match.
 *
 * `detectCrossTenantSelfGrant` is the single authoritative detector for both the pre-egress refusal and the post-egress
 * tenant-pair taint. A persona caller whose tenant cannot be resolved yields `grantorTenant: null`: the egress guard
 * only refuses attributed grants (zero-FP refusal), while the taint ledger fails closed on unattributed ones. A
 * caller's own identifiers never match, whether or not its tenant is resolved.
 */
import type { ResolvedPersona } from './custody/vault-types.ts'
import { BrokerDenied } from './transport/broker-types.ts'

export const CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED =
  'broker_cross_persona_membership_grant_blocked'
export const CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT = 'broker.cross_tenant_self_grant_blocked'

const GRANT_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT'])
const PATH_GRANT_METHODS: ReadonlySet<string> = new Set(['PUT'])
const MIN_IDENTITY_CHARS = 4
// @syntactic-regex: wire-grammar — double-quoted string tokens inside a text leaf (inline GraphQL literals).
const QUOTED_TOKEN_RE = /"([^"\\\s]{4,})"/g
// @syntactic-regex: wire-grammar — RFC 5322 addr-spec shape (`local@domain.tld`) of a whole candidate value.
const EMAIL_SHAPED_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/

/** Seeded scan persona identity (labels only — never secrets). */
export interface SelfGrantPersona {
  readonly handle: string
  readonly tenantId: string | null
  /** Declared privilege label; only used to drop role vocabulary from the identity index (never gates the guard). */
  readonly privilege?: string | null
  readonly email?: string | null
  /**
   * Every value of the persona's operator-declared login body fields (`loginConfig.extraBodyFields`, schema-declared
   * non-secret), extracted structurally — no key-name vocabulary. Values shared by several personas (e.g. a tenant
   * selector) or equal to a tenant label are dropped by `buildSelfGrantGuardIndex`.
   */
  readonly loginValues?: readonly string[]
}

export interface SelfGrantRequest {
  readonly personaHandle: string | null | undefined
  readonly method: string
  /** Absolute URL or `pathAndQuery`. */
  readonly url: string
  readonly bodyText?: string | null
}

export interface CrossTenantSelfGrant {
  readonly grantorHandle: string
  /** `null` = persona caller whose tenant cannot be resolved (unknown to the grant or tenant-less). */
  readonly grantorTenant: string | null
  readonly granteeHandle: string
  readonly granteeTenant: string
}

/** A self-grant whose grantor tenant is known (the only kind the egress guard refuses). */
export type AttributedSelfGrant = CrossTenantSelfGrant & { readonly grantorTenant: string }

export const isAttributedSelfGrant = (g: CrossTenantSelfGrant): g is AttributedSelfGrant =>
  g.grantorTenant !== null

interface IdentityOwner {
  readonly handle: string
  readonly tenant: string
}

export interface SelfGrantGuardIndex {
  readonly identities: ReadonlyMap<string, IdentityOwner>
  readonly personas: ReadonlyMap<string, SelfGrantPersona>
}

const norm = (v: string | null | undefined): string => (v ?? '').trim().toLowerCase()

/** Secret-free identity view of resolved personas (handle, login email, every non-secret login body value). */
export function selfGrantPersonasOf(
  personas: Iterable<ResolvedPersona> | undefined,
): SelfGrantPersona[] {
  const out: SelfGrantPersona[] = []
  for (const p of personas ?? [])
    out.push({
      handle: p.handle,
      tenantId: p.tenantRef ?? null,
      privilege: p.privilege ?? null,
      email: p.loginConfig?.email ?? null,
      loginValues: Object.values(p.loginConfig?.extraBodyFields ?? {}),
    })
  return out
}

/**
 * identifier -> owning persona/tenant. Identifiers claimed by two tenants, shorter than 4 chars, or equal to any
 * persona's declared role/privilege label (role vocabulary inside a grant body, e.g. `"role":"Admin"`) are dropped.
 * Login body values are only personal identities when unique to one persona and not a tenant label (a shared tenant
 * selector naming tenant Y must never refuse a legitimate cross-tenant BOLA write probe).
 */
export function buildSelfGrantGuardIndex(
  personas: Iterable<SelfGrantPersona>,
): SelfGrantGuardIndex {
  const list = [...personas]
  const roleLabels = new Set(list.map(p => norm(p.privilege)).filter(Boolean))
  const tenantLabels = new Set(list.map(p => norm(p.tenantId)).filter(Boolean))
  const loginValueClaims = new Map<string, number>()
  for (const p of list)
    for (const v of new Set((p.loginValues ?? []).map(norm)))
      loginValueClaims.set(v, (loginValueClaims.get(v) ?? 0) + 1)
  const personalLoginValues = (p: SelfGrantPersona): string[] =>
    (p.loginValues ?? []).filter(raw => {
      const v = norm(raw)
      return loginValueClaims.get(v) === 1 && !tenantLabels.has(v)
    })
  const identities = new Map<string, IdentityOwner>()
  const ambiguous = new Set<string>()
  for (const p of list) {
    const tenant = norm(p.tenantId)
    if (!tenant) continue
    for (const raw of [p.handle, p.email, ...personalLoginValues(p)]) {
      const v = norm(raw)
      if (v.length < MIN_IDENTITY_CHARS || ambiguous.has(v) || roleLabels.has(v)) continue
      const prior = identities.get(v)
      if (prior && prior.tenant !== tenant) {
        identities.delete(v)
        ambiguous.add(v)
      } else if (!prior) identities.set(v, { handle: p.handle, tenant })
    }
  }
  return { identities, personas: new Map(list.map(p => [p.handle, p])) }
}

const indexCache = new WeakMap<ReadonlyMap<string, ResolvedPersona>, SelfGrantGuardIndex>()

/** Cached index over a grant's persona map (built once per map instance). */
export function selfGrantGuardIndexFor(
  personas: ReadonlyMap<string, ResolvedPersona> | undefined,
): SelfGrantGuardIndex | null {
  if (!personas || personas.size === 0) return null
  const hit = indexCache.get(personas)
  if (hit) return hit
  const built = buildSelfGrantGuardIndex(selfGrantPersonasOf(personas.values()))
  indexCache.set(personas, built)
  return built
}

/** Every string leaf of a parsed JSON value (iterative: no depth cap, nothing dropped on deep nesting). */
function collectJsonLeaves(root: unknown, add: (v: string) => void): void {
  const pending: unknown[] = [root]
  while (pending.length > 0) {
    const node = pending.pop()
    if (typeof node === 'string') add(node)
    else if (node && typeof node === 'object')
      for (const v of Array.isArray(node) ? node : Object.values(node)) pending.push(v)
  }
}

function parseJson(text: string): { ok: true; value: unknown } | { ok: false } {
  const t = text.trim()
  if (!t.startsWith('{') && !t.startsWith('[')) return { ok: false }
  try {
    return { ok: true, value: JSON.parse(t) }
  } catch {
    return { ok: false }
  }
}

function splitUrl(url: string): { path: string; query: string } {
  let pathAndQuery = url
  if (URL.canParse(url)) {
    const u = new URL(url)
    pathAndQuery = `${u.pathname}${u.search}`
  }
  const q = pathAndQuery.indexOf('?')
  return q < 0
    ? { path: pathAndQuery, query: '' }
    : { path: pathAndQuery.slice(0, q), query: pathAndQuery.slice(q + 1) }
}

/** Whole-value candidates of a request frame (leaves + quoted tokens; never free-text substrings). */
function frameValues(method: string, url: string, body: string | null | undefined): Set<string> {
  const out = new Set<string>()
  const add = (v: string) => {
    const t = norm(v)
    if (t.length < MIN_IDENTITY_CHARS) return
    out.add(t)
    // An email-shaped value also names its local-part: `org_b_owner@org-b.example.com` grants persona `org_b_owner`
    // even when the persona has no declared login email (cookie personas with `loginConfig: null`).
    if (EMAIL_SHAPED_RE.test(t)) {
      const local = t.slice(0, t.indexOf('@'))
      if (local.length >= MIN_IDENTITY_CHARS) out.add(local)
    }
  }
  const addText = (v: string) => {
    add(v)
    for (const m of v.matchAll(QUOTED_TOKEN_RE)) add(m[1]!)
  }
  const { path, query } = splitUrl(url)
  for (const seg of PATH_GRANT_METHODS.has(method) ? path.split('/') : []) {
    try {
      add(decodeURIComponent(seg))
    } catch {
      add(seg) // malformed percent-escape: match the raw segment
    }
  }
  for (const v of new URLSearchParams(query).values()) addText(v)
  if (!body) return out
  const parsed = parseJson(body)
  if (parsed.ok) {
    collectJsonLeaves(parsed.value, addText)
    return out
  }
  // Not JSON (or malformed JSON): scan the whole text (quoted tokens survive truncation) AND, when form-shaped, every
  // form value — a union, so no candidate is lost to a wrong body-kind guess.
  addText(body)
  if (body.includes('=') && !body.includes(' '))
    for (const v of new URLSearchParams(body).values()) addText(v)
  return out
}

/** Caller persona by handle (exact, then case-insensitive: identities are matched case-insensitively). */
function callerPersona(index: SelfGrantGuardIndex, handle: string): SelfGrantPersona | undefined {
  const exact = index.personas.get(handle)
  if (exact) return exact
  const h = norm(handle)
  for (const p of index.personas.values()) if (norm(p.handle) === h) return p
  return undefined
}

/**
 * Classify a request; `null` = no cross-tenant persona grant. Anonymous requests (no persona handle) never grant.
 * A persona caller with an unresolved tenant matches any OTHER persona's identifier (`grantorTenant: null`), but never
 * its own: the caller's handle, email, and login values are excluded for every caller (resolved or not), even when an
 * identifier is also claimed by a tenant persona. Both `assertNoCrossTenantSelfGrant` (refuses attributed grants
 * only) and the post-egress taint ledger (fails closed on unattributed grants) consume this one result, so they can
 * never disagree on whether a request is a self-grant.
 */
export function detectCrossTenantSelfGrant(
  index: SelfGrantGuardIndex | null,
  req: SelfGrantRequest,
): CrossTenantSelfGrant | null {
  if (!index || index.identities.size === 0) return null
  const method = norm(req.method).toUpperCase()
  if (!GRANT_METHODS.has(method)) return null
  const handle = (req.personaHandle ?? '').trim()
  if (!handle) return null
  const caller = callerPersona(index, handle)
  const grantorTenant = norm(caller?.tenantId) || null
  const own = new Set(
    [handle, caller?.handle, caller?.email, ...(caller?.loginValues ?? [])].map(norm),
  )
  for (const v of frameValues(method, req.url, req.bodyText)) {
    if (own.has(v)) continue
    const hit = index.identities.get(v)
    if (hit && !own.has(norm(hit.handle)) && hit.tenant !== grantorTenant)
      return {
        grantorHandle: handle,
        grantorTenant,
        granteeHandle: hit.handle,
        granteeTenant: hit.tenant,
      }
  }
  return null
}

/** Typed refusal (a `BrokerDenied`, so every broker caller already surfaces it as a refused request). */
export class CrossTenantSelfGrantBlocked extends BrokerDenied {
  readonly code = CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED
  readonly grant: AttributedSelfGrant
  constructor(grant: AttributedSelfGrant, aliasCode?: string) {
    super(
      `${CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED}${aliasCode ? ` (${aliasCode})` : ''}: persona "${grant.grantorHandle}" ` +
        `of tenant ${grant.grantorTenant} may not invite/add scan persona "${grant.granteeHandle}" of tenant ` +
        `${grant.granteeTenant} (it legitimately grants cross-tenant access and poisons multi-tenant isolation for ` +
        `the rest of the run). The request was refused on the host and never reached the target. Test unauthorized ` +
        `cross-tenant access from persona "${grant.granteeHandle}" against tenant ${grant.grantorTenant}'s objects instead.`,
    )
    this.name = 'CrossTenantSelfGrantBlocked'
    this.grant = grant
  }

  /** Secret-free structured telemetry detail. */
  telemetry(): Record<string, string> {
    return { code: this.code, ...this.grant }
  }
}

/** Throw `CrossTenantSelfGrantBlocked` when the request is an attributed cross-tenant persona self-grant. */
export function assertNoCrossTenantSelfGrant(
  index: SelfGrantGuardIndex | null,
  req: SelfGrantRequest,
  aliasCode?: string,
): void {
  const grant = detectCrossTenantSelfGrant(index, req)
  if (grant && isAttributedSelfGrant(grant)) throw new CrossTenantSelfGrantBlocked(grant, aliasCode)
}

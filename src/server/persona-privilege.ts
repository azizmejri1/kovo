/**
 * Single authoritative structured persona privilege & tenant metadata classifier
 * (`src/server/persona-privilege.ts`).
 *
 * Prefers explicit structured persona config fields (`privilege`, `tenant`, `tenantRef`,
 * `tenants`, `memberships`, `role` / `roleLabel`) with a minimal safe fallback on `handle`
 * ONLY when structured fields are absent — retiring ad-hoc `_a`/`_b` suffix and `dual`
 * handle-regex classifiers.
 */

export type PersonaPrivilegeLevel = 'low' | 'elevated' | 'revoked'
export type PersonaPrivilegeTier = 'low' | 'standard' | 'multi_tenant' | 'revoked_stale' | 'elevated'

export interface PersonaMembershipInput {
  tenant: string
  role?: string | null
  privilege?: string | null
}

export interface PersonaMetadataInput {
  handle: string
  role?: string | null
  roleLabel?: string | null
  privilege?: string | null
  tenant?: string | null
  tenantRef?: string | null
  tenants?: readonly string[] | null
  memberships?: readonly (string | PersonaMembershipInput)[] | Readonly<Record<string, string>> | null
}

export interface PersonaPrivilegeClassification {
  /** Authoritative 3-level privilege classification. */
  privilege: PersonaPrivilegeLevel
  /** Normalized unique tenant identifiers from structured metadata (never `_a`/`_b` handle suffixes). */
  tenants: string[]
  /** Ordering tier for low-priv-first scheduling. */
  tier: PersonaPrivilegeTier
  elevated: boolean
  multiTenant: boolean
  revokedStale: boolean
  rank: number
}

const REVOKED_TOKEN_RE = /(?:^|[^a-z0-9])(?:revoked|demoted|stale|disabled|suspended|former|expired)(?:[^a-z0-9]|$)/i
const HIGH_ADMIN_TOKEN_RE = /(?:^|[^a-z0-9])(?:owner|admin|superadmin|superuser|root)(?:[^a-z0-9]|$)/i
const ELEVATED_ROLE_TOKEN_RE = /(?:^|[^a-z0-9])(?:owner|admin|superadmin|superuser|root|elevated|bot|service|svc|system|internal|moderator|mod|staff|operator)(?:[^a-z0-9]|$)/i
/**
 * Universal privilege rank ladder (aligned with `principal.ts` `EXPLICIT_PRIVILEGE_RANK`):
 *   rank 0 `low`      — anonymous / outsider / non-member / guest / viewer / read-only personas;
 *   rank 1 `standard` — ordinary tenant members / users;
 *   rank 2 `multi_tenant`, rank 3 `revoked_stale`, rank 4-5 `elevated`.
 */
const LOWEST_PRIV_ROLE_TOKEN_RE = /(?:^|[^a-z0-9])(?:anon|anonymous|unauthenticated|public|outsider|non[_-]?member|no[_-]?org|external|guest|viewer|readonly|read[_-]?only|observer|limited|basic|free|low|unprivileged)(?:[^a-z0-9]|$)/i
const STANDARD_ROLE_TOKEN_RE = /(?:^|[^a-z0-9])(?:member|user|standard|customer|employee|analyst|contributor|reader)(?:[^a-z0-9]|$)/i
const isNonElevatedRoleToken = (text: string): boolean => LOWEST_PRIV_ROLE_TOKEN_RE.test(text) || STANDARD_ROLE_TOKEN_RE.test(text)
const isRoleToken = (text: string): boolean => ELEVATED_ROLE_TOKEN_RE.test(text) || isNonElevatedRoleToken(text)
const MULTI_TENANT_ROLE_RE = /(?:^|[^a-z0-9])(?:multi[_-]?tenant|cross[_-]?tenant|shared[_-]?tenant)(?:[^a-z0-9]|$)/i
const MEMBERSHIP_PAIR_RE = /(?:\[[^\]]+\]|[^,;\s]+[:@][^,;\s]+)/
const GENERIC_TENANT_TOKENS = new Set([
  'member', 'user', 'admin', 'owner', 'viewer', 'editor', 'guest', 'staff', 'operator', 'manager',
  'support', 'service', 'bot', 'moderator', 'revoked', 'stale', 'expired', 'disabled', 'inactive',
  'active', 'default', 'standard', 'primary', 'secondary', 'low', 'high', 'read', 'write', 'public',
  'anon', 'anonymous', 'dual', 'multi', 'tenant', 'org', 'workspace', 'account', 'team', 'company', 'role',
])

/**
 * Non-tenant `key=value` annotations (e.g. `[slug=acme]`, `id=...`, `email=...`) carried in role labels.
 * They describe display/lookup metadata, never a tenant membership, so they are stripped before any
 * tenant or membership parsing (`tenant_id=` / `tenant=` / `org=` stay intact).
 */
const NON_TENANT_META_RE = /(^|[\s[;,])(?:(?:org|tenant|workspace|team|account)[_-]?slug|slug|id|uid|uuid|email|handle|name|display[_-]?name|user[_-]?id|sub)\s*=\s*[^\s;,\]]*/gi

function stripNonTenantMetadata(label: string): string {
  return label.replace(NON_TENANT_META_RE, '$1 ')
}

function normalizeTenantToken(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const norm = raw.trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (norm.length < 2 || GENERIC_TENANT_TOKENS.has(norm)) return undefined
  return norm
}

function addTenant(target: Set<string>, raw: unknown): void {
  const norm = normalizeTenantToken(raw)
  if (norm) target.add(norm)
}

interface ParsedMembership {
  tenant?: string
  roleText: string
}

function parseRoleLabelMemberships(roleLabel: string): ParsedMembership[] {
  const raw = stripNonTenantMetadata(roleLabel).trim()
  if (!raw) return []
  let stripped = raw.replace(/^.*?\bmemberships?\s*[:=]\s*/i, '')
  const hadPrefix = stripped !== raw
  // `memberships=...` embedded in a bracket annotation ends at the closing `]` (drop the `(<tenantId>)` suffix).
  if (hadPrefix) stripped = stripped.replace(/\].*$/s, '').replace(/\s*\([^()]*\)\s*$/, '')
  const parts = stripped.split(/[,;]+/).map(s => s.trim()).filter(Boolean)
  if (parts.length < 2) return []
  const pairCount = parts.filter(part => MEMBERSHIP_PAIR_RE.test(part)).length
  if (!hadPrefix && pairCount < 2) return []
  return parts.map(part => {
    const bracket = /\[([^\]]+)\]/.exec(part)
    if (bracket) {
      return { tenant: normalizeTenantToken(bracket[1]), roleText: part.replace(bracket[0], ' ').trim() }
    }
    const colon = /^([^:@\s]+)\s*[:@]\s*([^:@\s]+)$/.exec(part)
    if (colon) {
      const left = colon[1]!, right = colon[2]!
      const leftIsRole = isRoleToken(left)
      const rightIsRole = isRoleToken(right)
      if (rightIsRole && !leftIsRole) return { tenant: normalizeTenantToken(left), roleText: right }
      return { tenant: normalizeTenantToken(right), roleText: left }
    }
    return { roleText: part }
  })
}

function collectStructuredMemberships(input: PersonaMetadataInput, tenants: Set<string>): ParsedMembership[] {
  const out: ParsedMembership[] = []
  const raw = input.memberships
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === 'string') {
        const parsed = parseRoleLabelMemberships(`memberships=${item}`)
        if (parsed.length) out.push(...parsed)
        else {
          const colon = /^([^:@\s]+)\s*[:@]\s*([^:@\s]+)$/.exec(item.trim())
          if (colon) {
            const left = colon[1]!, right = colon[2]!
            const rightIsRole = isRoleToken(right)
            const leftIsRole = isRoleToken(left)
            const tenant = normalizeTenantToken(rightIsRole && !leftIsRole ? left : right)
            const roleText = rightIsRole && !leftIsRole ? right : left
            if (tenant) tenants.add(tenant)
            out.push({ tenant, roleText })
          } else {
            addTenant(tenants, item)
          }
        }
      } else if (item && typeof item === 'object') {
        const tenant = normalizeTenantToken(item.tenant)
        if (tenant) tenants.add(tenant)
        out.push({ tenant, roleText: `${item.privilege ?? ''} ${item.role ?? ''}`.trim() })
      }
    }
  } else if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) {
      const tenant = normalizeTenantToken(k)
      if (tenant) tenants.add(tenant)
      out.push({ tenant, roleText: typeof v === 'string' ? v : '' })
    }
  }
  const roleLabel = (input.roleLabel ?? input.role ?? '').trim()
  if (out.length === 0 && roleLabel) {
    for (const m of parseRoleLabelMemberships(roleLabel)) {
      if (m.tenant) tenants.add(m.tenant)
      out.push(m)
    }
  }
  return out
}

function extractStructuredTenants(input: PersonaMetadataInput, tenants: Set<string>): void {
  addTenant(tenants, input.tenant)
  addTenant(tenants, input.tenantRef)
  if (Array.isArray(input.tenants)) {
    for (const t of input.tenants) addTenant(tenants, t)
  }
  const roleLabel = stripNonTenantMetadata(input.roleLabel ?? input.role ?? '').trim()
  if (!roleLabel) return
  for (const m of roleLabel.matchAll(/(?:tenant|org|workspace|account|team)\s*[:=]\s*([a-z0-9][a-z0-9._-]{1,40})/gi)) {
    addTenant(tenants, m[1])
  }
  for (const m of roleLabel.matchAll(/\(([a-z0-9][a-z0-9._-]{1,40})\)/gi)) {
    addTenant(tenants, m[1])
  }
  for (const m of roleLabel.matchAll(/\[([a-z0-9][a-z0-9._-]{1,40})\]/gi)) {
    addTenant(tenants, m[1])
  }
}

function makeClassification(
  privilege: PersonaPrivilegeLevel,
  tier: PersonaPrivilegeTier,
  rank: number,
  tenants: string[],
  multiTenant = false,
): PersonaPrivilegeClassification {
  return {
    privilege,
    tenants,
    tier,
    elevated: privilege === 'elevated',
    multiTenant,
    revokedStale: privilege === 'revoked',
    rank,
  }
}

/**
 * Authoritative structured persona metadata classifier.
 * Precedence:
 *   1. Explicit revoked `privilege` / revoked `roleLabel`
 *   2. Explicit multi-tenant `memberships` (structured array/map or `memberships=...` in `roleLabel`):
 *      any non-elevated membership => `multi_tenant` (even when the primary `privilege` is `admin`,
 *      since a single-tenant privilege field cannot describe a persona's other memberships)
 *   3. Explicit single-tenant `privilege` config field
 *   4. Explicit `role` / `roleLabel`
 *   5. Minimal safe fallback on `handle` ONLY when structured fields are absent
 */
export function classifyPersonaMetadata(input: PersonaMetadataInput): PersonaPrivilegeClassification {
  const handle = (input.handle ?? '').trim()
  const roleLabel = (input.roleLabel ?? input.role ?? '').trim()
  const explicitPriv = (input.privilege ?? '').trim().toLowerCase()

  const tenantSet = new Set<string>()
  const memberships = collectStructuredMemberships(input, tenantSet)
  const explicitTenantsCount = new Set((input.tenants ?? []).map(normalizeTenantToken).filter((t): t is string => Boolean(t))).size
  extractStructuredTenants(input, tenantSet)
  const tenants = [...tenantSet]
  const hasExplicitMultiTenants = memberships.length >= 2 || explicitTenantsCount >= 2

  // 1. Revoked/stale status: privilege field first, then roleLabel or handle whenever not elevated
  //    (a non-elevated privilege enum like `viewer`/`member` cannot itself express revocation).
  const roleLabelRevoked = Boolean(roleLabel) && REVOKED_TOKEN_RE.test(roleLabel)
  const handleRevoked = Boolean(handle) && REVOKED_TOKEN_RE.test(handle)
  const nonElevatedRevokedMeta = roleLabelRevoked || handleRevoked
  if (explicitPriv
    ? (REVOKED_TOKEN_RE.test(explicitPriv) || (nonElevatedRevokedMeta && !ELEVATED_ROLE_TOKEN_RE.test(explicitPriv)))
    : (roleLabelRevoked || (handleRevoked && !ELEVATED_ROLE_TOKEN_RE.test(roleLabel)))) {
    return makeClassification('revoked', 'revoked_stale', 3, tenants, false)
  }

  // 2. Explicit multi-tenant memberships win over a single-tenant `privilege` field.
  if (memberships.length >= 2) {
    const hasNonElevated = memberships.some(
      m => isNonElevatedRoleToken(m.roleText) || !ELEVATED_ROLE_TOKEN_RE.test(m.roleText),
    )
    if (hasNonElevated) {
      return makeClassification('low', 'multi_tenant', 2, tenants, true)
    }
    return makeClassification('elevated', 'elevated', 5, tenants, false)
  }

  // 3. Explicit single-tenant `privilege` field (never overridden by handle substrings). Without structured
  //    memberships an elevated privilege over bare `tenants: [a, b]` stays elevated (no non-elevated proof).
  if (explicitPriv) {
    if (HIGH_ADMIN_TOKEN_RE.test(explicitPriv) || explicitPriv === 'elevated') {
      return makeClassification('elevated', 'elevated', 5, tenants, false)
    }
    if (ELEVATED_ROLE_TOKEN_RE.test(explicitPriv)) {
      return makeClassification('elevated', 'elevated', 4, tenants, false)
    }
    if (hasExplicitMultiTenants) return makeClassification('low', 'multi_tenant', 2, tenants, true)
    // `viewer`/`guest`/`low`-style privileges (or a generic `member` privilege whose role label marks an
    // outsider / non-member / read-only persona) are the lowest rung; every other non-elevated privilege
    // (`member`, `user`, ...) is a standard tenant member.
    const lowestExplicit = LOWEST_PRIV_ROLE_TOKEN_RE.test(explicitPriv) ||
      (!ELEVATED_ROLE_TOKEN_RE.test(roleLabel) && LOWEST_PRIV_ROLE_TOKEN_RE.test(roleLabel))
    return lowestExplicit ? makeClassification('low', 'low', 0, tenants, false) : makeClassification('low', 'standard', 1, tenants, false)
  }

  // 4. Explicit `role` / `roleLabel` (authoritative over handle substrings such as `support_bot_free`).
  if (roleLabel) {
    if (MULTI_TENANT_ROLE_RE.test(roleLabel) || explicitTenantsCount >= 2) {
      if (!ELEVATED_ROLE_TOKEN_RE.test(roleLabel) || isNonElevatedRoleToken(roleLabel)) {
        return makeClassification('low', 'multi_tenant', 2, tenants, true)
      }
    }
    if (HIGH_ADMIN_TOKEN_RE.test(roleLabel)) {
      return makeClassification('elevated', 'elevated', 5, tenants, false)
    }
    if (ELEVATED_ROLE_TOKEN_RE.test(roleLabel)) {
      return makeClassification('elevated', 'elevated', 4, tenants, false)
    }
    if (LOWEST_PRIV_ROLE_TOKEN_RE.test(roleLabel)) {
      return makeClassification('low', 'low', 0, tenants, false)
    }
    return makeClassification('low', 'standard', 1, tenants, false)
  }

  // 5. Minimal safe fallback on `handle` ONLY when no explicit privilege/role/memberships exist.
  //    Never flags non-admin words like `bot`/`svc`/`mod`/`staff` or `_a`/`_b`/`dual` suffixes.
  if (REVOKED_TOKEN_RE.test(handle)) {
    return makeClassification('revoked', 'revoked_stale', 3, tenants, false)
  }
  if (HIGH_ADMIN_TOKEN_RE.test(handle)) {
    return makeClassification('elevated', 'elevated', 5, tenants, false)
  }
  if (explicitTenantsCount >= 2) {
    return makeClassification('low', 'multi_tenant', 2, tenants, true)
  }
  if (LOWEST_PRIV_ROLE_TOKEN_RE.test(handle)) {
    return makeClassification('low', 'low', 0, tenants, false)
  }
  return makeClassification('low', 'standard', 1, tenants, false)
}

/** Backwards-compatible wrapper accepting either `(handle, roleLabel?, extras?)` or a structured `PersonaMetadataInput`. */
export function classifyPersonaPrivilege(
  handleOrInput: string | PersonaMetadataInput,
  roleLabel?: string | null,
  extras?: Omit<PersonaMetadataInput, 'handle' | 'roleLabel'>,
): PersonaPrivilegeClassification {
  if (typeof handleOrInput === 'object' && handleOrInput !== null) {
    return classifyPersonaMetadata(handleOrInput)
  }
  return classifyPersonaMetadata({
    handle: handleOrInput,
    roleLabel,
    ...extras,
  })
}

/** A persona classification paired with its stable configured position (lower = earlier in config). */
export interface RankedPersona<T> {
  item: T
  cls: PersonaPrivilegeClassification
  configIndex: number
}

/**
 * Default low-privilege origin persona: never elevated, revoked/stale, or multi-tenant. Those personas
 * stay available as explicit fallbacks, but they must never be the default passive/discovery actor.
 */
export function isDefaultLowPrivPersona(cls: PersonaPrivilegeClassification): boolean {
  return !cls.elevated && !cls.revokedStale && !cls.multiTenant
}

/**
 * Single authoritative lowest-privilege-first persona ordering spine: `classifyPersonaMetadata` rank ASC,
 * tie-broken by `configIndex` ASC (the caller-supplied configured order, else the input position).
 * Never alphabetical — handle spelling carries no privilege meaning.
 */
export function rankPersonasLowestPrivFirst<T>(
  items: Iterable<T>,
  metadataOf: (item: T) => PersonaMetadataInput & { configIndex?: number | null },
): RankedPersona<T>[] {
  return [...items]
    .map((item, position) => {
      const meta = metadataOf(item)
      const configIndex = typeof meta.configIndex === 'number' && Number.isFinite(meta.configIndex) ? meta.configIndex : position
      return { item, cls: classifyPersonaMetadata(meta), configIndex, position }
    })
    .sort((a, b) => (a.cls.rank - b.cls.rank) || (a.configIndex - b.configIndex) || (a.position - b.position))
    .map(({ item, cls, configIndex }) => ({ item, cls, configIndex }))
}
const sharesTenant = (a: readonly string[], b: readonly string[]): boolean =>
  a.some(tenant => b.includes(tenant))

/** Tenants unknown on either side cannot prove a shared tenant, so they never disqualify a candidate. */
const disjointTenants = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === 0 || b.length === 0 || !sharesTenant(a, b)

/**
 * Stratified representative persona selection for the Phase-0 browser crawl: up to one highest-privilege
 * primary-tenant owner/admin, one same-tenant lower-privilege member, and one peer-tenant owner/admin, in that order.
 * The primary tenant is the lowest-privilege member's tenant (the default discovery actor); revoked/stale and
 * multi-tenant personas never qualify. Without any elevated persona, the low-privilege-first fallback is unchanged
 * (low-privilege personas, else every usable persona; `[]` means anonymous-only).
 */
export function selectStratifiedCrawlPersonas(
  ranked: readonly RankedPersona<string>[],
  usable: (handle: string) => boolean = () => true,
): string[] {
  const live = ranked.filter(entry => usable(entry.item) && !entry.cls.revokedStale)
  const lowPriv = live.filter(entry => isDefaultLowPrivPersona(entry.cls))
  // Highest privilege first; configured order breaks ties (never alphabetical).
  const elevated = live
    .filter(entry => entry.cls.elevated && !entry.cls.multiTenant)
    .sort((a, b) => b.cls.rank - a.cls.rank || a.configIndex - b.configIndex)
  if (elevated.length === 0) {
    const fallback = lowPriv.length > 0 ? lowPriv : live
    return fallback.map(entry => entry.item)
  }
  const anchor = lowPriv[0]
  const primaryTenants = anchor?.cls.tenants ?? []
  const owner =
    elevated.find(entry => sharesTenant(entry.cls.tenants, primaryTenants)) ?? elevated[0]!
  const ownerTenants = owner.cls.tenants.length > 0 ? owner.cls.tenants : primaryTenants
  // Same-tenant member first, then a member whose tenant is unknown, then the default discovery actor.
  const member =
    lowPriv.find(entry => sharesTenant(entry.cls.tenants, ownerTenants)) ??
    lowPriv.find(entry => entry.cls.tenants.length === 0) ??
    anchor
  const peer = elevated.find(
    entry => entry !== owner && disjointTenants(entry.cls.tenants, ownerTenants),
  )
  return [owner, member, peer]
    .filter((entry): entry is RankedPersona<string> => Boolean(entry))
    .map(entry => entry.item)
}

/** Why a stratified readiness slot is not (fully) satisfied; `null` when the slot is ready. */
export type PersonaSlotGap = 'missing_persona' | 'privilege' | 'tenant' | 'disjoint_tenant'

/** Non-secret readiness metadata for one stratified crawl slot (never credentials, cookies, or headers). */
export interface PersonaSlot {
  handle: string | null
  roleLabel: string | null
  tenantRef: string | null
  missing: PersonaSlotGap | null
}

export interface StratifiedPersonaSlots {
  ownerA: PersonaSlot
  memberA: PersonaSlot
  ownerB: PersonaSlot
}

const emptySlot = (missing: PersonaSlotGap): PersonaSlot => ({ handle: null, roleLabel: null, tenantRef: null, missing })

/**
 * Owner A / Member A / Owner B readiness slots derived directly from `selectStratifiedCrawlPersonas` (the same
 * selector the Phase-0 crawl uses), so guided persona capture and the crawler can never disagree. Revoked/stale
 * and multi-tenant personas never fill a slot; a filled slot whose tenant is unknown reports `missing: 'tenant'`.
 */
export function stratifiedPersonaSlots(personas: readonly PersonaMetadataInput[]): StratifiedPersonaSlots {
  const byHandle = new Map(personas.map(p => [p.handle, p]))
  const ranked = rankPersonasLowestPrivFirst(byHandle.keys(), handle => byHandle.get(handle)!)
  const clsOf = new Map(ranked.map(entry => [entry.item, entry.cls]))
  const eligible = ranked.filter(entry => !entry.cls.revokedStale && !entry.cls.multiTenant)
  const picked = selectStratifiedCrawlPersonas(ranked).filter(handle => {
    const cls = clsOf.get(handle)!
    return !cls.revokedStale && !cls.multiTenant
  })
  const isElevated = (handle: string): boolean => clsOf.get(handle)!.elevated
  const ownerA = picked[0] !== undefined && isElevated(picked[0]) ? picked[0] : undefined
  const memberA = picked.find(handle => !isElevated(handle))
  const ownerB = ownerA === undefined ? undefined : picked.slice(1).find(isElevated)
  const filled = (handle: string): PersonaSlot => {
    const meta = byHandle.get(handle)!
    const tenants = clsOf.get(handle)!.tenants
    return {
      handle,
      roleLabel: meta.roleLabel ?? meta.role ?? null,
      tenantRef: meta.tenantRef ?? tenants[0] ?? null,
      missing: tenants.length === 0 ? 'tenant' : null,
    }
  }
  const noCandidate = (others: number): PersonaSlot => emptySlot(others > 0 ? 'privilege' : 'missing_persona')
  const elevatedCount = eligible.filter(entry => entry.cls.elevated).length
  let ownerBSlot: PersonaSlot
  if (ownerB !== undefined) ownerBSlot = filled(ownerB)
  else if (ownerA !== undefined && elevatedCount > 1) ownerBSlot = emptySlot('disjoint_tenant')
  else ownerBSlot = noCandidate(eligible.filter(entry => entry.item !== ownerA).length)
  return {
    ownerA: ownerA !== undefined ? filled(ownerA) : noCandidate(eligible.length),
    memberA: memberA !== undefined ? filled(memberA) : noCandidate(eligible.length),
    ownerB: ownerBSlot,
  }
}

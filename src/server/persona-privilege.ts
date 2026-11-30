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

const REVOKED_TOKEN_RE = /(?:^|[^a-z0-9])(?:revoked|demoted|disabled|suspended|former|expired)(?:[^a-z0-9]|$)/i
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

  // 1. Explicit structured revoked status: privilege field first, then roleLabel when no privilege is set OR the
  //    privilege is a non-elevated enum value (`viewer`/`member`/...), which cannot itself express revocation.
  const roleLabelRevoked = Boolean(roleLabel) && REVOKED_TOKEN_RE.test(roleLabel)
  if (explicitPriv ? (REVOKED_TOKEN_RE.test(explicitPriv) || (roleLabelRevoked && !ELEVATED_ROLE_TOKEN_RE.test(explicitPriv))) : roleLabelRevoked) {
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

/** Sort structured personas lowest-privilege-first (see `rankPersonasLowestPrivFirst`). */
export function sortPersonasLowestPrivFirst<T extends PersonaMetadataInput & { configIndex?: number | null }>(items: Iterable<T>): T[] {
  return rankPersonasLowestPrivFirst(items, item => item).map(entry => entry.item)
}

/** Lowest-ranked default low-privilege persona (`isDefaultLowPrivPersona`), or `undefined` when none qualifies. */
export function pickLowestPrivPersona<T>(
  items: Iterable<T>,
  metadataOf: (item: T) => PersonaMetadataInput & { configIndex?: number | null },
): T | undefined {
  return rankPersonasLowestPrivFirst(items, metadataOf).find(entry => isDefaultLowPrivPersona(entry.cls))?.item
}

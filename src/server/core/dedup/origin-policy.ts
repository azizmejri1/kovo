/**
 * Pure origin-equivalence policy for finding / proof deduplication (W2-D, locked decision D2=B).
 *
 * Two layers live here:
 *   1. `createOriginPolicy(declaredAliases)` — the D2=B policy: exact scheme + effective port by default,
 *      loopback hostname aliasing (`localhost` / `127.0.0.1` / `[::1]`) only when scheme AND port match, and
 *      explicitly declared topology aliases (reverse proxy <-> upstream, host+port aliases). Distinct ports or
 *      schemes never collapse unless a declared alias says so.
 *   2. `originsEquivalent` and the agent-proof dedupe predicate (`originsEquivalentForAgentProofDedupe`,
 *      demoted from `src/server/exec-verify.ts`, D5=B). Both delegate to the policy: the legacy D2=A rule
 *      (and its `isLoopbackOrigin` helper) that collapsed distinct loopback ports on non-root routes is
 *      retired (W2-P2 behavioral cutover).
 *
 * Zero I/O, zero module-level mutable state, zero runtime dependencies.
 */

/** A declared group of origins that the target topology serves as one application. */
export interface OriginAliasRule {
  /** Two or more `scheme://host[:port]` origins treated as equivalent (e.g. a reverse proxy and its upstream). */
  readonly origins: readonly string[]
  /** Human-facing provenance of the declaration (topology file, operator note). */
  readonly reason?: string
}

export type OriginEquivalenceReason =
  | 'exact'
  | 'loopback_alias'
  | 'declared_alias'
  | 'scheme_mismatch'
  | 'port_mismatch'
  | 'host_mismatch'
  | 'invalid_origin'

export interface OriginEquivalence {
  readonly equivalent: boolean
  readonly reason: OriginEquivalenceReason
}

export interface OriginPolicy {
  readonly declaredAliases: readonly OriginAliasRule[]
  /** Explain whether two origins collapse for dedup purposes, and why. */
  explain(originA: string | null | undefined, originB: string | null | undefined): OriginEquivalence
  equivalent(originA: string | null | undefined, originB: string | null | undefined): boolean
}

export function isLoopbackHostname(host: string): boolean {
  const lower = host.trim().toLowerCase()
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '::1' || lower === '[::1]'
}

export function effectiveUrlPort(u: URL): string {
  if (u.port) return u.port
  return u.protocol === 'https:' ? '443' : '80'
}

function parseStrictHttpOrigin(
  raw: string | null | undefined,
  opts?: { rejectPath?: boolean },
): { url: URL; origin: string } | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  let u: URL
  try {
    u = new URL(trimmed)
  } catch {
    return null
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
  if (u.username || u.password) return null
  if (!u.hostname || u.hostname.includes('*')) return null
  if (opts?.rejectPath) {
    if ((u.pathname && u.pathname !== '/') || u.search || u.hash) return null
  }
  const origin = u.origin.toLowerCase()
  if (!origin || origin === 'null') return null
  return { url: u, origin }
}

/** Alias-group key: loopback spellings of one scheme+port share a key disjoint from any literal hostname. */
function aliasKey(u: URL): string {
  const host = u.hostname.toLowerCase()
  const port = effectiveUrlPort(u)
  return isLoopbackHostname(host) ? `loopback|${u.protocol}//${port}` : `host|${u.protocol}//${host}:${port}`
}

function buildAliasGroups(declaredAliases: readonly OriginAliasRule[]): ReadonlyMap<string, number> {
  const groupOf = new Map<string, number>()
  const parent: number[] = []
  const find = (i: number): number => (parent[i] === i ? i : (parent[i] = find(parent[i]!)))
  declaredAliases.forEach((rule, index) => {
    parent.push(index)
    if (rule.origins.length < 2) {
      throw new Error(`createOriginPolicy: declared alias #${index} must list at least two origins`)
    }
    for (const raw of rule.origins) {
      const parsed = parseStrictHttpOrigin(raw, { rejectPath: true })
      if (!parsed) {
        throw new Error(`createOriginPolicy: declared alias #${index} has an invalid http(s) origin`)
      }
      const key = aliasKey(parsed.url)
      const existing = groupOf.get(key)
      if (existing === undefined) groupOf.set(key, index)
      else parent[find(existing)] = find(index)
    }
  })
  const resolved = new Map<string, number>()
  for (const [key, index] of groupOf) resolved.set(key, find(index))
  return resolved
}

/**
 * Declared topology aliases: a rule list, or a service-origin map (`origin -> alias origin(s)`), e.g. a
 * reverse proxy mapped to its upstream.
 */
export type OriginAliasDeclarations = readonly OriginAliasRule[] | ReadonlyMap<string, string | readonly string[]>

function aliasRulesOf(declared: OriginAliasDeclarations): readonly OriginAliasRule[] {
  if (Array.isArray(declared)) return declared
  const rules: OriginAliasRule[] = []
  for (const [origin, aliases] of declared as ReadonlyMap<string, string | readonly string[]>) {
    rules.push({ origins: [origin, ...(typeof aliases === 'string' ? [aliases] : aliases)], reason: 'declared service-origin alias' })
  }
  return rules
}

/**
 * D2=B origin policy. Exact match first, then declared topology aliases, then the structural rule:
 * same scheme, same effective port, and both hostnames loopback spellings.
 */
export function createOriginPolicy(declaredAliases: OriginAliasDeclarations = []): OriginPolicy {
  const frozenAliases = Object.freeze(aliasRulesOf(declaredAliases).map(rule => Object.freeze({ ...rule, origins: Object.freeze([...rule.origins]) })))
  const groups = buildAliasGroups(frozenAliases)
  const explain = (originA: string | null | undefined, originB: string | null | undefined): OriginEquivalence => {
    const parsedA = parseStrictHttpOrigin(originA)
    const parsedB = parseStrictHttpOrigin(originB)
    if (!parsedA || !parsedB) return { equivalent: false, reason: 'invalid_origin' }
    if (parsedA.origin === parsedB.origin) return { equivalent: true, reason: 'exact' }
    const groupA = groups.get(aliasKey(parsedA.url))
    if (groupA !== undefined && groupA === groups.get(aliasKey(parsedB.url))) return { equivalent: true, reason: 'declared_alias' }
    const uA = parsedA.url
    const uB = parsedB.url
    if (uA.protocol !== uB.protocol) return { equivalent: false, reason: 'scheme_mismatch' }
    if (effectiveUrlPort(uA) !== effectiveUrlPort(uB)) return { equivalent: false, reason: 'port_mismatch' }
    if (isLoopbackHostname(uA.hostname) && isLoopbackHostname(uB.hostname)) {
      return { equivalent: true, reason: 'loopback_alias' }
    }
    return { equivalent: false, reason: 'host_mismatch' }
  }
  return Object.freeze({
    declaredAliases: frozenAliases,
    explain,
    equivalent: (originA: string | null | undefined, originB: string | null | undefined) => explain(originA, originB).equivalent,
  })
}

/** The D2=B policy with no declared topology aliases. */
export const DEFAULT_ORIGIN_POLICY: OriginPolicy = createOriginPolicy([])
/** camelCase alias of `DEFAULT_ORIGIN_POLICY` (same frozen instance). */
export const defaultOriginPolicy: OriginPolicy = DEFAULT_ORIGIN_POLICY

/** Single authoritative origin-equivalence predicate for dedup: delegates to `policy` (default: D2=B, no aliases). */
export function originsEquivalent(
  originA: string | null | undefined,
  originB: string | null | undefined,
  policy: OriginPolicy = defaultOriginPolicy,
): boolean {
  return policy.equivalent(originA, originB)
}

/**
 * Agent-proof dedupe origin predicate (D2=B). Distinct local services/twins on different ports never collapse
 * unless `policy` declares the topology alias; same-port loopback spellings still merge. The endpoint argument
 * is retained for call-site compatibility only and no longer widens equivalence.
 */
export function originsEquivalentForAgentProofDedupe(
  originA: string,
  originB: string,
  _normalizedEndpoint?: string,
  policy: OriginPolicy = DEFAULT_ORIGIN_POLICY,
): boolean {
  return originsEquivalent(originA, originB, policy)
}

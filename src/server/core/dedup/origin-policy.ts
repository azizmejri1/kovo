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
 *   3. `deriveTranscriptOriginAliases` — declared aliases witnessed by the run's own host transcript (a transparent
 *      proxy and its upstream answering one request identically, with zero contradicting pair), fed by a proof's
 *      signed transcript records and/or the run's `broker_exchanges` rows (`originPolicyFromBrokerExchanges`).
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

// ---------------------------------------------------------------------------------------------
// Transcript-witnessed transparent-proxy aliases (P2 Fix 2a)
// ---------------------------------------------------------------------------------------------

/** One host-recorded exchange reduced to what transcript-witnessed origin aliasing reads. */
export interface TranscriptOriginExchange {
  readonly origin: string
  readonly method: string | null
  readonly pathAndQuery: string
  /** Host-resolved credential identity (persona / consumed capability handle); `null` = anonymous. */
  readonly credentialIdentity: string | null
  readonly status: number | null
  /** Digest of the response body (e.g. sha256); `null` when unrecorded. */
  readonly bodyDigest: string | null
  readonly bodyBytes?: number | null
  readonly mediaType?: string | null
  /** Run-minted ids / capabilities the host extracted from this response. */
  readonly mintedIds?: readonly string[] | null
}

/** Shared utility routes (root, health/status/metrics, static assets, shared auth) never witness an alias. */
const ALIAS_UTILITY_ROUTE_RE =
  /^(?:\/(?:api|v\d+)(?:\/v\d+)?)?\/?(?:(?:login|logout|me|token|session|oauth(?:\/[^/]*)?|auth(?:\/[^/]*)?|health[a-z]*|readyz|livez|ping|status|metrics|version|favicon\.ico|robots\.txt|sitemap\.xml|\.well-known(?:\/.*)?|static(?:\/.*)?|assets(?:\/.*)?|public(?:\/.*)?))?\/?$/i
const STATIC_ASSET_RE = /\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|txt|html?)$/i
const STRUCTURED_MEDIA_RE = /(?:^|[/+])(?:json|xml)(?:$|[;\s])/i
/** Minimum structured body size that is not a trivial `{}` / `[]` / `{"ok":true}` constant. */
const NONTRIVIAL_STRUCTURED_BODY_BYTES = 24

function exchangePath(pathAndQuery: string): string {
  return pathAndQuery.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]+/i, '').split('#', 1)[0]!.trim()
}

function isAliasUtilityRoute(pathAndQuery: string): boolean {
  const path = exchangePath(pathAndQuery).split('?', 1)[0]!.replace(/\/{2,}/g, '/')
  return !path || ALIAS_UTILITY_ROUTE_RE.test(path) || STATIC_ASSET_RE.test(path)
}

/** 2xx with a recorded digest and a non-trivial body: run-minted ids, or a non-trivial structured payload. */
function isAliasWitnessResponse(ex: TranscriptOriginExchange): boolean {
  if (typeof ex.status !== 'number' || ex.status < 200 || ex.status > 299 || !ex.bodyDigest?.trim()) return false
  if ((ex.mintedIds ?? []).some(id => typeof id === 'string' && id.trim())) return true
  return STRUCTURED_MEDIA_RE.test(ex.mediaType ?? '') && (ex.bodyBytes ?? 0) >= NONTRIVIAL_STRUCTURED_BODY_BYTES
}

/**
 * Derive declared origin aliases from a run's host transcript. Origins `A` and `B` alias iff the host witnessed
 * the same `(method, exact path+query, credential identity)` on both, both answered 2xx with identical, non-trivial
 * response-body digests on a non-utility route, AND no contradicting pair exists anywhere in the transcript (any
 * shared key where `A` and `B` disagree on status or body digest). Groups are merged transitively only when no
 * cross-member contradiction exists, so distinct apps and hardened twins are never aliased. Deterministic.
 */
export function deriveTranscriptOriginAliases(exchanges: readonly TranscriptOriginExchange[]): OriginAliasRule[] {
  const byKey = new Map<string, Map<string, TranscriptOriginExchange[]>>()
  for (const ex of exchanges) {
    const parsed = parseStrictHttpOrigin(ex?.origin)
    const method = typeof ex?.method === 'string' ? ex.method.trim().toUpperCase() : ''
    const path = typeof ex?.pathAndQuery === 'string' ? exchangePath(ex.pathAndQuery) : ''
    if (!parsed || !method || !path) continue
    const key = `${method} ${path} ${(ex.credentialIdentity ?? '').trim().toLowerCase() || 'anonymous'}`
    const perOrigin = byKey.get(key) ?? new Map<string, TranscriptOriginExchange[]>()
    perOrigin.set(parsed.origin, [...(perOrigin.get(parsed.origin) ?? []), ex])
    byKey.set(key, perOrigin)
  }
  const pairKey = (a: string, b: string): string => (a < b ? `${a} ${b}` : `${b} ${a}`)
  const witnessed = new Set<string>(), contradicted = new Set<string>()
  for (const [key, perOrigin] of byKey) {
    const origins = [...perOrigin.keys()].sort()
    const utility = isAliasUtilityRoute(key.split(' ')[1]!)
    for (let i = 0; i < origins.length; i += 1) {
      for (let j = i + 1; j < origins.length; j += 1) {
        const xs = perOrigin.get(origins[i]!)!, ys = perOrigin.get(origins[j]!)!
        const pair = pairKey(origins[i]!, origins[j]!)
        const conflict = xs.some(x => ys.some(y => x.status !== y.status || (x.bodyDigest ?? '') !== (y.bodyDigest ?? '')))
        if (conflict) contradicted.add(pair)
        else if (!utility && xs.some(isAliasWitnessResponse) && ys.some(isAliasWitnessResponse)) witnessed.add(pair)
      }
    }
  }
  const groups = new Map<string, Set<string>>()
  const groupOf = (o: string): Set<string> => groups.get(o) ?? new Set([o])
  for (const pair of [...witnessed].filter(p => !contradicted.has(p)).sort()) {
    const [a, b] = pair.split(' ') as [string, string]
    const ga = groupOf(a), gb = groupOf(b)
    if (ga === gb || DEFAULT_ORIGIN_POLICY.equivalent(a, b)) continue
    if ([...ga].some(x => [...gb].some(y => contradicted.has(pairKey(x, y))))) continue
    const merged = new Set([...ga, ...gb])
    for (const o of merged) groups.set(o, merged)
  }
  const rules = new Map<string, OriginAliasRule>()
  for (const group of groups.values()) {
    const origins = [...group].sort()
    rules.set(origins.join(' '), { origins, reason: 'transcript-witnessed transparent proxy alias' })
  }
  return [...rules.entries()].sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0)).map(([, rule]) => rule)
}

/**
 * Deterministic canonical origin for fingerprints: the lexicographically smallest declared-alias origin
 * equivalent to `origin` under `policy`; `origin` itself (unchanged) when it is not in a declared alias group.
 */
export function canonicalAliasOrigin(origin: string, policy: OriginPolicy = DEFAULT_ORIGIN_POLICY): string {
  const members = policy.declaredAliases.flatMap(rule => rule.origins)
    .filter(o => policy.equivalent(origin, o))
    .map(o => parseStrictHttpOrigin(o)?.origin ?? '').filter(Boolean).sort()
  return members.length > 0 ? members[0]! : origin
}

/** Structural host transcript of a script proof (`AgentScriptProofResult` subset); no runtime import. */
export interface VerifyTranscriptLike {
  readonly transcriptRecords?: ReadonlyArray<{
    readonly exchangeId?: string
    readonly request?: { readonly origin?: string; readonly method?: string; readonly pathAndQuery?: string; readonly personaHandle?: string | null; readonly consumedCapabilityId?: string | null } | null
    readonly response?: { readonly status?: number; readonly bodyBytes?: number; readonly bodySha256?: string; readonly mediaType?: string } | null
  }> | null
  readonly hostTranscript?: { readonly entries?: ReadonlyArray<{ readonly exchangeId?: string; readonly emittedCapabilities?: readonly string[]; readonly entityId?: string; readonly actorPersona?: string | null }> } | null
}

/** Reduce signed transcript records (+ host entries' emitted capabilities / entity ids) to alias-witness exchanges. */
export function transcriptOriginExchangesOf(proof: VerifyTranscriptLike | null | undefined): TranscriptOriginExchange[] {
  const entries = new Map((proof?.hostTranscript?.entries ?? []).filter(e => e?.exchangeId).map(e => [e.exchangeId!, e]))
  const out: TranscriptOriginExchange[] = []
  for (const rec of proof?.transcriptRecords ?? []) {
    const req = rec?.request, res = rec?.response
    if (!req?.origin || !req.method || !req.pathAndQuery || !res) continue
    const entry = rec.exchangeId ? entries.get(rec.exchangeId) : undefined
    out.push({
      origin: req.origin, method: req.method, pathAndQuery: req.pathAndQuery,
      credentialIdentity: req.personaHandle ?? req.consumedCapabilityId ?? entry?.actorPersona ?? null,
      status: typeof res.status === 'number' ? res.status : null, bodyDigest: res.bodySha256 ?? null,
      bodyBytes: res.bodyBytes ?? null, mediaType: res.mediaType ?? null,
      mintedIds: [...(entry?.emittedCapabilities ?? []), ...(entry?.entityId ? [entry.entityId] : [])],
    })
  }
  return out
}

/**
 * Run-level host-witnessed exchange (`broker_exchanges` row subset) for transcript-witnessed aliasing. Every
 * exchange the broker recorded for the run, across all workers / proof scripts, so a proxy and its upstream
 * verified by DIFFERENT scripts still witness (and contradict) each other.
 */
export interface BrokerExchangeOriginLike {
  readonly origin: string
  /** Origin that actually answered; an exchange redirected to ANOTHER origin never witnesses its request origin. */
  readonly finalOrigin?: string | null
  /** Redirect chain origins (the broker records the request origin itself here too). */
  readonly redirectOrigins?: readonly string[] | null
  readonly method: string
  readonly pathAndQuery: string
  /** Host-injected persona; `null` = no host credential (ad-hoc request headers are NOT an identity). */
  readonly personaHandle?: string | null
  readonly status: number | null
  readonly mediaType?: string | null
  /** Recorded (redacted) request headers; only header NAMES are read. */
  readonly reqHeaders?: Readonly<Record<string, unknown>> | null
  readonly bodyPreview?: string | null
  readonly bodyBytes?: number | null
  readonly bodySha256?: string | null
}

/** Request headers that carry a credential; their recorded values are redacted, so identity is unknowable. */
const CREDENTIAL_REQUEST_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token)$/i

function sameStrictOrigin(a: string | null | undefined, b: string | null | undefined): boolean {
  const pa = parseStrictHttpOrigin(a), pb = parseStrictHttpOrigin(b)
  return Boolean(pa && pb && pa.origin === pb.origin)
}

/**
 * Reduce run `broker_exchanges` rows to alias-witness exchanges. Fail-closed credential attribution: a non-empty
 * `personaHandle` is the identity; with no persona, a row carrying any credential-bearing request header is
 * SKIPPED (redacted ad-hoc bearer/cookie credentials must never lump into `anonymous`); otherwise anonymous.
 * Rows answered by another origin (cross-origin redirects) are skipped. Deterministic; malformed rows are dropped.
 */
export function brokerOriginExchangesOf(rows: readonly BrokerExchangeOriginLike[] | null | undefined): TranscriptOriginExchange[] {
  const out: TranscriptOriginExchange[] = []
  for (const row of rows ?? []) {
    if (!row || typeof row.origin !== 'string' || typeof row.method !== 'string' || typeof row.pathAndQuery !== 'string') continue
    if ([row.finalOrigin, ...(row.redirectOrigins ?? [])].some(o => o != null && !sameStrictOrigin(row.origin, o))) continue
    const persona = typeof row.personaHandle === 'string' ? row.personaHandle.trim() : ''
    if (!persona && Object.keys(row.reqHeaders ?? {}).some(name => CREDENTIAL_REQUEST_HEADER_RE.test(name.trim()))) continue
    out.push({
      origin: row.origin, method: row.method, pathAndQuery: row.pathAndQuery, credentialIdentity: persona || null,
      status: typeof row.status === 'number' ? row.status : null, bodyDigest: row.bodySha256 ?? null,
      bodyBytes: typeof row.bodyBytes === 'number' ? row.bodyBytes : typeof row.bodyPreview === 'string' ? row.bodyPreview.length : null,
      mediaType: row.mediaType ?? null,
    })
  }
  return out
}

/** D2=B origin policy extended with the transparent-proxy aliases witnessed by a run's `broker_exchanges`. */
export function originPolicyFromBrokerExchanges(rows: readonly BrokerExchangeOriginLike[] | null | undefined): OriginPolicy {
  const aliases = deriveTranscriptOriginAliases(brokerOriginExchangesOf(rows))
  return aliases.length > 0 ? createOriginPolicy(aliases) : DEFAULT_ORIGIN_POLICY
}

/**
 * D2=B origin policy extended with the transcript-witnessed transparent-proxy aliases of `proof`, unioned with the
 * run-level host-witnessed `brokerRows` (a contradiction in EITHER source blocks the alias run-wide).
 */
export function originPolicyFromVerifyTranscript(
  proof: VerifyTranscriptLike | null | undefined,
  brokerRows?: readonly BrokerExchangeOriginLike[] | null,
): OriginPolicy {
  const aliases = deriveTranscriptOriginAliases([...transcriptOriginExchangesOf(proof), ...brokerOriginExchangesOf(brokerRows)])
  return aliases.length > 0 ? createOriginPolicy(aliases) : DEFAULT_ORIGIN_POLICY
}

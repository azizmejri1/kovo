/**
 * V10-P2 tenancy visibility & FactGraph bridge (`tenancy_canary` + `intra_tenant_rbac_bfla`). Pure,
 * synchronous, fail-closed (zero I/O, wall clock, or mutable state): EvidenceFactGraph construction,
 * public-tenant normalization, share/grant path segments, visibility key polarity, share-intent
 * scanning, bounded token containment, and stable JSON canonicalization.
 */
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import {
  detectShareOrGrantSignals, isAuthDenied, isHttpDeniedOrNotFound, isNotFoundOutcome,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange, MintedCanaryInput, RawFactExchangeInput } from '../fact-graph/types.ts'

export interface OracleExchangeLike {
  readonly exchangeId: string; readonly seq?: number; readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>; readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown; readonly status: number; readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string; readonly responseJson?: unknown
  readonly actorPersona: string | null; readonly actorTenant: string | null; readonly actorRole?: string | null
  readonly isShareOrGrantMutation?: boolean
}

export const PUBLIC_TENANTS: ReadonlySet<string> = new Set([
  '', 'anon', 'anonymous', 'public', 'unauthenticated', 'unresolved', 'unknown', 'none', 'null',
])
const SHARE_GRANT_SEG_A_RE = /(?:^|[/_.:-])(?:shares?|unshare|grant(?:s|ed)?|revoke|invites?|publish|makepublic|join|accept|redeem)(?:$|[/_.:-])/i
const SHARE_GRANT_SEG_B_RE = /(?:^|[/_.:-])(?:members?|permissions?|access|acl|roles?|collaborators?|allowpublic)(?:$|[/_.:-])/i
const SHARE_GRANT_SEG_C_RE = /(?:^|[/_.:-])(?:transferownership|setvisibility|visibility|collaboratorids?|share[dt]with)(?:$|[/_.:-])/i
const SHARE_GRANT_KEYS: ReadonlySet<string> = new Set([
  'sharewith', 'sharedwith', 'ispublic', 'public', 'visibility', 'grantee', 'grantees', 'invitee', 'invitees',
  'collaboratorid', 'collaboratorids', 'memberid', 'memberids', 'grantaccess', 'sharetoken', 'invitetoken',
  'allowpublic', 'permission', 'permissions', 'role', 'roles', 'acl', 'access',
])
const PUBLIC_VALUE_RE = /^(?:public|anyone|everyone|all|anonymous|unauthenticated|world|true|yes|1)$/i
/** RC-1: `public` is handled token-wise by `keyHasPublicHead` so metadata compounds (`publicId`) never match. */
const SHAREY_KEY_RE = /(?:grant|share|member|collaborat|invite|permission|role|acl|access)/

/**
 * R3-05 B10/F1 + R5-1: visibility key polarity is decided **per token**, from the raw key split on
 * camelCase and `_`/`-`/`.` boundaries. Negated-private keys (`private`, `privacy`, `hidden`) read `false`
 * as public. A negation applied to an affirmative stem (`invisible`, `unpublished`, `undiscoverable`,
 * `delisted`, `nonindexable`, `unsearchable`) also reads `false` as public, while the unnegated affirmative
 * keys (`visible`, `listed`, `discover*`, `publish*`, `searchable`, `indexable`, `audience`, `exposure`)
 * read `true` as public. An even number of negations on a private stem (`notHidden`, `nonPrivate`,
 * `unhidden`) restores `true` = public. Deciding per token (rather than per substring) means a qualified
 * affirmative key such as `signedInVisible` or `domainVisible` can never flip direction. A boundary-free
 * all-lowercase key whose stem is not at the start is ambiguous and fails closed (public if EITHER reading
 * says public). RC-1 adds the whole-token `public`/`publicly` stem (negated by `not`/`non`/`no` tokens or by
 * in-token `non`/`not`/`no`/`un` prefixes) gated on semantic head position, plus `un`/`de`/`dis` as
 * camelCase-split negation tokens.
 */
const AFFIRMATIVE_STEM_RE = /^(?:visib|publish|discover|listed|search|index)/
const PRIVATE_STEM_RE = /^(?:privat|privacy|hidden|unlisted)/
const TRUE_AFFIRMATIVE_STEM_RE = /^(?:visib|publish|discover|listed|search|index|audience|exposure)/
/**
 * RC-1: `public`/`publicly` is a **whole-token** affirmative stem, never a substring stem. `publicationYear`
 * and `publisherName` therefore stay non-visibility keys; `publicId`/`publicKey`/`publicUrl` are metadata
 * compounds and are only a stem when `public` is the semantic head (see `isPublicHeadTokenAt`).
 */
const PUBLIC_STEM_RE = /^public(?:ly)?$/
/** Tokens that may follow a semantic `public` head without demoting it (`publicAccess`, `is_public_flag`). */
const PUBLIC_FOLLOW_TOKENS: ReadonlySet<string> = new Set([
  'flag', 'enabled', 'enable', 'access', 'readable', 'writable', 'visible', 'visibility', 'share', 'shared',
])
const NEGATION_PREFIXES: readonly string[] = Object.freeze(['dis', 'non', 'not', 'no', 'un', 'in', 'de'])
/** RC-1: camelCase-split prefixes (`unPublished`, `deListed`, `disConnected`) negate the following stem token. */
const NEGATION_TOKENS: ReadonlySet<string> = new Set(['not', 'non', 'no', 'un', 'de', 'dis'])
const AUX_TOKENS: ReadonlySet<string> = new Set(['is', 'has', 'are', 'was', 'should', 'can', 'be'])
const AUX_PREFIXES: readonly string[] = Object.freeze(['is', 'has', 'are', 'was', 'should', 'can', 'be'])
const VISIBILITY_STEMS: readonly string[] = Object.freeze([
  'visib', 'publish', 'discover', 'listed', 'search', 'index', 'privat', 'privacy', 'hidden', 'audience', 'exposure',
  'public',
])
type VisibilityPolarity = 'pos' | 'neg' | 'ambig'
interface StemReading { readonly base: 'pos' | 'neg'; readonly negated: boolean }
/** Split a raw key on camelCase and `_`/`-`/`.` boundaries; `signedInVisible` -> `[signed, in, visible]`. */
function splitKeyTokens(raw: string): string[] {
  const out: string[] = []
  for (const part of raw.split(/[^A-Za-z0-9]+/)) {
    if (!part) continue
    const camel = part.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    for (const tok of camel.split(' ')) if (tok) out.push(tok.toLowerCase())
  }
  return out
}
/**
 * RC-1: `public`/`publicly` is the semantic visibility head only when it is the last token or every
 * following token is a visibility/access/flag word. `publicId`, `publicKey`, `publicUrl`, `publicName`,
 * `publicationYear` and the like are identifiers/metadata, never boolean visibility flags.
 */
function isPublicHeadTokenAt(tokens: readonly string[], index: number): boolean {
  if (!PUBLIC_STEM_RE.test(tokens[index] ?? '')) return false
  for (let j = index + 1; j < tokens.length; j += 1) if (!PUBLIC_FOLLOW_TOKENS.has(tokens[j]!)) return false
  return true
}
/** True when the raw key carries a semantic whole-token `public` head (used by the share-intent scan too). */
function keyHasPublicHead(raw: string): boolean {
  const tokens = splitKeyTokens(raw)
  return tokens.some((_, i) => isPublicHeadTokenAt(tokens, i))
}
/** Stem reading for a single token, including a leading negation prefix and an optional leading auxiliary. */
function stemReading(token: string, publicHead: boolean): StemReading | null {
  const direct = baseStemReading(token, publicHead)
  if (direct) return direct
  for (const aux of AUX_PREFIXES) {
    if (token.length > aux.length && token.startsWith(aux)) {
      const rest = baseStemReading(token.slice(aux.length), publicHead)
      if (rest) return rest
    }
  }
  return null
}
function baseStemReading(token: string, publicHead: boolean): StemReading | null {
  for (const prefix of NEGATION_PREFIXES) {
    if (!token.startsWith(prefix)) continue
    const rest = token.slice(prefix.length)
    if (AFFIRMATIVE_STEM_RE.test(rest) || (publicHead && PUBLIC_STEM_RE.test(rest))) return { base: 'pos', negated: true }
    if (PRIVATE_STEM_RE.test(rest)) return { base: 'neg', negated: true }
  }
  if (TRUE_AFFIRMATIVE_STEM_RE.test(token) || (publicHead && PUBLIC_STEM_RE.test(token))) return { base: 'pos', negated: false }
  if (PRIVATE_STEM_RE.test(token)) return { base: 'neg', negated: false }
  return null
}
const flipPolarity = (p: 'pos' | 'neg'): 'pos' | 'neg' => (p === 'pos' ? 'neg' : 'pos')
function visibilityKeyPolarity(raw: string): VisibilityPolarity | null {
  const tokens = splitKeyTokens(raw)
  if (tokens.length === 0) return null
  if (tokens.length === 1) {
    const token = tokens[0]!
    const reading = stemReading(token, true)
    if (reading) return reading.negated ? flipPolarity(reading.base) : reading.base
    // Boundary-free key: an embedded stem is ambiguous (`signedinvisible`), so fail closed.
    return VISIBILITY_STEMS.some(stem => token.indexOf(stem) > 0) ? 'ambig' : null
  }
  const readings = new Set<'pos' | 'neg'>()
  let pendingNegation = false, sawEmbeddedAmbiguity = false
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i]!
    if (NEGATION_TOKENS.has(token)) { pendingNegation = !pendingNegation; continue }
    if (AUX_TOKENS.has(token)) continue
    const reading = stemReading(token, isPublicHeadTokenAt(tokens, i))
    if (!reading) {
      if (VISIBILITY_STEMS.some(stem => token.indexOf(stem) > 0)) sawEmbeddedAmbiguity = true
      continue
    }
    let polarity = reading.negated ? flipPolarity(reading.base) : reading.base
    if (pendingNegation) polarity = flipPolarity(polarity)
    readings.add(polarity)
    pendingNegation = false
  }
  if (sawEmbeddedAmbiguity || readings.size > 1) return 'ambig'
  if (readings.size === 0) return null
  return [...readings][0]!
}
/** Strict boolean spellings only; any other value keeps the fail-closed non-private scalar policy below. */
const BOOLEAN_LIKE_TRUE: ReadonlySet<string> = new Set(['true', 'yes', 'on', '1'])
const BOOLEAN_LIKE_FALSE: ReadonlySet<string> = new Set(['false', 'no', 'off', '0'])
const PRIVATE_VALUE_RE = /^(?:private|priv|self|owner|hidden|unlisted|false|0|no|none|off)$/i

const ID_CHAR_RE = /[A-Za-z0-9_-]/

export const normStr = (raw: string | null | undefined): string => (typeof raw === 'string' ? raw.trim().toLowerCase() : '')
export const isNamedTenant = (t: string): boolean => t.length > 0 && !PUBLIC_TENANTS.has(t)
/** RFC 3986 dot segment (`.`/`..`, %2e-encoded, `/` `\` %2f %5c separated, `;` `?` `#` terminated). */
const DOT_SEGMENT_RE = /(?:^|[/\\]|%2f|%5c)(?:\.|%2e){1,2}(?:[/\\;?#]|%2f|%5c|$)/i
/**
 * Request target whose routed object is ambiguous (k1-fuzz-ambiguous-target): any `#` fragment (not origin-form,
 * RFC 9112 section 3.2.1) or a path dot segment the server normalizes away (RFC 3986 section 5.2.4). Verdict-granting
 * object bindings must fail closed on it.
 */
export const ambiguousTarget = (p: string): boolean => p.includes('#') || DOT_SEGMENT_RE.test(p.split('?')[0] ?? '')
const pathOnly = (raw: string): string => ((raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')
const sameBasePath = (a: string, b: string): boolean => pathOnly(a) === pathOnly(b)
const isShareSegment = (s: string): boolean => SHARE_GRANT_SEG_A_RE.test(s) || SHARE_GRANT_SEG_B_RE.test(s) || SHARE_GRANT_SEG_C_RE.test(s)

/** Boundary-checked `needle` search (`[A-Za-z0-9_-]` are the token chars); never builds a dynamic RegExp. */
export function boundedContains(hay: string, needle: string): boolean {
  let from = 0
  for (;;) {
    const i = hay.indexOf(needle, from)
    if (i < 0) return false
    if (!ID_CHAR_RE.test(hay[i - 1] ?? ' ') && !ID_CHAR_RE.test(hay[i + needle.length] ?? ' ')) return true
    from = i + 1
  }
}
export const isAnonExchange = (ex: Pick<OracleExchangeLike, 'actorPersona' | 'actorTenant' | 'actorRole'>): boolean => {
  const p = normStr(ex.actorPersona), t = normStr(ex.actorTenant)
  return !p || PUBLIC_TENANTS.has(p) || !t || PUBLIC_TENANTS.has(t) || normStr(ex.actorRole) === 'anon'
}

export const safeSerialize = (val: unknown): string => {
  if (typeof val === 'string') return val
  if (val === null || val === undefined) return ''
  try { return JSON.stringify(val) } catch { return '' }
}
export const canonicalBodyText = (val: unknown): string => {
  if (typeof val !== 'string') return safeSerialize(val)
  try { return safeSerialize(JSON.parse(val)) } catch { return val }
}
export function stableJson(val: unknown, depth = 0): string {
  if (depth > 8 || val === null || val === undefined || typeof val !== 'object') return JSON.stringify(val) ?? 'undefined'
  if (Array.isArray(val)) return `[${val.map(v => stableJson(v, depth + 1)).join(',')}]`
  const rec = val as Record<string, unknown>
  return `{${Object.keys(rec).sort().map(k => `${JSON.stringify(k)}:${stableJson(rec[k], depth + 1)}`).join(',')}}`
}

function mergePathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  const entries = query ? Object.entries(query) : []
  if (entries.length === 0) return path
  const qIdx = path.indexOf('?')
  const base = qIdx >= 0 ? path.slice(0, qIdx) : path
  const params = new URLSearchParams(qIdx >= 0 ? path.slice(qIdx + 1) : '')
  for (const [k, v] of entries) params.set(k, v)
  const qs = params.toString()
  return qs ? `${base}?${qs}` : base
}

/** Canonical FactGraph key for an oracle exchange: disambiguates identical `exchangeId`s at distinct `seq`s. */
export const oracleFactId = (ex: Pick<OracleExchangeLike, 'exchangeId' | 'seq'>): string =>
  typeof ex.seq === 'number' && Number.isFinite(ex.seq) ? `${ex.exchangeId}#${ex.seq}` : ex.exchangeId

function normHeaders(h?: Readonly<Record<string, string>>): Record<string, string> | null {
  if (!h) return null
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(h)) out[k.trim().toLowerCase()] = v
  return out
}
const optMark = (v: unknown): unknown => (v === undefined ? '__undef__' : v)

/** Build a seq-sorted `EvidenceFactGraph` from oracle exchanges; byte-identical repeats dedup, conflicts stay fail-closed. */
export function buildOracleFactGraph(
  exchanges: readonly OracleExchangeLike[], mintedCanaries?: readonly MintedCanaryInput[],
): EvidenceFactGraph {
  const seen = new Map<string, string>()
  const kept: OracleExchangeLike[] = []
  for (const ex of exchanges) {
    const id = oracleFactId(ex)
    const fp = stableJson([
      ex.origin, ex.method, ex.path, ex.query ?? null, normHeaders(ex.requestHeaders), ex.status,
      normHeaders(ex.responseHeaders), ex.actorPersona, ex.actorTenant, ex.actorRole ?? null,
      ex.isShareOrGrantMutation === true, optMark(ex.requestBody), optMark(ex.responseBody), optMark(ex.responseJson),
    ])
    const prev = seen.get(id)
    if (prev !== undefined && prev === fp) continue
    if (prev === undefined) seen.set(id, fp)
    kept.push(ex)
  }
  const sorted = kept.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  const raw: RawFactExchangeInput[] = sorted.map((ex, idx) => {
    const anon = isAnonExchange(ex)
    const reqIsObj = ex.requestBody !== undefined && ex.requestBody !== null && typeof ex.requestBody !== 'string'
    const reqBodyStr = typeof ex.requestBody === 'string' ? ex.requestBody : reqIsObj ? canonicalBodyText(ex.requestBody) : null
    return {
      exchangeId: oracleFactId(ex), seq: typeof ex.seq === 'number' && Number.isFinite(ex.seq) ? ex.seq : idx,
      origin: ex.origin, method: ex.method, pathAndQuery: mergePathAndQuery(ex.path, ex.query),
      actorPersona: anon ? null : ex.actorPersona, tenant: anon ? null : ex.actorTenant, role: ex.actorRole ?? null,
      cleanSession: true, status: ex.status, requestHeaders: ex.requestHeaders ?? null,
      requestBody: reqBodyStr, ...(reqIsObj ? { requestJson: ex.requestBody } : {}),
      responseHeaders: ex.responseHeaders ?? null, responseBody: typeof ex.responseBody === 'string' ? ex.responseBody : null,
      ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    }
  })
  return buildEvidenceFactGraph({ exchanges: raw, ...(mintedCanaries?.length ? { mintedCanaries } : {}) })
}

/** True when a `FactExchange` was denied or not found across HTTP or structured protocol envelopes. */
export const isDeniedOrNotFoundFact = (fact: FactExchange): boolean =>
  isHttpDeniedOrNotFound(fact.status) || isAuthDenied(fact) || isNotFoundOutcome(fact)
  || fact.semanticOutcome === 'denied' || fact.semanticOutcome === 'not_found'

/** Literal containment check for positive marker/canary submission assertions on a `FactExchange`. */
export function requestContainsLiteral(fact: FactExchange, token: string): boolean {
  if (fact.pathAndQuery.includes(token) || (fact.requestBody !== null && fact.requestBody.includes(token))) return true
  if (fact.requestJson !== undefined && safeSerialize(fact.requestJson).includes(token)) return true
  return Object.entries(fact.requestHeaders).some(([k, v]) => k.includes(token) || v.includes(token))
}

function queryKey(pathAndQuery: string): string {
  const out: Record<string, string> = {}, raw = pathAndQuery.split('#')[0] ?? '', i = raw.indexOf('?')
  if (i >= 0) for (const [k, v] of new URLSearchParams(raw.slice(i + 1))) out[k] = v
  return stableJson(out)
}
/** Same operation AND same concrete object (path/query, plus body for multiplexed transports). */
export function sameConcreteTarget(a: FactExchange, b: FactExchange): boolean {
  if (a.operationKey !== b.operationKey || !sameBasePath(a.pathAndQuery, b.pathAndQuery) || queryKey(a.pathAndQuery) !== queryKey(b.pathAndQuery)) {
    return false
  }
  return a.transport === 'rest' || safeSerialize(a.requestJson ?? a.requestBody ?? null) === safeSerialize(b.requestJson ?? b.requestBody ?? null)
}

export function objectHasShareKey(node: unknown, depth = 0): boolean {
  if (depth > 5 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => objectHasShareKey(item, depth + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const norm = k.toLowerCase().replace(/[_-]/g, '')
    if (SHARE_GRANT_KEYS.has(norm) && v !== false && v !== null && v !== 'private' && v !== '') return true
    if (visibilityValueIsPublic(k, v) === true) return true
    if (v && typeof v === 'object' && objectHasShareKey(v, depth + 1)) return true
  }
  return false
}
/** True when a privacy/visibility-family value is anything other than an explicitly private setting. */
function valueIsNonPrivate(v: unknown): boolean {
  if (typeof v === 'boolean') return v === false
  if (typeof v === 'number') return v !== 0
  if (typeof v === 'string') { const s = v.trim(); return s.length > 0 && !PRIVATE_VALUE_RE.test(s) }
  if (Array.isArray(v)) return v.length > 0
  if (v && typeof v === 'object') return Object.keys(v as Record<string, unknown>).length > 0
  return false
}
/**
 * R3-05 F1: public polarity of a visibility-family value, or `null` when the key is not visibility-family.
 * False-means-public keys invert the polarity (`false` is public) but ONLY for genuine boolean spellings
 * (booleans, `0`/`1`, `true/yes/on`/`false/no/off`) — every other value (e.g. `privacy: "authenticated"`,
 * `privacy: { view: "authenticated" }`) goes through the fail-closed `valueIsNonPrivate` policy, so a
 * non-private scalar never escapes as a false negative. On false-means-public keys `"none"` (e.g.
 * `privacy: "none"`) is "no privacy" and reads public before the scalar policy (R5 N-b). A boundary-free
 * ambiguous key reads public if EITHER polarity does (fail-closed).
 */
const posReading = (v: unknown): boolean => (typeof v === 'boolean' ? v === true : valueIsNonPrivate(v))
const negReading = (v: unknown): boolean => {
  if (typeof v === 'boolean') return v === false
  if (typeof v === 'number' && (v === 0 || v === 1)) return v === 0
  if (typeof v === 'string') {
    const s = v.trim().toLowerCase()
    if (s === 'none') return true
    if (BOOLEAN_LIKE_FALSE.has(s)) return true
    if (BOOLEAN_LIKE_TRUE.has(s)) return false
  }
  return valueIsNonPrivate(v)
}
function visibilityValueIsPublic(rawKey: string, v: unknown): boolean | null {
  switch (visibilityKeyPolarity(rawKey)) {
    case 'pos': return posReading(v)
    case 'neg': return negReading(v)
    case 'ambig': return posReading(v) || negReading(v)
    default: return null
  }
}
/** Public/share intent visible in a request or the anchor response (e.g. a record created public). */
export function objectHasPublicShareIntent(node: unknown, depth = 0): boolean {
  if (depth > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => objectHasPublicShareIntent(item, depth + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const norm = k.toLowerCase().replace(/[_-]/g, ''), publicHead = keyHasPublicHead(k)
    const sharey = SHARE_GRANT_KEYS.has(norm) || SHAREY_KEY_RE.test(norm) || publicHead
    // R3-05 B10/F1: negated-private (`is_private:false`), visibility-family (`visibility_level`) and
    // affirmative-public (`visible|listed|discover|publish|public`) keys escape the allow-list, so their public
    // polarity — whichever direction it runs — is share intent.
    if (visibilityValueIsPublic(k, v) === true) return true
    if (sharey) {
      const publicish = typeof v === 'string'
        && (PUBLIC_VALUE_RE.test(v.trim().toLowerCase()) || (v.trim().length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)))
      if (v === true || publicish) return true
      if (Array.isArray(v) && v.length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)) return true
      if (v && typeof v === 'object' && Object.keys(v).length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)) return true
    }
    if (v && typeof v === 'object' && objectHasPublicShareIntent(v, depth + 1)) return true
  }
  return false
}
/** Native `FactExchange` share/grant/visibility check combining `detectShareOrGrantSignals` + RC-1 token polarity. */
export function isShareOrGrantFact(fact: FactExchange, explicitFlag = false, includeResponse = false): boolean {
  const pathPart = fact.pathAndQuery.split('?', 1)[0] ?? ''
  if (explicitFlag || isShareSegment(pathPart) || isShareSegment(fact.opId)) return true
  if (detectShareOrGrantSignals(fact, includeResponse).some(s => s !== 'path_share_grant')) return true
  if (objectHasShareKey(fact.requestJson) || objectHasPublicShareIntent(fact.requestJson)) return true
  return includeResponse && (objectHasShareKey(fact.responseJson) || objectHasPublicShareIntent(fact.responseJson))
}

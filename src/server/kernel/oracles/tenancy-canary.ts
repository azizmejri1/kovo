/**
 * V10-P2 Cross-Tenant Canary-Taint Confirmation Oracle (`tenancy-canary`). Pure, synchronous, fail-closed
 * kernel module (zero I/O/wall clock/mutable state). Proves cross-tenant read/write/delete across any
 * `ProtocolEnvelopeCodec` transport with host-minted 128-bit canaries. Every invariant binds to the probed
 * object: anchor public/share intent, same-object anonymous control, host-complete canary provenance (R3-05 B1-B5).
 */
import {
  decodeProtocolRequest, decodeProtocolResponse, protocolOperationsOverlapForPublicVeto,
  type DecodedRequest, type DecodedResponse, type ProtocolRequestInput, type ProtocolResponseInput, type ProtocolTransport,
} from '../../protocol/operation-ir.ts'

const TENANCY_CANARY_PREFIX = 'kovo_tc_', LEGACY_CANARY_PREFIX = 'kovo_canary_', CANARY_WINDOW = 12
export type TenancyCanaryMode = 'read' | 'write' | 'delete'

export interface HostCanaryMintRecord {
  readonly canary: string; readonly ownerPersona: string; readonly ownerTenant: string
  readonly purpose: 'victim_seed' | 'attacker_mutation'
  readonly mintedInExchangeId?: string; readonly mintedSeq?: number
}
export interface TenancyCanaryExchange {
  readonly exchangeId: string; readonly seq?: number
  readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string; readonly responseJson?: unknown
  readonly actorPersona: string | null; readonly actorTenant: string | null
  readonly actorRole?: string | null; readonly isShareOrGrantMutation?: boolean
}
export interface TenancyCanaryInput {
  readonly mode: TenancyCanaryMode
  readonly victimCanary: string; readonly mutationCanary?: string
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  readonly victimSetupExchange?: TenancyCanaryExchange
  readonly beforeReadExchange?: TenancyCanaryExchange
  readonly probeExchange: TenancyCanaryExchange
  readonly afterReadExchange?: TenancyCanaryExchange
  readonly controlExchanges?: readonly TenancyCanaryExchange[]
  readonly anonExchanges?: readonly TenancyCanaryExchange[]
  /** Host-complete exchange transcript; required (fail-closed) so second-order reflection is visible. */
  readonly transcript?: readonly TenancyCanaryExchange[]
}
export interface TenancyCanaryEvidence {
  readonly victimTenant: string | null; readonly attackerTenant: string | null
  readonly victimCanaryVerified: boolean; readonly mutationCanaryVerified: boolean
  readonly antiReflectionPassed: boolean; readonly publicVetoPassed: boolean
  readonly controlExchangeId: string | null; readonly interveningShareFree: boolean
}
export interface TenancyCanaryVerdict {
  readonly confirmed: boolean; readonly oracleId: 'tenancy_canary'
  readonly mode: TenancyCanaryMode | 'unknown'; readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null; readonly rejectedBy: string | null; readonly reason: string
  readonly evidence: TenancyCanaryEvidence
}
const PUBLIC_TENANTS: ReadonlySet<string> = new Set([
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
/** Object identity keys for the innermost canary-bearing object (`userid` is NOT an object id — R3-05 B11). */
const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
const VALID_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/
const ID_CHAR_RE = /[A-Za-z0-9_-]/
const CANARY_PREFIXES: readonly string[] = Object.freeze([TENANCY_CANARY_PREFIX, LEGACY_CANARY_PREFIX])
const normStr = (raw: string | null | undefined): string => (typeof raw === 'string' ? raw.trim().toLowerCase() : '')
const isNamedTenant = (t: string): boolean => t.length > 0 && !PUBLIC_TENANTS.has(t)
const pathOnly = (raw: string): string => ((raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')
const sameBasePath = (a: string, b: string): boolean => pathOnly(a) === pathOnly(b)
const isShareSegment = (s: string): boolean => SHARE_GRANT_SEG_A_RE.test(s) || SHARE_GRANT_SEG_B_RE.test(s) || SHARE_GRANT_SEG_C_RE.test(s)

/** Boundary-checked `needle` search (`[A-Za-z0-9_-]` are the token chars); never builds a dynamic RegExp. */
function boundedContains(hay: string, needle: string): boolean {
  let from = 0
  for (;;) {
    const i = hay.indexOf(needle, from)
    if (i < 0) return false
    if (!ID_CHAR_RE.test(hay[i - 1] ?? ' ') && !ID_CHAR_RE.test(hay[i + needle.length] ?? ' ')) return true
    from = i + 1
  }
}
const containsToken = (hay: string, token: string): boolean => boundedContains(hay.toLowerCase(), token.toLowerCase())
const isAnonExchange = (ex: TenancyCanaryExchange): boolean => {
  const p = normStr(ex.actorPersona), t = normStr(ex.actorTenant)
  return !p || PUBLIC_TENANTS.has(p) || !t || PUBLIC_TENANTS.has(t) || normStr(ex.actorRole) === 'anon'
}

/** Validate >= 128-bit non-degenerate canary entropy (`kovo_tc_<32+ hex>` or `<22+ base64url>`). */
function isHighEntropyTenancyCanary(token: unknown): token is string {
  if (typeof token !== 'string' || !VALID_CANARY_RE.test(token)) return false
  const prefix = CANARY_PREFIXES.find(p => token.startsWith(p))
  if (!prefix) return false
  const body = token.slice(prefix.length)
  if (body.length < (HEX_ONLY_RE.test(body) ? 32 : 22)) return false
  const counts = new Map<string, number>()
  for (const ch of body) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  if (counts.size < 8) return false
  for (const c of counts.values()) if (c > Math.floor(body.length * 0.45)) return false
  if ([1, 2, 3, 4].some(p => [...body].every((c, i) => i < p || c === body[i % p]))) return false
  return true
}

const toProtoReq = (ex: TenancyCanaryExchange): ProtocolRequestInput => ({ origin: ex.origin, method: ex.method, path: ex.path,
  ...(ex.query ? { query: ex.query } : {}), ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
  ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}) })
const toProtoRes = (ex: TenancyCanaryExchange): ProtocolResponseInput => ({ status: ex.status,
  ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}), ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}),
  ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}) })
const safeSerialize = (val: unknown): string => {
  if (typeof val === 'string') return val
  if (val === null || val === undefined) return ''
  try { return JSON.stringify(val) } catch { return '' }
}
const canonicalBodyText = (val: unknown): string => {
  if (typeof val !== 'string') return safeSerialize(val)
  try { return safeSerialize(JSON.parse(val)) } catch { return val }
}
function stableJson(val: unknown, depth = 0): string {
  if (depth > 8 || val === null || val === undefined || typeof val !== 'object') return JSON.stringify(val) ?? 'undefined'
  if (Array.isArray(val)) return `[${val.map(v => stableJson(v, depth + 1)).join(',')}]`
  const rec = val as Record<string, unknown>
  return `{${Object.keys(rec).sort().map(k => `${JSON.stringify(k)}:${stableJson(rec[k], depth + 1)}`).join(',')}}`
}
function queryKey(ex: TenancyCanaryExchange): string {
  const out: Record<string, string> = {}, raw = ex.path.split('#')[0] ?? '', i = raw.indexOf('?')
  if (i >= 0) for (const [k, v] of new URLSearchParams(raw.slice(i + 1))) out[k] = v
  for (const [k, v] of Object.entries(ex.query ?? {})) out[k] = v
  return stableJson(out)
}
/** Same operation AND same concrete object (path/query, plus body for multiplexed transports). */
function sameConcreteTarget(a: TenancyCanaryExchange, aReq: DecodedRequest, b: TenancyCanaryExchange, bReq: DecodedRequest): boolean {
  if (aReq.operationKey !== bReq.operationKey || !sameBasePath(a.path, b.path) || queryKey(a) !== queryKey(b)) return false
  return aReq.transport === 'rest' || safeSerialize(a.requestBody ?? null) === safeSerialize(b.requestBody ?? null)
}
function stripErrorSubtrees(node: unknown, depth = 0): unknown {
  if (depth > 8 || !node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => stripErrorSubtrees(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) if (k !== 'errors' && k !== 'error') out[k] = stripErrorSubtrees(v, depth + 1)
  return out
}
function decodeEscapes(raw: string): string {
  return raw
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d: string) => String.fromCharCode(Number(d)))
    .replace(/&(amp|lt|gt|quot|apos);/g, (_, n: string) => ({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" } as Record<string, string>)[n] ?? '')
}
function decodedVariants(raw: string): readonly string[] {
  const out = new Set<string>(); let cur = raw
  for (let i = 0; i < 3; i += 1) {
    out.add(cur); out.add(decodeEscapes(cur))
    try { const next = decodeURIComponent(cur); if (next === cur) break; cur = next } catch { break }
  }
  return [...out]
}
/** Base64 fragments of the canary at all three byte alignments (R3-05 B3). */
function base64Fragments(canary: string): readonly string[] {
  const out: string[] = []
  for (const shift of [0, 1, 2]) {
    const enc = Buffer.from('A'.repeat(shift) + canary, 'utf8').toString('base64').replace(/=+$/, '')
    const frag = enc.slice(Math.ceil((shift * 8) / 6))
    out.push(frag, frag.replace(/\+/g, '-').replace(/\//g, '_'))
  }
  return out
}
function requestContainsCanary(ex: TenancyCanaryExchange, canary: string): boolean {
  const prefix = CANARY_PREFIXES.find(p => canary.startsWith(p)) ?? '', bodyToken = canary.slice(prefix.length)
  const windows: string[] = []
  for (let i = 0; i + CANARY_WINDOW <= bodyToken.length; i += 1) windows.push(bodyToken.slice(i, i + CANARY_WINDOW))
  const fragments = base64Fragments(canary).filter(f => f.length >= 16)
  const parts = [ex.path, ...Object.entries(ex.query ?? {}).flat(), ...Object.entries(ex.requestHeaders ?? {}).flat(), canonicalBodyText(ex.requestBody)]
  const matches = (hay: string): boolean => hay.includes(canary) || fragments.some(f => hay.includes(f)) || windows.some(w => hay.includes(w))
  for (const part of parts) for (const v of decodedVariants(part)) if (matches(v) || matches(v.toLowerCase())) return true
  // N1: also join with no separator so a 12-char window can span two adjacent request parts.
  return decodedVariants(parts.join('\u0000')).some(matches) || decodedVariants(parts.join('')).some(matches)
}
const rawResponseContainsCanary = (ex: TenancyCanaryExchange, canary: string): boolean =>
  (typeof ex.responseBody === 'string' && ex.responseBody.includes(canary))
  || (ex.responseJson !== undefined && safeSerialize(ex.responseJson).includes(canary))
function dataPayloadContainsCanary(ex: TenancyCanaryExchange, decoded: DecodedResponse, canary: string): boolean {
  if (decoded.dataPayload !== undefined) return safeSerialize(stripErrorSubtrees(decoded.dataPayload)).includes(canary)
  if (ex.responseJson !== undefined) return safeSerialize(stripErrorSubtrees(ex.responseJson)).includes(canary)
  return rawResponseContainsCanary(ex, canary)
}
function objectHasShareKey(node: unknown, depth = 0): boolean {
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
function objectHasPublicShareIntent(node: unknown, depth = 0): boolean {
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
      const publicish = typeof v === 'string' && (PUBLIC_VALUE_RE.test(v.trim().toLowerCase()) || (v.trim().length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)))
      if (v === true || publicish) return true
      if (Array.isArray(v) && v.length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)) return true
      if (v && typeof v === 'object' && Object.keys(v).length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)) return true
    }
    if (v && typeof v === 'object' && objectHasPublicShareIntent(v, depth + 1)) return true
  }
  return false
}
function isShareOrGrantExchange(ex: TenancyCanaryExchange, decodedReq: DecodedRequest): boolean {
  if (ex.isShareOrGrantMutation === true || isShareSegment(ex.path) || isShareSegment(decodedReq.opId)) return true
  if (ex.requestBody === undefined) return false
  const parsed = typeof ex.requestBody === 'string'
    ? (() => { try { return JSON.parse(ex.requestBody) as unknown } catch { return undefined } })()
    : ex.requestBody
  // Visibility-family mutations (e.g. `PATCH /<id>/privacy`) are share/grant mutations too (R3-05 B10c).
  return objectHasShareKey(parsed) || objectHasPublicShareIntent(parsed)
}

const seqOrderValid = (a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean =>
  typeof a.seq !== 'number' || typeof b.seq !== 'number' || a.seq < b.seq
const isBetweenSeq = (cand: TenancyCanaryExchange, start: TenancyCanaryExchange, end: TenancyCanaryExchange): boolean =>
  typeof cand.seq !== 'number' || !((typeof start.seq === 'number' && cand.seq <= start.seq) || (typeof end.seq === 'number' && cand.seq >= end.seq))
/** True when the subtree carries the canary in a scalar (string/number) position. */
function subtreeContainsCanary(node: unknown, canary: string, depth = 0): boolean {
  if (depth > 8 || node === null || node === undefined) return false
  if (typeof node === 'string') return node.includes(canary)
  if (typeof node === 'number') return String(node).includes(canary)
  if (typeof node !== 'object') return false
  return Object.values(node as Record<string, unknown>).some(v => subtreeContainsCanary(v, canary, depth + 1))
}
/**
 * R3-05 B11: take the object id from the *innermost object that contains the victim canary*. A collection/feed
 * that merely lists an attacker-owned sibling (whose id is also present) must never widen the probe binding.
 */
function innermostCanaryObjectId(node: unknown, canary: string, depth = 0): string | null {
  if (depth > 8 || !node || typeof node !== 'object') return null
  // R3-05 F2: an object only owns an identity when the victim canary sits inside its own subtree, so the first
  // attacker-owned sibling in a collection can never win the id. The guard shares this call's depth budget (not a
  // fresh one) so the parent check and the recursion below agree on which levels are reachable.
  if (!subtreeContainsCanary(node, canary, depth)) return null
  if (Array.isArray(node)) {
    for (const item of node) { const hit = innermostCanaryObjectId(item, canary, depth + 1); if (hit) return hit }
    return null
  }
  const rec = node as Record<string, unknown>
  // Descend first: the deepest object holding the canary owns the identity.
  for (const v of Object.values(rec)) {
    if (v && typeof v === 'object' && subtreeContainsCanary(v, canary, depth + 1)) {
      const hit = innermostCanaryObjectId(v, canary, depth + 1)
      if (hit) return hit
    }
  }
  for (const [k, v] of Object.entries(rec)) {
    if (ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, '')) && (typeof v === 'string' || typeof v === 'number')) {
      const s = String(v).trim()
      if (s.length > 0 && s.length <= 128 && !PUBLIC_TENANTS.has(s.toLowerCase())) return s
    }
  }
  return null
}
function valueMatchesId(node: unknown, id: string, depth = 0): boolean {
  if (depth > 6) return false
  if (typeof node === 'string' || typeof node === 'number') return String(node) === id || boundedContains(String(node), id)
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => valueMatchesId(item, id, depth + 1))
  return Object.values(node as Record<string, unknown>).some(v => valueMatchesId(v, id, depth + 1))
}
/** Exact object binding: the probe path/args must name the one id that held the victim canary. */
function targetsExactObject(ex: TenancyCanaryExchange, id: string): boolean {
  const segments = (ex.path.split('?')[0] ?? '').split('/').filter(Boolean)
  if (segments.includes(id)) return true
  return valueMatchesId({ query: ex.query ?? {}, body: ex.requestBody ?? null }, id)
}
/** True when the object with `id` (anywhere in the payload) has `canary` inside its own subtree (B11 write binding). */
function objectBoundCanary(node: unknown, id: string, canary: string, depth = 0): boolean {
  if (depth > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => objectBoundCanary(item, id, canary, depth + 1))
  const rec = node as Record<string, unknown>
  const hasId = Object.entries(rec).some(([k, v]) => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
    && (typeof v === 'string' || typeof v === 'number') && String(v).trim() === id)
  if (hasId) return subtreeContainsCanary(rec, canary, depth)
  return Object.values(rec).some(v => v && typeof v === 'object' && objectBoundCanary(v, id, canary, depth + 1))
}

const emptyEvidence = (p: Partial<TenancyCanaryEvidence> = {}): TenancyCanaryEvidence => ({
  victimTenant: p.victimTenant ?? null, attackerTenant: p.attackerTenant ?? null, victimCanaryVerified: p.victimCanaryVerified ?? false,
  mutationCanaryVerified: p.mutationCanaryVerified ?? false, antiReflectionPassed: p.antiReflectionPassed ?? false,
  publicVetoPassed: p.publicVetoPassed ?? false, controlExchangeId: p.controlExchangeId ?? null, interveningShareFree: p.interveningShareFree ?? false,
})
function hasPublicVeto(mode: TenancyCanaryMode, allAnon: readonly TenancyCanaryExchange[], victimCanary: string,
  probeReqIn: ProtocolRequestInput, probeResIn: ProtocolResponseInput,
): string | null {
  const seen = new Set<string>()
  for (const anon of allAnon) {
    if (seen.has(anon.exchangeId)) continue
    seen.add(anon.exchangeId)
    const anonReqIn = toProtoReq(anon), anonResIn = toProtoRes(anon), anonRes = decodeProtocolResponse(decodeProtocolRequest(anonReqIn), anonResIn)
    if (mode === 'read' && anon.status >= 200 && anon.status < 300 && rawResponseContainsCanary(anon, victimCanary)) {
      return `anonymous 2xx ${anon.exchangeId} leaked victimCanary`
    }
    if (protocolOperationsOverlapForPublicVeto(anonReqIn, anonResIn, probeReqIn, probeResIn)
      && anonRes.outcome === 'ok' && (mode !== 'read' || anonRes.hasSubstantiveData)) {
      return `anonymous ${anon.exchangeId} succeeded on overlapping op`
    }
  }
  return null
}
function findSameObjectAnonControl(
  allAnon: readonly TenancyCanaryExchange[], probe: TenancyCanaryExchange, anchor: TenancyCanaryExchange,
  probeReq: DecodedRequest, victimCanary: string, mode: TenancyCanaryMode,
): string | null {
  for (const anon of allAnon) {
    if (anon.exchangeId === probe.exchangeId || !isAnonExchange(anon)) continue
    // R3-05 B9/N5: the anonymous retry must describe the object at probe time. Read/write require it strictly
    // after the probe; delete mode destroys the object at probe time, so there it must precede the probe
    // (`anchor < control < probe`) or a trivial post-delete 404 would prove nothing.
    if (typeof anon.seq !== 'number' || typeof anchor.seq !== 'number' || typeof probe.seq !== 'number') continue
    const ordered = mode === 'delete'
      ? anchor.seq < anon.seq && anon.seq < probe.seq
      : anchor.seq < anon.seq && probe.seq < anon.seq
    if (!ordered) continue
    const anonReq = decodeProtocolRequest(toProtoReq(anon))
    if (!sameConcreteTarget(anon, anonReq, probe, probeReq)) continue
    const anonRes = decodeProtocolResponse(anonReq, toProtoRes(anon))
    if ((anonRes.outcome !== 'denied' && anonRes.outcome !== 'not_found') || (mode === 'read' && rawResponseContainsCanary(anon, victimCanary))) continue
    return anon.exchangeId
  }
  return null
}
function findDeniedControl(pool: readonly TenancyCanaryExchange[], probe: TenancyCanaryExchange, anchor: TenancyCanaryExchange, probeReq: DecodedRequest,
  victimTenant: string, attackerTenant: string, victimCanary: string, mode: TenancyCanaryMode,
): string | null {
  for (const ctrl of pool) {
    if (ctrl.exchangeId === probe.exchangeId || ctrl.exchangeId === anchor.exchangeId) continue
    // R3-05 B9/N5: a denial that predates the anchor (e.g. a pre-creation 404) does not describe the probed
    // state. Delete mode additionally requires the denial to precede the probe, which removes the object.
    if (typeof ctrl.seq !== 'number' || typeof anchor.seq !== 'number' || !(anchor.seq < ctrl.seq)) continue
    if (mode === 'delete' && (typeof probe.seq !== 'number' || !(ctrl.seq < probe.seq))) continue
    const ctrlTenant = normStr(ctrl.actorTenant)
    const eligible = isAnonExchange(ctrl) || (isNamedTenant(ctrlTenant) && ctrlTenant !== victimTenant && ctrlTenant !== attackerTenant)
    if (!eligible) continue
    const ctrlReq = decodeProtocolRequest(toProtoReq(ctrl))
    if (ctrlReq.operationKey !== probeReq.operationKey || !sameConcreteTarget(ctrl, ctrlReq, probe, probeReq)) continue
    const ctrlRes = decodeProtocolResponse(ctrlReq, toProtoRes(ctrl))
    if ((ctrlRes.outcome !== 'denied' && ctrlRes.outcome !== 'not_found') || (mode === 'read' && rawResponseContainsCanary(ctrl, victimCanary))) continue
    return ctrl.exchangeId
  }
  return null
}

/**
 * Evaluate a cross-tenant read, write, or delete proof using host-minted 128-bit canaries.
 * Pure, synchronous, and fail-closed on every missing or violated invariant.
 */
export function evaluateTenancyCanary(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const reject = (mode: TenancyCanaryMode | 'unknown', rejectedBy: string, reason: string,
    transport: ProtocolTransport | 'unknown' = 'unknown', operationKey: string | null = null, ev?: Partial<TenancyCanaryEvidence>,
  ): TenancyCanaryVerdict => ({ confirmed: false, oracleId: 'tenancy_canary', mode, transport, operationKey, rejectedBy, reason, evidence: emptyEvidence(ev) })

  if (!input || typeof input !== 'object') return reject('unknown', 'invalid_input', 'tenancy_canary requires a structured input object')
  const mode = input.mode
  if (mode !== 'read' && mode !== 'write' && mode !== 'delete') return reject('unknown', 'invalid_mode', `unsupported mode "${String(mode)}"`)
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger)) {
    return reject(mode, 'missing_required_evidence', 'probeExchange and hostMintLedger are required')
  }
  const probe = input.probeExchange, probeReqIn = toProtoReq(probe), probeResIn = toProtoRes(probe)
  const probeReq = decodeProtocolRequest(probeReqIn), probeRes = decodeProtocolResponse(probeReq, probeResIn)
  const fail = (code: string, msg: string, ev?: Partial<TenancyCanaryEvidence>): TenancyCanaryVerdict =>
    reject(mode, code, msg, probeReq.transport, probeReq.operationKey, ev)

  if (!isHighEntropyTenancyCanary(input.victimCanary)) {
    return fail('canary_entropy_insufficient', 'victimCanary must be a host-minted >=128-bit high-entropy token')
  }
  const victimMint = input.hostMintLedger.find(m => m.canary === input.victimCanary && m.purpose === 'victim_seed')
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victimCanary is absent from hostMintLedger (victim_seed)')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim_seed mint must name its anchor exchange')
  const victimTenant = normStr(victimMint.ownerTenant), attackerTenant = normStr(probe.actorTenant), attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant) || !isNamedTenant(attackerTenant) || isAnonExchange(probe)) {
    return fail('invalid_tenant_attribution', 'both victim and attacker require host-attested non-public tenants', {
      victimTenant: victimTenant || null, attackerTenant: attackerTenant || null,
    })
  }
  if (victimTenant === attackerTenant) {
    return fail('same_tenant_not_cross_tenant', `attacker tenant "${attackerTenant}" equals victim tenant`, { victimTenant, attackerTenant })
  }
  let mutationCanaryVerified = false
  if (mode === 'write') {
    const wEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
    if (!isHighEntropyTenancyCanary(input.mutationCanary)) return fail('mutation_canary_missing_or_weak', 'write requires >=128-bit mutationCanary', wEv)
    if (input.mutationCanary === input.victimCanary) return fail('mutation_canary_not_distinct', 'mutationCanary must differ from victimCanary', wEv)
    const mutMint = input.hostMintLedger.find(
      m => m.canary === input.mutationCanary && m.purpose === 'attacker_mutation' && normStr(m.ownerTenant) === attackerTenant,
    )
    if (!mutMint) return fail('unminted_mutation_canary', 'mutationCanary is absent from hostMintLedger for attacker tenant', wEv)
    mutationCanaryVerified = true
  }
  const ev: Partial<TenancyCanaryEvidence> = { victimTenant, attackerTenant, victimCanaryVerified: true, mutationCanaryVerified }
  const anchor = mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (!anchor) return fail(mode === 'read' ? 'missing_victim_setup_exchange' : 'missing_victim_before_readback', 'victim anchor required', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant) return fail('victim_anchor_tenant_mismatch', 'anchor must belong to victim', ev)
  if (normStr(anchor.actorPersona) === attackerPersona) return fail('same_persona_victim_and_attacker', 'probe actor cannot match victim anchor', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona)) {
    return fail('victim_anchor_persona_mismatch', 'victim_seed ownerPersona does not match the anchor persona', ev)
  }
  if (victimMint.mintedInExchangeId !== anchor.exchangeId && (mode === 'read' || victimMint.mintedInExchangeId === probe.exchangeId)) {
    return fail('victim_setup_exchange_id_mismatch', 'victim seed is not bound to the anchor exchange', ev)
  }
  const pending = [anchor, probe, ...(input.beforeReadExchange ? [input.beforeReadExchange] : []),
    ...(input.afterReadExchange ? [input.afterReadExchange] : []), ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []), ...(input.transcript ?? [])]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq))) {
    return fail('missing_exchange_sequence', 'every exchange requires a host-assigned numeric seq', ev)
  }
  if (!Array.isArray(input.transcript)) return fail('missing_host_transcript', 'host-complete transcript is required', ev)
  if (mode !== 'read') {
    // N4: the mint exchange skipped by the provenance scan must exist and belong to the victim tenant.
    const mintedIn = victimMint.mintedInExchangeId
    const known = [anchor, probe, ...(input.beforeReadExchange ? [input.beforeReadExchange] : []),
      ...(input.afterReadExchange ? [input.afterReadExchange] : []), ...input.transcript]
    const mintedEx = known.find(ex => ex.exchangeId === mintedIn)
    if (!mintedEx) return fail('victim_mint_exchange_missing', 'victim seed mint must name an exchange in the host transcript', ev)
    if (isAnonExchange(mintedEx) || normStr(mintedEx.actorTenant) !== victimTenant) {
      return fail('victim_mint_actor_mismatch', 'victim seed mint exchange actor must belong to the victim tenant', ev)
    }
    if (mintedEx.exchangeId !== anchor.exchangeId && !input.transcript.some(ex => ex.exchangeId === mintedEx.exchangeId)) {
      return fail('victim_mint_unbound', 'victim seed mint exchange must appear in the host transcript', ev)
    }
  }

  const anchorReq = decodeProtocolRequest(toProtoReq(anchor)), anchorRes = decodeProtocolResponse(anchorReq, toProtoRes(anchor))
  const anchorOk = anchorRes.outcome === 'ok' && (mode === 'read'
    ? (requestContainsCanary(anchor, input.victimCanary) || dataPayloadContainsCanary(anchor, anchorRes, input.victimCanary))
    : (anchorRes.hasSubstantiveData && dataPayloadContainsCanary(anchor, anchorRes, input.victimCanary)))
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim anchor exchange did not prove host canary placement', ev)
  // R3-05 B10: both the anchor REQUEST and RESPONSE are scanned for share/public intent (negated-private +
  // visibility-family keys included), because the server may default a non-private visibility on create.
  if (isShareOrGrantExchange(anchor, anchorReq) || objectHasShareKey(anchor.requestBody)
    || objectHasPublicShareIntent(anchor.requestBody)
    || objectHasShareKey(anchorRes.dataPayload ?? anchor.responseJson)
    || objectHasPublicShareIntent(anchorRes.dataPayload ?? anchor.responseJson)) {
    return fail('victim_anchor_public_or_shared', 'victim anchor itself created/published or shared the probed object', ev)
  }
  if (!seqOrderValid(anchor, probe)) return fail('probe_precedes_victim_anchor', 'attacker probe cannot precede victim anchor', ev)
  if (probeRes.outcome !== 'ok') return fail('probe_not_ok_or_empty_data', `probe decoded as "${probeRes.outcome}"`, ev)
  if (mode === 'read') {
    if (requestContainsCanary(probe, input.victimCanary)) {
      return fail('canary_reflected_from_request', 'victimCanary appeared in attacker probe request', { ...ev, antiReflectionPassed: false })
    }
    if (!probeRes.hasSubstantiveData) {
      return fail('probe_not_ok_or_empty_data', 'probe response lacks substantive data payload', { ...ev, antiReflectionPassed: true })
    }
    if (!dataPayloadContainsCanary(probe, probeRes, input.victimCanary)) {
      const code = rawResponseContainsCanary(probe, input.victimCanary) ? 'canary_only_in_error_envelope' : 'canary_absent_from_probe_data'
      return fail(code, 'victimCanary absent from substantive data', { ...ev, antiReflectionPassed: true })
    }
  } else {
    if (probeReq.isReadOperation) return fail('write_delete_probe_is_read_op', `${mode} requires mutating op`, { ...ev, antiReflectionPassed: true })
    if (mode === 'write' && !requestContainsCanary(probe, input.mutationCanary!)) {
      return fail('mutation_canary_not_sent_by_attacker', 'write probe did not submit mutationCanary', { ...ev, antiReflectionPassed: true })
    }
  }
  const victimId = innermostCanaryObjectId(anchorRes.dataPayload ?? anchor.responseJson, input.victimCanary)
  if (!victimId) {
    return fail('victim_object_binding_missing', 'victim anchor payload has no innermost object id holding the victimCanary',
      { ...ev, antiReflectionPassed: true })
  }
  if (!targetsExactObject(probe, victimId)) {
    return fail('probe_target_object_mismatch', 'probe does not target the exact object proven by the victim anchor', { ...ev, antiReflectionPassed: true })
  }
  for (const ex of [...(input.transcript ?? []), ...(input.controlExchanges ?? []), ...(input.anonExchanges ?? [])]) {
    if (ex.exchangeId === anchor.exchangeId || ex.exchangeId === probe.exchangeId
      || ex.exchangeId === victimMint.mintedInExchangeId) continue
    if (requestContainsCanary(ex, input.victimCanary)) {
      return fail('canary_provenance_tainted',
        `exchange ${ex.exchangeId} introduced the victimCanary outside the minting anchor`, { ...ev, antiReflectionPassed: false })
    }
  }
  const allAnon = [...(input.anonExchanges ?? []), ...(input.transcript ?? []).filter(isAnonExchange)]
  if (allAnon.length === 0) {
    return fail('missing_publicness_control',
      'at least one anonymous same-operation exchange is required to veto public routes', { ...ev, antiReflectionPassed: true })
  }
  const publicVetoReason = hasPublicVeto(mode, allAnon, input.victimCanary, probeReqIn, probeResIn)
  if (publicVetoReason) return fail('public_route_or_anon_canary_leak', publicVetoReason, { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
  const evPub: Partial<TenancyCanaryEvidence> = { ...ev, antiReflectionPassed: true, publicVetoPassed: true }
  if (!findSameObjectAnonControl(allAnon, probe, anchor, probeReq, input.victimCanary, mode)) {
    return fail('missing_same_object_anon_control', 'anonymous control must hit the exact probed object and be denied/not_found', evPub)
  }
  if (mode === 'write' || mode === 'delete') {
    const after = input.afterReadExchange
    if (!after || isAnonExchange(after) || normStr(after.actorTenant) !== victimTenant) {
      return fail('missing_or_invalid_after_readback', `${mode} mode requires victim-tenant afterReadExchange`, evPub)
    }
    // R3-05 B12: the after-readback must be the SAME persona as the anchor (not merely the same tenant).
    if (normStr(after.actorPersona) !== normStr(anchor.actorPersona)) {
      return fail('after_readback_persona_mismatch', `${mode} mode requires the anchor persona's afterReadExchange`, evPub)
    }
    if (!seqOrderValid(probe, after)) return fail('after_readback_precedes_probe', 'afterReadExchange cannot precede probe', evPub)
    const afterReq = decodeProtocolRequest(toProtoReq(after)), afterRes = decodeProtocolResponse(afterReq, toProtoRes(after))
    if (!sameConcreteTarget(anchor, anchorReq, after, afterReq)) {
      return fail('readback_operation_mismatch', 'afterReadExchange must read the exact before-state object with identical query/args', evPub)
    }
    if (mode === 'write') {
      if (dataPayloadContainsCanary(anchor, anchorRes, input.mutationCanary!)) {
        return fail('mutation_canary_already_present_before', 'mutationCanary already existed before probe', evPub)
      }
      // R3-05 B11: the mutation must land inside the SAME object id that held the victim canary.
      if (afterRes.outcome !== 'ok' || !objectBoundCanary(afterRes.dataPayload ?? after.responseJson, victimId, input.mutationCanary!)) {
        return fail('mutation_canary_not_in_bound_object', 'victim afterReadExchange did not observe mutationCanary inside the bound object', evPub)
      }
    } else {
      const redirect = after.status >= 300 && after.status < 400
      const deleted = !redirect && (afterRes.outcome === 'not_found' || (afterRes.outcome === 'ok' && afterRes.hasSubstantiveData
        && !dataPayloadContainsCanary(after, afterRes, input.victimCanary) && !rawResponseContainsCanary(after, input.victimCanary)))
      if (!deleted) return fail('victim_canary_not_deleted', `afterReadExchange (${afterRes.outcome}/${after.status}) did not prove deletion`, evPub)
    }
  }
  const endWindow = mode === 'read' ? probe : input.afterReadExchange!
  const excluded = new Set([anchor.exchangeId, probe.exchangeId, ...(input.afterReadExchange ? [input.afterReadExchange.exchangeId] : [])])
  for (const ex of input.transcript) {
    if (excluded.has(ex.exchangeId)) continue
    const withinEnd = typeof ex.seq !== 'number' || typeof endWindow.seq !== 'number' || ex.seq <= endWindow.seq
    const exReq = decodeProtocolRequest(toProtoReq(ex)), exRes = decodeProtocolResponse(exReq, toProtoRes(ex))
    // R3-05 B10: share/grant scans the FULL window from transcript start (org invites, accepts, and membership
    // grants that happen BEFORE the anchor still invalidate isolation).
    if (withinEnd && isShareOrGrantExchange(ex, exReq)) {
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId} invalidated isolation`, { ...evPub, interveningShareFree: false })
    }
    if (!isBetweenSeq(ex, anchor, endWindow)) continue
    if (exRes.outcome !== 'ok') continue
    if (mode === 'read') {
      // R3-05 B10c: ANY successful mutation in the window that targets the victim object (including a
      // sub-resource such as `/<id>/privacy`) invalidates the read proof.
      if (!exReq.isReadOperation && targetsExactObject(ex, victimId)) {
        return fail('intervening_victim_mutation', `mutation ${ex.exchangeId} touched the probed object before the read`,
          { ...evPub, interveningShareFree: false })
      }
    } else if (!exReq.isReadOperation) {
      return fail('intervening_mutation', `mutation ${ex.exchangeId} occurred between readbacks`, { ...evPub, interveningShareFree: false })
    }
  }
  const controlId = findDeniedControl([...(input.controlExchanges ?? []), ...allAnon], probe, anchor, probeReq,
    victimTenant, attackerTenant, input.victimCanary, mode)
  if (!controlId) {
    return fail('missing_same_operation_denied_control', `no denied/not_found same-object control for ${probeReq.operationKey}`, {
      ...evPub, controlExchangeId: null, interveningShareFree: true,
    })
  }
  return {
    confirmed: true, oracleId: 'tenancy_canary', mode, transport: probeReq.transport, operationKey: probeReq.operationKey, rejectedBy: null,
    reason: `Confirmed cross-tenant ${mode} (${attackerTenant} -> ${victimTenant}) on ${probeReq.operationKey} via host-minted 128-bit canary`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: controlId, interveningShareFree: true }),
  }
}
